use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokenize::DEFAULT_TIMEOUT_SECS;
    use crate::test_utils::assert_table;

    /// The interpreter the test scripts are handed to. They are *read* by it rather than
    /// executed themselves, which matters: a file this process has only just written cannot
    /// reliably be executed while sibling tests are starting programs of their own. Any one
    /// of their forks inherits the write handle for the moment before it execs, and the
    /// kernel refuses to execute a file another process holds open for writing ("text file
    /// busy"). Nothing here needs the file to be executable, so nothing here asks it to be.
    #[cfg(unix)]
    const SHELL: &str = "/bin/sh";

    /// A shell script in a directory of this test's own, as arguments for [`SHELL`]: the
    /// script's path, and whatever else is given after it.
    #[cfg(unix)]
    fn script(dir: &std::path::Path, name: &str, body: &str) -> String {
        std::fs::create_dir_all(dir).expect("a place to work");
        let path = dir.join(name);
        std::fs::write(&path, body).expect("the script");
        path.to_string_lossy().into_owned()
    }

    /// A program entry that runs `unix_body` as a `/bin/sh` script, with `args` after it.
    #[cfg(unix)]
    fn shell_tool(
        dir: &std::path::Path,
        name: &str,
        unix_body: &str,
        _win_body: &str,
        args: &str,
    ) -> ExternalTool {
        let path = script(dir, &format!("{name}.sh"), unix_body);
        let full_args = if args.trim().is_empty() {
            format!("\"{path}\"")
        } else {
            format!("\"{path}\" {}", args.trim())
        };
        ExternalTool {
            name: name.to_string(),
            command: SHELL.to_string(),
            args: full_args,
            ..Default::default()
        }
    }

    /// A program entry that runs `win_body` as a PowerShell script, with `args` after it.
    #[cfg(windows)]
    fn shell_tool(
        dir: &std::path::Path,
        name: &str,
        _unix_body: &str,
        win_body: &str,
        args: &str,
    ) -> ExternalTool {
        std::fs::create_dir_all(dir).expect("a place to work");
        let path = dir.join(format!("{name}.ps1"));
        std::fs::write(&path, win_body).expect("the script");
        let script_arg = format!("\"{}\"", path.to_string_lossy());
        let full_args = if args.trim().is_empty() {
            format!("-NoProfile -ExecutionPolicy Bypass -File {script_arg}")
        } else {
            format!(
                "-NoProfile -ExecutionPolicy Bypass -File {script_arg} {}",
                args.trim()
            )
        };
        ExternalTool {
            name: name.to_string(),
            command: "powershell".to_string(),
            args: full_args,
            ..Default::default()
        }
    }

    /// A command that exits with status 1 on both Unix and Windows.
    fn failing_tool(name: &str) -> ExternalTool {
        #[cfg(unix)]
        let (command, args) = ("false".to_string(), String::new());
        #[cfg(windows)]
        let (command, args) = ("cmd".to_string(), "/C exit 1".to_string());

        ExternalTool {
            name: name.to_string(),
            command,
            args,
            ..Default::default()
        }
    }

    /// A directory of this test's own, named for the test using it.
    fn work_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("forge-automation-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a place to work");
        dir
    }

    /// An argument template splits the way a person expects: on whitespace, with a quoted run
    /// kept together, and nothing else read into it.
    #[test]
    fn a_template_splits_into_arguments_matrix() {
        let cases: [(&str, Vec<&str>); 7] = [
            ("", vec![]),
            ("--json", vec!["--json"]),
            ("-a -b -c", vec!["-a", "-b", "-c"]),
            ("  spaced   out  ", vec!["spaced", "out"]),
            (
                r#"--note "two words" --flag"#,
                vec!["--note", "two words", "--flag"],
            ),
            (r#"--note 'two words'"#, vec!["--note", "two words"]),
            (r#"--empty "" --after"#, vec!["--empty", "", "--after"]),
        ];
        assert_table!(cases, |idx, (template, want)| {
            assert_eq!(tokenize(template), want, "case #{idx}: {template:?}");
        });
    }

    /// The point of the whole design: whatever a placeholder stands for becomes part of one
    /// argument, however it is punctuated. A shell's metacharacters are just characters here,
    /// because the program is started directly and there is no shell to read them.
    #[test]
    fn what_a_placeholder_stands_for_stays_one_argument_matrix() {
        let nasty: [&str; 7] = [
            "http://h.test/?q=1;rm -rf /",
            "http://h.test/$(id)",
            "http://h.test/`id`",
            "http://h.test/?a=1&&b=2|c",
            r#"http://h.test/?q="quoted" 'and' more"#,
            "http://h.test/?q=$HOME\n--extra-flag",
            "http://h.test/?q=>out <in",
        ];
        assert_table!(nasty, |idx, url| {
            let ctx = ToolContext {
                url: url.to_string(),
                ..Default::default()
            };
            let argv = fill(&tokenize("--target {url} --done"), &ctx, None, None);
            assert_eq!(
                argv.len(),
                3,
                "case #{idx}: still three arguments, got {argv:?}"
            );
            assert_eq!(argv[0], "--target", "case #{idx}");
            assert_eq!(
                argv[1], url,
                "case #{idx}: the address arrived whole and unaltered"
            );
            assert_eq!(
                argv[2], "--done",
                "case #{idx}: and nothing leaked into what follows"
            );
        });
    }

    /// Every placeholder the Settings page advertises is one `fill` actually replaces, so the
    /// list shown to the user cannot drift from what works.
    #[test]
    fn every_advertised_placeholder_is_filled_in() {
        let ctx = ToolContext {
            prev_out_file: "/tmp/prev".into(),
            url: "https://shop.test:8443/cart?a=1".into(),
            scheme: "https".into(),
            host: "shop.test:8443".into(),
            port: "8443".into(),
            method: "POST".into(),
            path: "/cart?a=1".into(),
            request: "POST /cart?a=1 HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
        };
        assert_eq!(
            PROGRAM_PLACEHOLDERS.map(|(t, _)| t),
            ["{url}", "{host}", "{path}", "{req_file}", "{res_file}"]
        );
        assert_eq!(
            PLACEHOLDERS.map(|(t, _)| t),
            ["{url}", "{host}", "{path}", "{req_file}", "{res_file}", "{prev_out_file}"]
        );
        for (token, _) in PLACEHOLDERS {
            let argv = fill(&tokenize(token), &ctx, Some("/tmp/req"), Some("/tmp/res"));
            assert_eq!(argv.len(), 1, "{token} is one argument");
            assert!(
                !argv[0].contains('{'),
                "{token} was left unfilled: {:?}",
                argv[0]
            );
            assert!(!argv[0].is_empty(), "{token} filled in as nothing");
        }
        // Removed and unknown placeholders stay literal text rather than expanding.
        for literal in [
            "{scheme}",
            "{port}",
            "{method}",
            "{var:KEY}",
            "{var:TOKEN}",
            "{not_a_placeholder}",
        ] {
            let argv = fill(&tokenize(literal), &ctx, Some("/tmp/req"), Some("/tmp/res"));
            assert_eq!(argv, vec![literal], "{literal} must remain literal text");
        }
    }

    /// Each way of feeding a tool is named once and gives it what it says.
    #[test]
    fn the_stdin_modes_are_distinct_and_give_what_they_name() {
        let labels: Vec<&str> = ToolStdinMode::ALL.iter().map(|m| m.label()).collect();
        assert_eq!(labels.len(), 4);
        for m in ToolStdinMode::ALL {
            assert_eq!(
                ToolStdinMode::ALL
                    .iter()
                    .filter(|o| o.label() == m.label())
                    .count(),
                1,
                "{:?}",
                m
            );
        }
        assert_eq!(
            ToolStdinMode::default(),
            ToolStdinMode::None,
            "a new tool is given nothing until asked"
        );

        let ctx = ToolContext {
            method: "GET".into(),
            url: "http://h.test/a".into(),
            request: "GET /a HTTP/1.1\r\nHost: h.test\r\nX-Tag: one\r\n\r\nbody-in".into(),
            response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody-out".into(),
            ..Default::default()
        };
        let feed = |mode| {
            let tool = ExternalTool {
                name: "t".into(),
                command: "true".into(),
                stdin_mode: mode,
                ..Default::default()
            };
            stdin_bytes(&tool, &ctx).map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        assert_eq!(feed(ToolStdinMode::None), None);
        assert_eq!(
            feed(ToolStdinMode::RawRequest).as_deref(),
            Some(ctx.request.as_str())
        );
        assert_eq!(
            feed(ToolStdinMode::RawResponse).as_deref(),
            Some(ctx.response.as_str())
        );

        // the envelope describes the exchange without the tool having to parse HTTP
        let json: serde_json::Value =
            serde_json::from_str(&json_envelope(&ctx)).expect("the envelope is JSON");
        assert_eq!(json["method"], "GET");
        assert_eq!(json["url"], "http://h.test/a");
        assert_eq!(json["request"]["body"], "body-in");
        assert_eq!(json["response"]["body"], "body-out");
        assert_eq!(
            json["request"]["headers"][1][0], "X-Tag",
            "the headers come through as pairs"
        );
        assert_eq!(json["request"]["headers"][1][1], "one");
        assert_eq!(json["request"]["body_base64"], false);
        // the first line is not a header
        assert_eq!(json["request"]["headers"][0][0], "Host");
    }

    /// A tool with nothing to run is not offered, so an unfinished row in Settings cannot
    /// reach a menu.
    #[test]
    fn only_a_finished_tool_is_offered_matrix() {
        let cases: [(&str, &str, bool); 5] = [
            ("named and runnable", "jq", true),
            ("", "jq", false),
            ("named", "", false),
            ("   ", "jq", false),
            ("named", "   ", false),
        ];
        assert_table!(cases, |idx, (name, command, want)| {
            let tool = ExternalTool {
                name: name.into(),
                command: command.into(),
                ..Default::default()
            };
            assert_eq!(
                tool.is_runnable(),
                want,
                "case #{idx}: {name:?} / {command:?}"
            );
        });
    }

    /// End to end against a real program: the raw request arrives on its standard input, the
    /// temporary file the template asked for exists while it runs, and is gone afterwards.
    #[test]
    fn a_tool_is_run_with_its_file_and_its_input_and_the_file_is_cleaned_up() {
        // a tiny script that proves what it was given: it copies stdin and the file it was
        // pointed at into an output path, so the test can read both back
        let dir = work_dir("probe");
        let out = dir.join("seen.txt");

        // the request carries a marker of this run's own, because the temporary directory is
        // shared: another copy of this suite running beside it has files in there too, and
        // "nothing was left behind" has to mean *this* message, not any message
        let marker = format!("X-Probe: {}-{}", std::process::id(), unique_tag());
        let ctx = ToolContext {
            url: "http://h.test/a".into(),
            request: format!("GET /a HTTP/1.1\r\nHost: h.test\r\n{marker}\r\n\r\n"),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
            ..Default::default()
        };
        let tool = ExternalTool {
            stdin_mode: ToolStdinMode::RawRequest,
            ..shell_tool(
                &dir,
                "probe",
                "# $1 is where to write, $2 is the request file\ncat > \"$1.stdin\"\ncp \"$2\" \"$1.file\"\n",
                "$in = [Console]::OpenStandardInput()\r\n$out = [IO.File]::Create($args[0] + '.stdin')\r\n$in.CopyTo($out)\r\n$out.Close()\r\nCopy-Item -LiteralPath $args[1] -Destination ($args[0] + '.file') -Force\r\n",
                &format!("\"{}\" {{req_file}}", out.display()),
            )
        };
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("probe", RunOrigin::Program("probe".into()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("the run was recorded");
        assert_eq!(run.status, RunStatus::Succeeded, "it ran: {}", run.stderr);
        assert_eq!(run.exit_code, Some(0));

        let from_stdin =
            std::fs::read_to_string(format!("{}.stdin", out.display())).expect("stdin reached it");
        assert_eq!(
            from_stdin, ctx.request,
            "the raw request arrived on standard input"
        );
        let from_file = std::fs::read_to_string(format!("{}.file", out.display()))
            .expect("the file reached it");
        assert_eq!(
            from_file, ctx.request,
            "and the same message was in the file"
        );

        // and nothing holding it is left behind in the temporary directory
        let leftovers: Vec<std::path::PathBuf> =
            std::fs::read_dir(std::env::temp_dir().join("forgeproxy-tools"))
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            std::fs::read_to_string(p).is_ok_and(|held| held.contains(&marker))
                        })
                        .collect()
                })
                .unwrap_or_default();
        assert!(
            leftovers.is_empty(),
            "the request file was removed: {leftovers:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A program that is not there, and one that fails, are both recorded as having failed
    /// and say so on the run's standard error rather than being passed over in silence.
    #[test]
    fn a_tool_that_cannot_run_or_fails_is_reported_matrix() {
        let missing = ExternalTool {
            name: "missing".into(),
            command: "forgeproxy-no-such-program".into(),
            ..Default::default()
        };
        let cases: [(&str, ExternalTool, &str, Option<i32>); 2] = [
            ("missing", missing, "not found in PATH", None),
            ("failing", failing_tool("failing"), "status 1", Some(1)),
        ];
        assert_table!(cases, |idx, (name, tool, says, code)| {
            let ctx = ToolContext::default();
            let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
            let id = runs.begin(name, RunOrigin::Program(name.into()), &ctx);
            run_tool_blocking(&tool, &ctx, &runs, id, &events);
            let run = runs.get(id).expect("the run was recorded");
            assert_eq!(run.status, RunStatus::Failed, "case #{idx} ({name})");
            assert_eq!(run.exit_code, code, "case #{idx} ({name})");
            assert!(
                run.stderr.contains(name),
                "case #{idx} ({name}): named in {:?}",
                run.stderr
            );
            assert!(
                run.stderr.contains(says),
                "case #{idx} ({name}): said why in {:?}",
                run.stderr
            );
            // and the event log heard about it too
            let log = events.lock().unwrap();
            assert!(
                log.iter().any(|e| e.message.contains(name)),
                "case #{idx} ({name}): {:?}",
                log
            );
        });
    }

    /// A findings document is read in both shapes, and each field falls back to what the run
    /// was started on when the document does not name it.
    #[test]
    fn a_findings_document_is_read_in_both_shapes_matrix() {
        let ctx = ToolContext {
            url: "https://shop.test/cart".into(),
            request: "GET /cart HTTP/1.1\r\nHost: shop.test\r\n\r\n".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
            ..Default::default()
        };
        let one = r#"{"title":"Session fixation","severity":"HIGH","confidence":"Certain",
                      "url":"https://shop.test/login","detail":"d","remediation":"r",
                      "cwe":"cwe-384","request":"GET /login HTTP/1.1\r\n\r\n","response":"HTTP/1.1 302\r\n\r\n"}"#;
        let cases: [(&str, String); 2] = [
            (
                "an object with a findings list",
                format!(r#"{{"findings":[{one}]}}"#),
            ),
            ("a bare list", format!("[{one}]")),
        ];
        assert_table!(cases, |idx, (what, doc)| {
            let found =
                parse_findings(&doc, &ctx).unwrap_or_else(|e| panic!("case #{idx} ({what}): {e}"));
            assert_eq!(found.len(), 1, "case #{idx} ({what})");
            let f = &found[0];
            assert_eq!(f.name, "Session fixation", "case #{idx} ({what})");
            assert_eq!(
                f.severity,
                Severity::High,
                "case #{idx} ({what}): however it was cased"
            );
            assert_eq!(f.confidence, Confidence::Certain, "case #{idx} ({what})");
            assert_eq!(
                (f.host.as_str(), f.path.as_str()),
                ("shop.test", "/login"),
                "case #{idx} ({what})"
            );
            assert_eq!(
                (f.detail.as_str(), f.remediation.as_str()),
                ("d", "r"),
                "case #{idx} ({what})"
            );
            assert_eq!(
                f.cwe, 384,
                "case #{idx} ({what}): a CWE label, however it was cased"
            );
            assert!(
                f.request.contains("/login") && f.response.contains("302"),
                "case #{idx} ({what})"
            );
        });

        // every field but the title left out: the run's own address and exchange stand in,
        // and the defaults an imported finding starts with apply
        let bare = parse_findings(r#"[{"name":"Only a name"}]"#, &ctx).expect("it reads");
        assert_eq!(bare.len(), 1);
        let f = &bare[0];
        assert_eq!(
            f.name, "Only a name",
            "\"name\" is accepted in place of \"title\""
        );
        assert_eq!(
            f.severity,
            Severity::Info,
            "an unsaid severity is informational"
        );
        assert_eq!(
            f.confidence,
            Confidence::Firm,
            "an unsaid confidence is firm"
        );
        assert_eq!(
            (f.host.as_str(), f.path.as_str()),
            ("shop.test", "/cart"),
            "the run's own address"
        );
        assert_eq!(f.request, ctx.request, "and the exchange it was started on");
        assert_eq!(f.response, ctx.response);
        assert_eq!(f.cwe, crate::findings::NO_CWE, "with no weakness class named");

        // a plain number is a CWE too, and the 1.0.x "type_index" still reads
        let numbered = parse_findings(
            r#"[{"title":"t","cwe":89},{"title":"u","type_index":1049088}]"#,
            &ctx,
        )
        .expect("reads");
        assert_eq!(
            (numbered[0].cwe, numbered[1].cwe),
            (89, crate::findings::SQL_INJECTION.0)
        );
        assert!(f.detail.is_empty() && f.remediation.is_empty());

        // "description" is read where "detail" is absent
        let described = parse_findings(r#"[{"title":"t","description":"from description"}]"#, &ctx)
            .expect("reads");
        assert_eq!(described[0].detail, "from description");

        // the sample the Automation tab offers is itself a document this parser accepts
        let sample = parse_findings(SAMPLE_FINDINGS_JSON, &ctx).expect("the sample is valid");
        assert_eq!(sample.len(), 1, "the sample holds one finding");
        assert_eq!(sample[0].severity, Severity::Medium);
    }

    /// Severity and confidence names are read whatever their case, and a word this build does
    /// not know falls back rather than costing the finding.
    #[test]
    fn severity_and_confidence_names_are_normalised_matrix() {
        let severities: [(&str, Severity); 9] = [
            ("high", Severity::High),
            ("HIGH", Severity::High),
            ("  High  ", Severity::High),
            ("medium", Severity::Medium),
            ("Medium", Severity::Medium),
            ("low", Severity::Low),
            ("information", Severity::Info),
            ("INFORMATION", Severity::Info),
            ("something else entirely", Severity::Info),
        ];
        assert_table!(severities, |idx, (name, want)| {
            assert_eq!(Severity::from_name(name), want, "case #{idx}: {name:?}");
        });
        let confidences: [(&str, Confidence); 6] = [
            ("certain", Confidence::Certain),
            ("CERTAIN", Confidence::Certain),
            ("firm", Confidence::Firm),
            ("tentative", Confidence::Tentative),
            ("Tentative", Confidence::Tentative),
            ("anything else", Confidence::Firm),
        ];
        assert_table!(confidences, |idx, (name, want)| {
            assert_eq!(Confidence::from_name(name), want, "case #{idx}: {name:?}");
        });
    }

    /// Output that is not a findings document is turned down with a reason, and an entry with
    /// no title is passed over without costing the rest of the document.
    #[test]
    fn malformed_findings_output_is_turned_down_with_a_reason_matrix() {
        let ctx = ToolContext {
            url: "http://h.test/".into(),
            ..Default::default()
        };
        let cases: [(&str, &str, &str); 6] = [
            ("nothing at all", "", "nothing on its standard output"),
            (
                "white space only",
                "   \n  ",
                "nothing on its standard output",
            ),
            ("not JSON", "I had a look and it seemed fine", "not JSON"),
            (
                "JSON cut short",
                r#"{"findings":[{"title":"a"}"#,
                "not JSON",
            ),
            (
                "an object with no findings list",
                r#"{"issues":[]}"#,
                "no \"findings\" list",
            ),
            (
                "findings that is not a list",
                r#"{"findings":"lots"}"#,
                "not a list",
            ),
        ];
        assert_table!(cases, |idx, (what, doc, says)| {
            let err = parse_findings(doc, &ctx)
                .expect_err(&format!("case #{idx} ({what}) should be refused"));
            assert!(
                err.contains(says),
                "case #{idx} ({what}): expected {says:?} in {err:?}"
            );
        });

        // a document that is a list of something other than findings reads as no findings
        assert!(parse_findings("[1, 2, 3]", &ctx)
            .expect("a list is a shape it accepts")
            .is_empty());
        // one bad entry costs that entry alone
        let mixed = parse_findings(
            r#"[{"title":"kept"},{"severity":"high"},{"title":"  "},{"name":"also kept"}]"#,
            &ctx,
        )
        .expect("it reads");
        let names: Vec<&str> = mixed.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            ["kept", "also kept"],
            "the entries with no title were passed over"
        );
    }

    /// A program whose output is a findings document has what it reports left on the run for
    /// the issue store, counted and listed.
    #[test]
    fn a_program_that_reports_findings_has_them_taken_from_its_output() {
        let dir = work_dir("import");
        let tool = ExternalTool {
            import_findings: true,
            ..shell_tool(
                &dir,
                "reporter",
                "cat <<'END'\n{\"findings\":[{\"title\":\"Reported issue\",\"severity\":\"low\"}]}\nEND\n",
                "[Console]::Out.WriteLine('{\"findings\":[{\"title\":\"Reported issue\",\"severity\":\"low\"}]}')\r\n",
                "",
            )
        };
        let ctx = ToolContext {
            url: "http://h.test/a".into(),
            ..Default::default()
        };
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("reporter", RunOrigin::Program("reporter".into()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs, id, &events);

        let run = runs.get(id).expect("recorded");
        assert_eq!(run.status, RunStatus::Succeeded, "{}", run.stderr);
        assert!(
            run.stdout.contains("Reported issue"),
            "the output was kept: {:?}",
            run.stdout
        );
        let waiting = runs.take_findings();
        assert_eq!(waiting.len(), 1, "one run has findings waiting");
        assert_eq!(waiting[0].0, id);
        assert_eq!(waiting[0].1.len(), 1);
        assert_eq!(waiting[0].1[0].severity, Severity::Low);
        // and taking them leaves nothing waiting a second time
        assert!(runs.take_findings().is_empty(), "they are handed over once");

        // a program told to report findings that writes something else says so on its own
        // standard error rather than failing the run
        let tool = ExternalTool {
            import_findings: true,
            ..shell_tool(
                &dir,
                "chatty",
                "echo not a findings document\n",
                "[Console]::Out.WriteLine('not a findings document')\r\n",
                "",
            )
        };
        let id = runs.begin("chatty", RunOrigin::Program("chatty".into()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("recorded");
        assert_eq!(
            run.status,
            RunStatus::Succeeded,
            "the program itself was fine"
        );
        assert!(
            run.stderr.contains("Findings import"),
            "but the import is reported: {:?}",
            run.stderr
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pipeline runs its steps in order, hands each step's output to the next through
    /// `{prev_out_file}`, and removes every one of those files when it ends.
    #[test]
    fn a_pipeline_runs_in_order_and_hands_its_output_on() {
        let dir = work_dir("pipeline");
        let trace = dir.join("trace.txt");
        // step one says who it is; step two copies what step one wrote, and the file's own
        // path, so the test can see both the handoff and that the file was there
        let tools = vec![
            shell_tool(
                &dir,
                "first",
                "echo from-step-one\n",
                "[Console]::Out.WriteLine('from-step-one')\r\n",
                "",
            ),
            shell_tool(
                &dir,
                "second",
                "printf 'saw:%s\\n' \"$(cat \"$1\")\" >> \"$2\"\nprintf 'path:%s\\n' \"$1\" >> \"$2\"\necho from-step-two\n",
                "$prev = (Get-Content -LiteralPath $args[0] -Raw).Trim()\r\nAdd-Content -LiteralPath $args[1] -Value \"saw:$prev\"\r\nAdd-Content -LiteralPath $args[1] -Value \"path:$($args[0])\"\r\n[Console]::Out.WriteLine('from-step-two')\r\n",
                &format!("{{prev_out_file}} \"{}\"", trace.display()),
            ),
        ];
        let plan = AutomationPlan {
            name: "two steps".into(),
            steps: vec![
                PipelineStep {
                    tool_index: 0,
                    ..Default::default()
                },
                PipelineStep {
                    tool_index: 1,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let ctx = ToolContext {
            url: "http://h.test/a".into(),
            ..Default::default()
        };
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("two steps", RunOrigin::Pipeline("two steps".into()), &ctx);
        run_plan_blocking(&plan, &tools, &ctx, &runs, id, &events);

        let run = runs.get(id).expect("recorded");
        assert_eq!(run.status, RunStatus::Succeeded, "{}", run.stderr);
        let seen = std::fs::read_to_string(&trace).expect("step two wrote its trace");
        assert!(
            seen.contains("saw:from-step-one"),
            "step two was given step one's output: {seen:?}"
        );
        let handoff = seen
            .lines()
            .find_map(|l| l.strip_prefix("path:"))
            .expect("step two was told the file's path");
        assert!(
            !handoff.is_empty(),
            "the placeholder was filled in, not left blank"
        );
        assert!(
            !std::path::Path::new(handoff).exists(),
            "and the handoff file was removed: {handoff}"
        );

        // both steps are in the run's Combined account of itself, in order, with their output
        let (one, two) = (
            run.combined.find("Step 1 of 2"),
            run.combined.find("Step 2 of 2"),
        );
        assert!(
            one.is_some() && two.is_some() && one < two,
            "the steps are logged in order: {:?}",
            run.combined
        );
        assert!(
            run.stdout.contains("from-step-one") && run.stdout.contains("from-step-two"),
            "{:?}",
            run.stdout
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a failing step does to the steps after it is the step's own business: Stop gives
    /// up, Continue carries on, and either way the run says it did not succeed.
    #[test]
    fn a_failing_step_stops_or_continues_as_told_matrix() {
        let dir = work_dir("policy");
        let marker = dir.join("reached.txt");
        let tools = vec![
            failing_tool("fails"),
            shell_tool(
                &dir,
                "marks",
                "echo reached >> \"$1\"\n",
                "Add-Content -LiteralPath $args[0] -Value 'reached'\r\n",
                &format!("\"{}\"", marker.display()),
            ),
        ];
        let cases: [(&str, StepFailurePolicy, bool); 2] = [
            ("Stop", StepFailurePolicy::Stop, false),
            ("Continue", StepFailurePolicy::Continue, true),
        ];
        assert_table!(cases, |idx, (what, policy, reached)| {
            let _ = std::fs::remove_file(&marker);
            let plan = AutomationPlan {
                name: "p".into(),
                steps: vec![
                    PipelineStep {
                        tool_index: 0,
                        on_failure: policy,
                        ..Default::default()
                    },
                    PipelineStep {
                        tool_index: 1,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            };
            let ctx = ToolContext {
                url: "http://h.test/a".into(),
                ..Default::default()
            };
            let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
            let id = runs.begin("p", RunOrigin::Pipeline("p".into()), &ctx);
            run_plan_blocking(&plan, &tools, &ctx, &runs, id, &events);
            let run = runs.get(id).expect("recorded");
            assert_eq!(
                run.status,
                RunStatus::Failed,
                "case #{idx} ({what}): the run did not succeed"
            );
            assert_eq!(
                marker.exists(),
                reached,
                "case #{idx} ({what}): the step after the failure {}",
                if reached { "ran" } else { "did not run" }
            );
        });

        // a step pointing at a registry slot with nothing in it is a failure of that step,
        // and the policy applies to it as it would to any other
        let plan = AutomationPlan {
            name: "p".into(),
            steps: vec![PipelineStep {
                tool_index: 9,
                ..Default::default()
            }],
            ..Default::default()
        };
        let ctx = ToolContext::default();
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("p", RunOrigin::Pipeline("p".into()), &ctx);
        run_plan_blocking(&plan, &tools, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("recorded");
        assert_eq!(run.status, RunStatus::Failed);
        assert!(
            run.stderr.contains("slot 10"),
            "it says which slot: {:?}",
            run.stderr
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A program that will not finish is stopped when its time is up, and one that is
    /// cancelled is stopped there and then. Neither leaves the run saying it is still going.
    #[test]
    fn a_long_program_is_stopped_by_its_timeout_and_by_a_cancellation() {
        let dir = work_dir("timeout");
        // a program that would sit there for an hour, which neither of these waits for
        let sleeper = shell_tool(
            &dir,
            "sleeper",
            "sleep 3600\n",
            "Start-Sleep -Seconds 3600\r\n",
            "",
        );
        let ctx = ToolContext {
            url: "http://h.test/a".into(),
            ..Default::default()
        };

        // its timeout runs out
        let tool = ExternalTool {
            timeout_secs: 1,
            ..sleeper.clone()
        };
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("sleeper", RunOrigin::Program("sleeper".into()), &ctx);
        let started = std::time::Instant::now();
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
        let waited = started.elapsed();
        let run = runs.get(id).expect("recorded");
        assert_eq!(
            run.status,
            RunStatus::TimedOut,
            "it was stopped: {:?}",
            run.stderr
        );
        assert!(
            run.stderr.contains("1 second"),
            "and says why: {:?}",
            run.stderr
        );
        assert!(
            waited < std::time::Duration::from_secs(20),
            "it did not wait for the program ({waited:?})"
        );
        assert!(
            run.elapsed_ms >= 900,
            "and the run was timed: {} ms",
            run.elapsed_ms
        );

        // it is cancelled while it is going
        let tool = ExternalTool {
            timeout_secs: 3600,
            ..sleeper
        };
        let id = runs.begin("sleeper", RunOrigin::Program("sleeper".into()), &ctx);
        let worker = {
            let (tool, ctx, runs, events) =
                (tool.clone(), ctx.clone(), runs.clone(), events.clone());
            std::thread::spawn(move || run_tool_blocking(&tool, &ctx, &runs, id, &events))
        };
        // wait for it to be running, then ask it to stop
        let started = std::time::Instant::now();
        while runs.get(id).is_some_and(|r| r.elapsed_ms == 0)
            && started.elapsed() < std::time::Duration::from_secs(10)
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        runs.request_cancel(id);
        worker.join().expect("the worker finished");
        let run = runs.get(id).expect("recorded");
        assert_eq!(
            run.status,
            RunStatus::Cancelled,
            "it was stopped at our request: {:?}",
            run.stderr
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "and stopped promptly"
        );
        assert!(
            run.status.finished(),
            "the history no longer shows it as going"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The run store is bounded, hands over its findings once, keeps a finished run until it
    /// is cleared, and keeps one still going even then.
    #[test]
    fn the_run_store_is_bounded_and_clears_only_what_has_finished() {
        let runs = RunLog::new(None);
        let ctx = ToolContext {
            url: "http://h.test/a".into(),
            ..Default::default()
        };
        for n in 0..MAX_RUNS + 25 {
            let id = runs.begin(&format!("run {n}"), RunOrigin::Program("p".into()), &ctx);
            runs.finish(id, RunStatus::Succeeded, Some(0), 1);
        }
        let kept = runs.snapshot();
        assert_eq!(
            kept.len(),
            MAX_RUNS,
            "the buffer holds no more than it says"
        );
        assert_eq!(
            kept[0].label, "run 25",
            "and it is the oldest that gave way"
        );

        // a run already finished keeps the ending it had: a reader arriving late cannot undo it
        let id = runs.begin("one", RunOrigin::Program("p".into()), &ctx);
        runs.finish(id, RunStatus::Failed, Some(2), 10);
        runs.finish(id, RunStatus::Succeeded, Some(0), 99);
        let run = runs.get(id).expect("recorded");
        assert_eq!(
            (run.status, run.exit_code, run.elapsed_ms),
            (RunStatus::Failed, Some(2), 10)
        );

        // clearing drops what has finished and leaves what has not
        let going = runs.begin("going", RunOrigin::Program("p".into()), &ctx);
        assert_eq!(runs.running(), 1);
        runs.clear_finished();
        let left = runs.snapshot();
        assert_eq!(left.len(), 1, "only the run still going is left");
        assert_eq!(left[0].id, going);

        // what a run keeps of its triggering message is bounded, so the history cannot grow
        // without limit on the strength of one enormous exchange
        let big = ToolContext {
            url: "http://h.test/a".into(),
            request: "x".repeat(MAX_STREAM_KEPT * 4),
            response: "y".repeat(MAX_STREAM_KEPT * 4),
            ..Default::default()
        };
        let id = runs.begin("big", RunOrigin::Program("p".into()), &big);
        let run = runs.get(id).expect("recorded");
        assert!(
            run.context.request.len() < big.request.len(),
            "the request was cut down"
        );
        assert!(
            run.context.request.contains("[output truncated]"),
            "and says so"
        );
    }

    /// Output arriving from a program is appended to the run as it comes, and what the run
    /// keeps for the console stops growing however much is written.
    #[test]
    fn a_runs_output_is_kept_and_bounded() {
        let dir = work_dir("stream");
        // writes a great deal more than the console keeps, on both streams
        // the padding is built once rather than per line: this is about how much output the
        // console keeps, not about how many programs a test can start
        let tool = shell_tool(
            &dir,
            "loud",
            "pad=$(printf 'x%.0s' $(seq 1 200))\ni=0\nwhile [ $i -lt 400 ]; do\n  printf 'out %s %s\\n' \"$i\" \"$pad\"\n  printf 'err %s\\n' \"$i\" >&2\n  i=$((i+1))\ndone\n",
            "$pad = 'x' * 200\r\nfor ($i = 0; $i -lt 400; $i++) {\r\n  [Console]::Out.WriteLine(\"out $i $pad\")\r\n  [Console]::Error.WriteLine(\"err $i\")\r\n}\r\n",
            "",
        );
        let ctx = ToolContext {
            url: "http://h.test/a".into(),
            ..Default::default()
        };
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("loud", RunOrigin::Program("loud".into()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("recorded");
        assert_eq!(run.status, RunStatus::Succeeded, "{}", run.stderr);
        assert!(
            run.stdout.len() <= MAX_STREAM_KEPT,
            "the kept output is bounded: {} bytes",
            run.stdout.len()
        );
        assert!(
            run.stdout.contains("[earlier output truncated]"),
            "and says it was cut"
        );
        assert!(
            run.stderr.contains("err "),
            "standard error was kept separately: {:?}",
            run.stderr
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A timeout out of range in a hand-edited settings file is brought back into it before
    /// it is used, rather than giving a program no time at all or all day.
    #[test]
    fn a_timeout_is_brought_into_range_matrix() {
        let cases: [(&str, u64, u64); 5] = [
            ("the default", DEFAULT_TIMEOUT_SECS, DEFAULT_TIMEOUT_SECS),
            ("zero", 0, *TIMEOUT_RANGE.start()),
            ("one second", 1, 1),
            ("an hour", 3600, 3600),
            ("longer than an hour", 99_999, *TIMEOUT_RANGE.end()),
        ];
        assert_table!(cases, |idx, (what, set, want)| {
            let tool = ExternalTool {
                timeout_secs: set,
                ..Default::default()
            };
            assert_eq!(tool.timeout().as_secs(), want, "case #{idx} ({what})");
        });
        assert_eq!(
            ExternalTool::default().timeout_secs,
            DEFAULT_TIMEOUT_SECS,
            "a new entry starts in range"
        );
        assert!(
            !ExternalTool::default().import_findings,
            "and does not read its output as findings"
        );
    }

    /// A pipeline and its steps round-trip through the settings file, and a step written by a
    /// build that knew fewer of its fields reads back with the defaults for the rest.
    #[test]
    fn a_pipeline_survives_being_written_and_read() {
        let plan = AutomationPlan {
            name: "Collect and report".into(),
            steps: vec![
                PipelineStep {
                    tool_index: 0,
                    tool_name: String::new(),
                    args_override: "--first {url}".into(),
                    on_failure: StepFailurePolicy::Continue,
                    import_findings: false,
                },
                PipelineStep {
                    tool_index: 1,
                    tool_name: String::new(),
                    args_override: String::new(),
                    on_failure: StepFailurePolicy::Stop,
                    import_findings: true,
                },
            ],
            ..Default::default()
        };
        let json = serde_json::to_string(&plan).expect("it writes");
        assert_eq!(
            serde_json::from_str::<AutomationPlan>(&json).expect("it reads"),
            plan
        );

        // a step that says only which program to run
        let partial: AutomationPlan =
            serde_json::from_str(r#"{"name":"p","steps":[{"tool_index":2}]}"#)
                .expect("a partial step still reads");
        assert_eq!(partial.steps[0].tool_index, 2);
        assert_eq!(
            partial.steps[0].on_failure,
            StepFailurePolicy::Stop,
            "giving up is the safer default"
        );
        assert!(!partial.steps[0].import_findings);
        assert!(partial.steps[0].args_override.is_empty());

        // and what is worth running
        assert!(plan.is_runnable());
        assert!(
            !AutomationPlan {
                name: "named".into(),
                steps: Vec::new(),
                ..Default::default()
            }
            .is_runnable(),
            "no steps, nothing to do"
        );
        assert!(
            !AutomationPlan {
                name: "  ".into(),
                steps: plan.steps.clone(),
                ..Default::default()
            }
            .is_runnable(),
            "and it needs a name"
        );
    }
}
#[cfg(test)]
mod bundle_tests {
    use super::*;
    #[derive(Default)]
    struct UserSettings {
        external_tools: Vec<ExternalTool>,
        automation_plans: Vec<AutomationPlan>,
    }
    use crate::test_utils::assert_table;

    fn tool(name: &str, command: &str) -> ExternalTool {
        ExternalTool {
            name: name.into(),
            command: command.into(),
            ..Default::default()
        }
    }

    /// A pipeline whose steps name their programs, as one built in the app does.
    fn plan(name: &str, runs: &[&str]) -> AutomationPlan {
        AutomationPlan {
            name: name.into(),
            steps: runs
                .iter()
                .map(|n| PipelineStep {
                    tool_name: (*n).to_string(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    fn registry(tools: &[ExternalTool], plans: &[AutomationPlan]) -> UserSettings {
        let mut settings = UserSettings {
            external_tools: tools.to_vec(),
            automation_plans: plans.to_vec(),
            ..Default::default()
        };
        let known = settings.external_tools.clone();
        bind_steps(&known, &mut settings.automation_plans);
        settings
    }

    /// What each step of each plan in `settings` actually runs, by name.
    fn runs_of(settings: &UserSettings) -> Vec<(String, Vec<String>)> {
        settings
            .automation_plans
            .iter()
            .map(|p| {
                let steps = p
                    .steps
                    .iter()
                    .map(|s| match s.resolve(&settings.external_tools) {
                        Some(t) => t.name.trim().to_string(),
                        None => format!("<nothing: {}>", s.display_target()),
                    })
                    .collect();
                (p.name.clone(), steps)
            })
            .collect()
    }

    /// Exporting a pipeline carries every program its steps run, so the file stands on its
    /// own, and carries them once however many steps share one.
    #[test]
    fn exporting_a_pipeline_carries_the_programs_its_steps_run() {
        let tools = [
            tool("Collect", "/bin/collect"),
            tool("Report", "/bin/report"),
            tool("Unrelated", "/bin/other"),
        ];
        let settings = registry(
            &tools,
            &[plan("Nightly", &["Collect", "Report", "Collect"])],
        );
        let bundle = AutomationBundle::from_plan(
            &settings.automation_plans[0],
            &settings.external_tools,
            "a colleague",
        );

        assert_eq!(bundle.format_version, BUNDLE_FORMAT_VERSION);
        assert_eq!(bundle.author, "a colleague");
        let carried: Vec<&str> = bundle.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            carried,
            ["Collect", "Report"],
            "each one once, and nothing the steps do not run"
        );
        assert_eq!(bundle.plans.len(), 1);
        // the places in the bundle's own list, and the names that bind wherever it lands
        let steps = &bundle.plans[0].steps;
        assert_eq!(
            steps
                .iter()
                .map(|s| s.tool_name.as_str())
                .collect::<Vec<_>>(),
            ["Collect", "Report", "Collect"]
        );
        assert_eq!(
            steps.iter().map(|s| s.tool_index).collect::<Vec<_>>(),
            [0, 1, 0]
        );
        // and it survives being written and read back
        let json = bundle.to_json().expect("the bundle as JSON");
        assert_eq!(
            AutomationBundle::from_json(&json).expect("read back"),
            bundle
        );
        assert!(
            json.contains("\n  \"format_version\""),
            "laid out to be read: {json}"
        );
    }

    /// A pipeline imported into a registry that already has programs of its own runs the
    /// programs it came with, not whatever happens to sit at the places its steps once held.
    #[test]
    fn a_pipeline_imported_into_a_full_registry_still_runs_its_own_programs() {
        let theirs = registry(
            &[
                tool("Collect", "/bin/collect"),
                tool("Report", "/bin/report"),
            ],
            &[plan("Nightly", &["Collect", "Report"])],
        );
        let bundle =
            AutomationBundle::from_plan(&theirs.automation_plans[0], &theirs.external_tools, "");

        // a registry of our own, with three programs already in it and none of them theirs
        let mut mine = registry(
            &[
                tool("Mine one", "/bin/one"),
                tool("Mine two", "/bin/two"),
                tool("Mine three", "/bin/three"),
            ],
            &[plan("Ours", &["Mine two"])],
        );
        let report = bundle.merge_into(&mut mine.external_tools, &mut mine.automation_plans, ConflictPolicy::KeepBoth);

        assert_eq!(
            report.taken(),
            3,
            "two programs and the pipeline: {:?}",
            report.lines()
        );
        let names: Vec<&str> = mine
            .external_tools
            .iter()
            .map(|t| t.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["Mine one", "Mine two", "Mine three", "Collect", "Report"]
        );
        assert_eq!(
            runs_of(&mine),
            vec![
                ("Ours".to_string(), vec!["Mine two".to_string()]),
                (
                    "Nightly".to_string(),
                    vec!["Collect".to_string(), "Report".to_string()]
                ),
            ],
            "every step runs what it names, ours and theirs alike"
        );
        // the places were worked out again for where the programs actually landed
        let arrived = mine
            .automation_plans
            .iter()
            .find(|p| p.name == "Nightly")
            .expect("the pipeline");
        assert_eq!(
            arrived
                .steps
                .iter()
                .map(|s| s.tool_index)
                .collect::<Vec<_>>(),
            [3, 4]
        );
    }

    /// The three ways a name already registered can be settled.
    #[test]
    fn the_conflict_policies_settle_a_name_already_taken_matrix() {
        struct Case {
            policy: ConflictPolicy,
            /// The programs registered afterwards, in order.
            tools: &'static [&'static str],
            /// What the program called "Collect" runs afterwards.
            collect_runs: &'static str,
            /// What the arriving pipeline's one step runs.
            step_runs: &'static str,
            outcome: fn(&MergeOutcome) -> bool,
        }
        let cases = [
            Case {
                policy: ConflictPolicy::Replace,
                tools: &["Collect"],
                collect_runs: "/bin/theirs",
                step_runs: "Collect",
                outcome: |o| *o == MergeOutcome::Replaced,
            },
            Case {
                policy: ConflictPolicy::Skip,
                tools: &["Collect"],
                collect_runs: "/bin/mine",
                step_runs: "Collect",
                outcome: |o| *o == MergeOutcome::Skipped,
            },
            Case {
                policy: ConflictPolicy::KeepBoth,
                tools: &["Collect", "Collect (2)"],
                collect_runs: "/bin/mine",
                step_runs: "Collect (2)",
                outcome: |o| matches!(o, MergeOutcome::Renamed(to) if to == "Collect (2)"),
            },
        ];
        assert_table!(cases, |idx, case| {
            let theirs = registry(
                &[tool("Collect", "/bin/theirs")],
                &[plan("Nightly", &["Collect"])],
            );
            let bundle = AutomationBundle::from_plan(
                &theirs.automation_plans[0],
                &theirs.external_tools,
                "",
            );
            let mut mine = registry(&[tool("Collect", "/bin/mine")], &[]);
            let report = bundle.merge_into(&mut mine.external_tools, &mut mine.automation_plans, case.policy);

            let names: Vec<&str> = mine
                .external_tools
                .iter()
                .map(|t| t.name.as_str())
                .collect();
            assert_eq!(
                names,
                case.tools,
                "case #{idx} ({}): the registry afterwards",
                case.policy.label()
            );
            let collect = mine
                .external_tools
                .iter()
                .find(|t| t.name == "Collect")
                .expect("the one named");
            assert_eq!(
                collect.command,
                case.collect_runs,
                "case #{idx} ({})",
                case.policy.label()
            );
            assert_eq!(
                runs_of(&mine),
                vec![("Nightly".to_string(), vec![case.step_runs.to_string()])],
                "case #{idx} ({}): the arriving step runs the program it arrived with",
                case.policy.label()
            );
            assert!(
                (case.outcome)(&report.tools[0].1),
                "case #{idx} ({}): {:?}",
                case.policy.label(),
                report.lines()
            );
            // the policy words a command line uses are the same three, and read back
            assert_eq!(
                ConflictPolicy::from_word(case.policy.word()),
                Some(case.policy)
            );
        });
        assert_eq!(
            ConflictPolicy::from_word("  REPLACE "),
            Some(ConflictPolicy::Replace),
            "and ignore capitals"
        );
        assert_eq!(ConflictPolicy::from_word("something else"), None);
        // a pipeline whose name is taken is settled the same way
        let theirs = registry(
            &[tool("Collect", "/bin/theirs")],
            &[plan("Nightly", &["Collect"])],
        );
        let bundle =
            AutomationBundle::from_plan(&theirs.automation_plans[0], &theirs.external_tools, "");
        let mut mine = registry(&[], &[plan("Nightly", &[])]);
        bundle.merge_into(&mut mine.external_tools, &mut mine.automation_plans, ConflictPolicy::KeepBoth);
        let plans: Vec<&str> = mine
            .automation_plans
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(plans, ["Nightly", "Nightly (2)"]);
    }

    /// A single program or a single pipeline, pasted out of a settings file, is read as a
    /// bundle of its own rather than refused on a technicality.
    #[test]
    fn a_bare_program_or_pipeline_is_read_as_a_bundle_of_its_own() {
        let one = tool("Collect", "/bin/collect");
        let json = serde_json::to_string(&one).expect("a program as JSON");
        let bundle = AutomationBundle::from_json(&json).expect("a program alone reads");
        assert_eq!(bundle.tools, [one]);
        assert!(bundle.plans.is_empty());
        assert_eq!(bundle.name, "Collect", "named after what it holds");

        let p = plan("Nightly", &["Collect"]);
        let json = serde_json::to_string(&p).expect("a pipeline as JSON");
        let bundle = AutomationBundle::from_json(&json).expect("a pipeline alone reads");
        assert_eq!(bundle.plans, [p]);
        assert!(
            bundle.tools.is_empty(),
            "it carries no programs, so its steps bind to registered ones"
        );

        // and what is not a bundle at all says so
        let cases: [(&str, &str); 5] = [
            ("not json at all", "not JSON"),
            ("[1, 2, 3]", "a JSON object"),
            ("{}", "no programs and no pipelines"),
            (r#"{"tools":[],"plans":[]}"#, "no programs and no pipelines"),
            (
                r#"{"format_version":99,"tools":[{"name":"a","command":"b"}]}"#,
                "does not read",
            ),
        ];
        assert_table!(cases, |idx, (text, says)| {
            let e = AutomationBundle::from_json(text)
                .expect_err(&format!("case #{idx}: {text:?} is no bundle"));
            assert!(
                e.contains(says),
                "case #{idx}: {text:?} said {e:?}, wanted {says:?}"
            );
        });
    }

    /// A step holds the name of the program it runs, so it survives the registry being
    /// reordered and follows that program when it is renamed.
    #[test]
    fn a_step_follows_the_program_it_names() {
        let mut settings = registry(
            &[
                tool("Collect", "/bin/collect"),
                tool("Report", "/bin/report"),
            ],
            &[plan("Nightly", &["Report"])],
        );
        assert_eq!(
            settings.automation_plans[0].steps[0].tool_index, 1,
            "bound to where it sits now"
        );

        // the registry is reordered: the step still runs what it named
        settings.external_tools.swap(0, 1);
        let tools = settings.external_tools.clone();
        bind_steps(&tools, &mut settings.automation_plans);
        assert_eq!(
            settings.automation_plans[0].steps[0].tool_index, 0,
            "pointed at where it moved to"
        );
        assert_eq!(
            runs_of(&settings),
            vec![("Nightly".to_string(), vec!["Report".to_string()])]
        );

        // the program is renamed: the step is carried with it
        rename_in_steps(&mut settings.automation_plans, "Report", "Write the report");
        settings.external_tools[0].name = "Write the report".into();
        let tools = settings.external_tools.clone();
        bind_steps(&tools, &mut settings.automation_plans);
        assert_eq!(
            runs_of(&settings),
            vec![("Nightly".to_string(), vec!["Write the report".to_string()])]
        );
        // renaming to the same thing, or from nothing, changes nothing
        let before = settings.automation_plans.clone();
        rename_in_steps(
            &mut settings.automation_plans,
            "Write the report",
            "Write the report",
        );
        rename_in_steps(&mut settings.automation_plans, "", "Something");
        assert_eq!(settings.automation_plans, before);

        // a step that names nothing -- a plan saved before names were kept -- is read by its
        // place, and gains the name from it
        let mut old = UserSettings {
            external_tools: vec![
                tool("Collect", "/bin/collect"),
                tool("Report", "/bin/report"),
            ],
            automation_plans: vec![AutomationPlan {
                name: "Older".into(),
                steps: vec![PipelineStep {
                    tool_index: 1,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let tools = old.external_tools.clone();
        bind_steps(&tools, &mut old.automation_plans);
        assert_eq!(
            old.automation_plans[0].steps[0].tool_name, "Report",
            "named from where it pointed"
        );
    }

    /// Removed placeholders (`{scheme}`, `{port}`, `{method}`, `{var:KEY}`) are treated as
    /// literal text and never expanded alongside active web placeholders.
    #[test]
    fn removed_placeholders_remain_literal_matrix() {
        let ctx = tool_context(
            "https://shop.test:8443/cart?a=1",
            "POST /cart?a=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "",
        );
        let cases: [(&str, &[&str]); 5] = [
            ("{scheme}://{host}:{port}{path}", &["{scheme}://shop.test:8443:{port}/cart?a=1"]),
            ("-X {method} {url}", &["-X", "{method}", "https://shop.test:8443/cart?a=1"]),
            ("--token {var:TOKEN}", &["--token", "{var:TOKEN}"]),
            ("--plain value", &["--plain", "value"]),
            (r#"-d '{"a":1}'"#, &["-d", r#"{"a":1}"#]),
        ];
        assert_table!(cases, |idx, (template, want)| {
            let argv = fill(&tokenize(template), &ctx, None, None);
            assert_eq!(argv, want, "case #{idx}: {template:?}");
        });
    }

    #[test]
    fn sweep_stale_temp_files_removes_only_automation_handoffs() {
        let dir = std::env::temp_dir().join(format!("fp-sweep-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let req = dir.join("req-123-0-0");
        let proj = dir.join("tmp-123.forge");
        std::fs::write(&req, b"GET / HTTP/1.1").unwrap();
        std::fs::write(&proj, b"sqlite").unwrap();
        let removed = sweep_stale_temp_files_in(&dir, std::time::Duration::ZERO);
        assert_eq!(removed, 1);
        assert!(!req.exists(), "automation handoff removed");
        assert!(proj.exists(), "temporary project file preserved");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn starter_presets_are_runnable_and_do_not_overwrite_user_tools() {
        let presets = starter_presets();
        let commands: Vec<&str> = presets.iter().map(|p| p.command).collect();
        for expected in ["jq", "curl", "ffuf", "nuclei", "sqlmap"] {
            assert!(
                commands.contains(&expected),
                "expected starter preset for {expected:?}, got {commands:?}"
            );
        }
        for preset in &presets {
            let tool = preset.to_tool();
            assert!(tool.is_runnable(), "preset {:?} must be runnable", preset.id);
            assert!(!tool.description.trim().is_empty(), "preset {:?} must have a description", preset.id);
            assert!(TIMEOUT_RANGE.contains(&tool.timeout_secs));
        }

        let jq = presets.iter().find(|p| p.command == "jq").expect("jq preset");
        assert_eq!(jq.to_tool().stdin_mode, ToolStdinMode::JsonEnvelope);

        let ffuf = presets.iter().find(|p| p.command == "ffuf").expect("ffuf preset");
        assert_eq!(ffuf.args, "-u {url}/FUZZ -w /path/to/wordlist.txt");
        assert!(!ffuf.args.contains("{var:"), "ffuf preset should not depend on unset {{var:...}}");
        assert!(!ffuf.description.contains("{var:"), "ffuf description should not reference {{var:...}}");

        // Adding a preset never overwrites an existing user tool with the same name.
        let mut registry = vec![ExternalTool {
            name: jq.name.to_string(),
            command: "/custom/my-jq".into(),
            args: "-r .url".into(),
            ..Default::default()
        }];
        let idx = add_preset_tool(&mut registry, jq);
        assert_eq!(idx, 1);
        assert_eq!(registry.len(), 2);
        assert_eq!(registry[0].command, "/custom/my-jq", "existing tool untouched");
        assert_eq!(registry[0].args, "-r .url", "existing tool args untouched");
        assert_eq!(registry[1].name, format!("{} (2)", jq.name));
        assert_eq!(registry[1].command, "jq");
    }

    #[test]
    fn command_and_stdin_preview_resolves_and_warns_matrix() {
        let full_ctx = tool_context(
            "https://shop.test/cart?id=7",
            "POST /cart?id=7 HTTP/1.1\r\nHost: shop.test\r\n\r\nitem=1",
            "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}",
        );
        let url_only_ctx = tool_context("https://shop.test/cart", "", "");
        let empty_ctx = tool_context("", "", "");

        // 1. jq with captured exchange #1518
        let jq = starter_presets()
            .into_iter()
            .find(|p| p.command == "jq")
            .unwrap()
            .to_tool();
        let prev = preview_tool_command(&jq, &full_ctx, Some(1518));
        assert_eq!(prev.command_line, "jq .");
        assert_eq!(prev.stdin_summary.as_deref(), Some("JSON envelope from #1518"));
        assert_eq!(prev.severity, PreviewSeverity::Ok);
        assert!(prev.warning.is_none(), "unexpected warning: {:?}", prev.warning);

        // 2. curl with captured exchange
        let curl = starter_presets()
            .into_iter()
            .find(|p| p.command == "curl")
            .unwrap()
            .to_tool();
        let prev = preview_tool_command(&curl, &full_ctx, Some(1518));
        assert_eq!(prev.command_line, "curl -i -s https://shop.test/cart?id=7");
        assert!(prev.stdin_summary.is_none());
        assert_eq!(prev.severity, PreviewSeverity::Ok);

        // 3. Empty target URL warns clearly
        let prev = preview_tool_command(&curl, &empty_ctx, None);
        assert_eq!(prev.severity, PreviewSeverity::Warning);
        assert!(prev.warning.as_deref().is_some_and(|w| w.contains("target")));

        // 4. RawRequest stdin with URL-only context warns about empty stdin
        let raw_req_tool = ExternalTool {
            name: "Inspect raw".into(),
            command: "cat".into(),
            args: String::new(),
            stdin_mode: ToolStdinMode::RawRequest,
            ..Default::default()
        };
        let prev = preview_tool_command(&raw_req_tool, &url_only_ctx, None);
        assert_eq!(prev.severity, PreviewSeverity::Warning);
        assert!(prev.stdin_summary.as_deref().is_some_and(|s| s.contains("empty")));
        assert!(prev.warning.as_deref().is_some_and(|w| w.contains("empty")));

        // 5. {req_file} with URL-only context warns about empty request file
        let sqlmap = starter_presets()
            .into_iter()
            .find(|p| p.command == "sqlmap")
            .unwrap()
            .to_tool();
        let prev = preview_tool_command(&sqlmap, &url_only_ctx, None);
        assert_eq!(prev.command_line, "sqlmap -r <req_file> --batch");
        assert_eq!(prev.severity, PreviewSeverity::Warning);
        assert!(prev.warning.as_deref().is_some_and(|w| w.contains("{req_file}")));

        // 6. Standalone tool using {prev_out_file} warns
        let prev_out_tool = ExternalTool {
            name: "Consumer".into(),
            command: "grep".into(),
            args: "token {prev_out_file}".into(),
            ..Default::default()
        };
        let prev = preview_tool_command(&prev_out_tool, &full_ctx, Some(1));
        assert_eq!(prev.severity, PreviewSeverity::Warning);
        assert!(prev.warning.as_deref().is_some_and(|w| w.contains("{prev_out_file}")));

        // 7. Missing executable is an error
        let blank_tool = ExternalTool { name: "Broken".into(), ..Default::default() };
        let prev = preview_tool_command(&blank_tool, &full_ctx, Some(1));
        assert_eq!(prev.severity, PreviewSeverity::Error);
    }

    #[test]
    fn insert_placeholder_handles_spacing_and_equals() {
        let cases = [
            ("", "{url}", "{url}"),
            ("-u", "{url}", "-u {url}"),
            ("-u ", "{url}", "-u {url}"),
            ("--url=", "{url}", "--url={url}"),
            ("-r {req_file}", "{host}", "-r {req_file} {host}"),
        ];
        assert_table!(cases, |idx, (initial, token, expected)| {
            let mut buf = initial.to_string();
            insert_placeholder(&mut buf, token);
            assert_eq!(buf, expected, "case #{idx}: {initial:?} + {token:?}");
        });
    }

    #[test]
    fn insert_placeholder_at_cursor_handles_mid_text_selection_quotes_and_utf8() {
        // 1. Insert verbatim inside double quotes without extra spaces
        let mut buf = r#"-H "Host: ""#.to_string();
        let pos = insert_placeholder_at_cursor(&mut buf, "{host}", Some((10, 10)));
        assert_eq!(buf, r#"-H "Host: {host}""#);
        assert_eq!(pos, 16);

        // 2. Insert verbatim right after a prefix (no unwanted space)
        let mut buf = "FUZZ.".to_string();
        let pos = insert_placeholder_at_cursor(&mut buf, "{host}", Some((5, 5)));
        assert_eq!(buf, "FUZZ.{host}");
        assert_eq!(pos, 11);

        // 3. Insert in the middle of existing arguments
        let mut buf = "-i  -s".to_string();
        let pos = insert_placeholder_at_cursor(&mut buf, "{url}", Some((3, 3)));
        assert_eq!(buf, "-i {url} -s");
        assert_eq!(pos, 8);

        // 4. Replace selected range (both forward and reversed selection)
        let mut buf = "-u OLD_URL -v".to_string();
        let pos = insert_placeholder_at_cursor(&mut buf, "{url}", Some((3, 10)));
        assert_eq!(buf, "-u {url} -v");
        assert_eq!(pos, 8);

        let mut buf_rev = "-u OLD_URL -v".to_string();
        let pos_rev = insert_placeholder_at_cursor(&mut buf_rev, "{url}", Some((10, 3)));
        assert_eq!(buf_rev, "-u {url} -v");
        assert_eq!(pos_rev, 8);

        // 5. UTF-8 multi-byte character index safety
        let mut utf8 = "-H \"X-Café: \" -v".to_string();
        // Characters: "-H \"X-Café: " is 12 chars before the closing quote
        let pos_utf8 = insert_placeholder_at_cursor(&mut utf8, "{host}", Some((12, 12)));
        assert_eq!(utf8, "-H \"X-Café: {host}\" -v");
        assert_eq!(pos_utf8, 18);

        // 6. None falls back to space-separated append at the end
        let mut fallback = "-u".to_string();
        let pos_fb = insert_placeholder_at_cursor(&mut fallback, "{url}", None);
        assert_eq!(fallback, "-u {url}");
        assert_eq!(pos_fb, "-u {url}".chars().count());
    }

    #[test]
    fn pipeline_flow_and_step_preview_track_prev_out_file() {
        let tools = vec![
            ExternalTool {
                name: "Fetch".into(),
                command: "curl".into(),
                args: "-s {url}".into(),
                ..Default::default()
            },
            ExternalTool {
                name: "Parse".into(),
                command: "jq".into(),
                args: ". {prev_out_file}".into(),
                ..Default::default()
            },
            ExternalTool {
                name: "Report".into(),
                command: "python3".into(),
                args: "report.py".into(),
                ..Default::default()
            },
        ];
        let plan = AutomationPlan {
            name: "Fetch and parse".into(),
            description: String::new(),
            steps: vec![
                PipelineStep { tool_name: "Fetch".into(), ..Default::default() },
                PipelineStep { tool_name: "Parse".into(), ..Default::default() },
                PipelineStep {
                    tool_name: "Report".into(),
                    args_override: "report.py --in {prev_out_file}".into(),
                    ..Default::default()
                },
            ],
        };

        assert!(!pipeline_step_uses_prev_out(&plan.steps[0], &tools));
        assert!(pipeline_step_uses_prev_out(&plan.steps[1], &tools), "from tool default args");
        assert!(pipeline_step_uses_prev_out(&plan.steps[2], &tools), "from step args_override");

        let chain = pipeline_chain_nodes(&plan, &tools);
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].label, "Fetch");
        assert!(!chain[0].reads_prev_out);
        assert_eq!(chain[1].label, "Parse");
        assert!(chain[1].reads_prev_out);
        assert_eq!(chain[2].label, "Report");
        assert!(chain[2].reads_prev_out);

        let ctx = tool_context("https://shop.test/api", "GET /api HTTP/1.1\r\n\r\n", "");
        let step2_preview = preview_pipeline_step(&plan.steps[1], 1, &tools, &ctx, Some(9));
        assert_eq!(step2_preview.command_line, "jq . <step_1_stdout>");
        assert_eq!(step2_preview.severity, PreviewSeverity::Ok);

        // Missing tool in pipeline step produces Error preview
        let missing = PipelineStep { tool_name: "Ghost".into(), ..Default::default() };
        let missing_preview = preview_pipeline_step(&missing, 0, &tools, &ctx, None);
        assert_eq!(missing_preview.severity, PreviewSeverity::Error);
    }

    #[test]
    fn append_terminal_text_handles_cr_overwrites_and_crlf() {
        let mut buf = String::new();
        let mut pending_cr = false;

        // In-place progress overwrite within a single chunk
        append_terminal_text(&mut buf, &mut pending_cr, "Downloading 10%\rDownloading 50%\rDownloading 100%\n");
        assert_eq!(buf, "Downloading 100%\n");
        assert!(!pending_cr);

        // CRLF stays a normal newline without erasing the line
        append_terminal_text(&mut buf, &mut pending_cr, "line two\r\n");
        assert_eq!(buf, "Downloading 100%\nline two\n");
        assert!(!pending_cr);

        // Split CRLF across chunk boundary: chunk 1 ends with '\r', chunk 2 starts with '\n'
        append_terminal_text(&mut buf, &mut pending_cr, "line three\r");
        assert_eq!(buf, "Downloading 100%\nline two\nline three");
        assert!(pending_cr);
        append_terminal_text(&mut buf, &mut pending_cr, "\nline four");
        assert_eq!(buf, "Downloading 100%\nline two\nline three\nline four");
        assert!(!pending_cr);

        // Split overwrite across chunk boundary: chunk 1 ends with '\r', chunk 2 overwrites current line
        append_terminal_text(&mut buf, &mut pending_cr, "\r");
        assert!(pending_cr);
        append_terminal_text(&mut buf, &mut pending_cr, "replaced four\n");
        assert_eq!(buf, "Downloading 100%\nline two\nline three\nreplaced four\n");
        assert!(!pending_cr);
    }

    #[test]
    fn combined_stream_preserves_chronological_order_and_command_line() {
        let runs = RunLog::default();
        let ctx = tool_context("https://example.test/", "", "");
        let id = runs.begin("Demo", RunOrigin::Program("Demo".into()), &ctx);
        runs.set_command_line(id, "demo --url https://example.test/");
        runs.append_stdout(id, "out-1\n");
        runs.append_stderr(id, "err-1\n");
        runs.append_stdout(id, "step 1\rstep 2\n");
        runs.append_stderr(id, "err-2\n");

        let run = runs.get(id).expect("run recorded");
        assert_eq!(run.command_line, "demo --url https://example.test/");
        assert_eq!(run.stdout, "out-1\nstep 2\n");
        assert_eq!(run.stderr, "err-1\nerr-2\n");
        assert_eq!(run.combined, "out-1\nerr-1\nstep 2\nerr-2\n");
    }

    #[test]
    fn color_env_overrides_respects_findings_import_and_user_env() {
        let empty_env = |_: &str| None;
        // Normal run: both FORCE_COLOR and CLICOLOR_FORCE enabled
        assert_eq!(
            color_env_overrides(false, empty_env),
            vec![("FORCE_COLOR", "1"), ("CLICOLOR_FORCE", "1")]
        );
        // Findings import run: never force ANSI color into JSON stdout
        assert!(color_env_overrides(true, empty_env).is_empty());
        // Preserve explicit user override for FORCE_COLOR
        let user_force = |k: &str| (k == "FORCE_COLOR").then(|| "0".to_string());
        assert_eq!(
            color_env_overrides(false, user_force),
            vec![("CLICOLOR_FORCE", "1")]
        );
        // Respect NO_COLOR
        let no_color = |k: &str| (k == "NO_COLOR").then(|| "1".to_string());
        assert!(color_env_overrides(false, no_color).is_empty());
    }

    #[test]
    fn execute_records_command_line_combined_and_conditional_force_color() {
        let dir = std::env::temp_dir().join(format!("fp-tier1-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        #[cfg(unix)]
        let mut tool = {
            std::fs::create_dir_all(&dir).unwrap();
            let script = dir.join("color_probe.sh");
            std::fs::write(
                &script,
                "printf 'fc=%s\\n' \"${FORCE_COLOR:-unset}\"\nprintf 'err-line\\n' >&2\n",
            )
            .unwrap();
            ExternalTool {
                name: "color_probe".into(),
                command: "/bin/sh".into(),
                args: format!("\"{}\" {{url}}", script.display()),
                ..Default::default()
            }
        };
        #[cfg(windows)]
        let mut tool = {
            std::fs::create_dir_all(&dir).unwrap();
            let script = dir.join("color_probe.ps1");
            std::fs::write(
                &script,
                "Write-Output \"fc=$($env:FORCE_COLOR)\"\n[Console]::Error.WriteLine('err-line')\n",
            )
            .unwrap();
            ExternalTool {
                name: "color_probe".into(),
                command: "powershell".into(),
                args: format!(
                    "-NoProfile -ExecutionPolicy Bypass -File \"{}\" {{url}}",
                    script.display()
                ),
                ..Default::default()
            }
        };
        let ctx = tool_context("https://probe.test/path", "", "");

        // Normal run (import_findings = false): sets FORCE_COLOR=1, populates command_line & combined
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin(&tool.name, RunOrigin::Program(tool.name.clone()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("normal run");
        assert_eq!(run.status, RunStatus::Succeeded);
        assert!(
            run.command_line.contains("https://probe.test/path"),
            "resolved command_line should contain target URL: {:?}",
            run.command_line
        );
        assert!(
            run.combined.contains("fc=") && run.combined.contains("err-line"),
            "combined should contain stdout and stderr: {:?}",
            run.combined
        );
        if std::env::var_os("NO_COLOR").is_none() && std::env::var_os("FORCE_COLOR").is_none() {
            assert!(
                run.stdout.contains("fc=1"),
                "expected FORCE_COLOR=1 on non-findings run, got {:?}",
                run.stdout
            );
        }

        // Findings import run (import_findings = true): must not force FORCE_COLOR
        tool.import_findings = true;
        let (runs2, events2) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id2 = runs2.begin(&tool.name, RunOrigin::Program(tool.name.clone()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs2, id2, &events2);
        let run2 = runs2.get(id2).expect("findings run");
        if std::env::var_os("FORCE_COLOR").is_none() {
            assert!(
                !run2.stdout.contains("fc=1"),
                "findings run must not force FORCE_COLOR=1, got {:?}",
                run2.stdout
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_terminal_invocation_linux_macos_windows_matrix() {
        let req = std::path::PathBuf::from("/tmp/req-1.txt");
        let stdin = std::path::PathBuf::from("/tmp/stdin-1.json");
        let cleanup = vec![req.clone(), stdin.clone()];
        let argv = vec!["-r".to_string(), "/tmp/req-1.txt".to_string()];

        // 1. Linux with $TERMINAL=gnome-terminal uses `--`
        let spec = TerminalLaunchSpec {
            program: "sqlmap",
            argv: &argv,
            stdin_file: Some(&stdin),
            cleanup_files: &cleanup,
            macos_script_path: None,
            os: TargetOs::Linux,
            env_terminal: Some("gnome-terminal"),
        };
        let inv = build_terminal_invocation(&spec, |bin| bin == "gnome-terminal").expect("gnome-terminal");
        assert_eq!(inv.program, "gnome-terminal");
        assert_eq!(inv.args[0], "--");
        assert_eq!(inv.args[1], "sh");
        assert_eq!(inv.args[2], "-c");
        assert!(inv.args[3].contains("trap cleanup EXIT"), "script cleans up on exit: {}", inv.args[3]);
        assert!(inv.args[3].contains("/tmp/req-1.txt"));
        assert!(inv.args[3].contains("< /tmp/stdin-1.json"));

        // 2. Linux fallback prefers wezterm -> konsole -> xterm in order
        let spec_fallback = TerminalLaunchSpec {
            env_terminal: None,
            ..spec
        };
        let inv_wez = build_terminal_invocation(&spec_fallback, |bin| bin == "wezterm" || bin == "xterm")
            .expect("wezterm fallback");
        assert_eq!(inv_wez.program, "wezterm");
        assert_eq!(&inv_wez.args[..2], &["start", "--"]);

        let inv_xterm = build_terminal_invocation(&spec_fallback, |bin| bin == "xterm")
            .expect("xterm fallback");
        assert_eq!(inv_xterm.program, "xterm");
        assert_eq!(inv_xterm.args[0], "-e");

        let err_none = build_terminal_invocation(&spec_fallback, |_| false).unwrap_err();
        assert!(err_none.contains("$TERMINAL"));

        // 3. macOS builds `open -a Terminal <script.command>` with self-cleaning trap
        let mac_script = std::path::PathBuf::from("/tmp/term-1.command");
        let spec_mac = TerminalLaunchSpec {
            os: TargetOs::MacOs,
            macos_script_path: Some(&mac_script),
            env_terminal: None,
            ..spec
        };
        let inv_mac = build_terminal_invocation(&spec_mac, |_| false).expect("macOS Terminal.app");
        assert_eq!(inv_mac.program, "open");
        assert_eq!(inv_mac.args, vec!["-a", "Terminal", "/tmp/term-1.command"]);
        let (path, body) = inv_mac.launcher_script.expect("macOS launcher script");
        assert_eq!(path, mac_script);
        assert!(body.starts_with("#!/bin/sh\n"));
        assert!(body.contains("/tmp/term-1.command"), "macOS script cleans itself up");
        assert!(body.contains("/tmp/req-1.txt"), "macOS script cleans req_file");

        // 4. Windows prefers wt.exe, then pwsh.exe, then powershell.exe, then cmd.exe
        let spec_win = TerminalLaunchSpec {
            os: TargetOs::Windows,
            macos_script_path: None,
            env_terminal: None,
            ..spec
        };
        let inv_wt = build_terminal_invocation(&spec_win, |b| b == "wt.exe" || b == "powershell.exe")
            .expect("wt.exe");
        assert_eq!(inv_wt.program, "wt.exe");
        assert_eq!(inv_wt.args[0], "new-tab");
        assert!(inv_wt.args.contains(&"-EncodedCommand".to_string()));
        let decoded_wt = {
            let bytes = forgeproxy_core::codec::base64_decode(inv_wt.args.last().unwrap());
            let u16s: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&u16s).expect("valid UTF-16LE")
        };
        assert!(decoded_wt.contains("Remove-Item"), "decoded wt script: {decoded_wt}");

        let inv_ps = build_terminal_invocation(&spec_win, |b| b == "powershell.exe")
            .expect("powershell.exe");
        assert_eq!(inv_ps.program, "powershell.exe");
        assert!(inv_ps.args.contains(&"-EncodedCommand".to_string()));
        let decoded_ps = {
            let bytes = forgeproxy_core::codec::base64_decode(inv_ps.args.last().unwrap());
            let u16s: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&u16s).expect("valid UTF-16LE")
        };
        assert!(decoded_ps.contains("finally"), "decoded ps script: {decoded_ps}");

        let inv_cmd = build_terminal_invocation(&spec_win, |_| false).expect("cmd.exe fallback");
        assert_eq!(inv_cmd.program, "cmd.exe");
        assert_eq!(inv_cmd.args[0], "/k");
        assert!(inv_cmd.args[1].contains("del /f /q"));
    }

    #[test]
    fn detached_temp_files_survive_prepare_and_clean_up_on_exit() {
        let tool = ExternalTool {
            name: "Interactive inspect".into(),
            command: "less".into(),
            args: "{req_file} {res_file}".into(),
            stdin_mode: ToolStdinMode::JsonEnvelope,
            interactive: true,
            ..Default::default()
        };
        let ctx = tool_context(
            "https://example.test/login",
            "GET /login HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nhi",
        );

        let (req_file, res_file, stdin_file, created) =
            prepare_detached_temp_files(&tool, &ctx).expect("prepare detached temp files");
        assert!(req_file.is_some());
        assert!(res_file.is_some());
        assert!(stdin_file.is_some());
        assert_eq!(created.len(), 3);
        for path in &created {
            assert!(path.exists(), "temp file must stay on disk after prepare: {path:?}");
        }

        register_detached_temp_files(created.clone());
        for path in &created {
            assert!(path.exists(), "temp file must remain until exit cleanup: {path:?}");
        }

        let removed = cleanup_detached_temp_files();
        assert!(removed >= 3, "expected at least 3 detached files removed, got {removed}");
        for path in &created {
            assert!(!path.exists(), "temp file should be removed on app exit: {path:?}");
        }
    }

    #[test]
    fn external_tool_interactive_defaults_false_for_legacy_json() {
        let legacy = r#"{"name":"curl","command":"curl","args":"{url}"}"#;
        let tool: ExternalTool = serde_json::from_str(legacy).expect("legacy ExternalTool JSON");
        assert!(!tool.interactive);
    }

    #[test]
    fn shell_style_tokenizer_handles_quotes_escapes_and_placeholders() {
        let cases: [(&str, Vec<&str>); 10] = [
            (
                r#"-H "Authorization: Bearer token" -X POST"#,
                vec!["-H", "Authorization: Bearer token", "-X", "POST"],
            ),
            (
                r#"-d '{"key":"val"}'"#,
                vec!["-d", r#"{"key":"val"}"#],
            ),
            (
                r#"-d "{\"key\":\"val\"}""#,
                vec!["-d", r#"{"key":"val"}"#],
            ),
            (
                r#"--match hello\ world --next"#,
                vec!["--match", "hello world", "--next"],
            ),
            (
                r#"--quote \"hi\" --single \'ok\'"#,
                vec!["--quote", "\"hi\"", "--single", "'ok'"],
            ),
            (
                r#"--slash a\\b --in-dq "a\\b""#,
                vec!["--slash", r"a\b", "--in-dq", r"a\b"],
            ),
            (
                r#"-w C:\wordlists\common.txt"#,
                vec!["-w", r"C:\wordlists\common.txt"],
            ),
            (
                r#"-H "Host: {host}" -d '{"url":"{url}"}'"#,
                vec!["-H", "Host: {host}", "-d", r#"{"url":"{url}"}"#],
            ),
            (
                r#"foo"bar baz"'qux'"#,
                vec!["foobar bazqux"],
            ),
            (
                r#"--empty '' "" --end"#,
                vec!["--empty", "", "", "--end"],
            ),
        ];
        assert_table!(cases, |idx, (template, want)| {
            assert_eq!(tokenize(template), want, "case #{idx}: {template:?}");
        });
    }

    #[test]
    fn unclosed_quotes_surface_error_in_preview_and_execution() {
        let ctx = tool_context("https://shop.test/api", "", "");
        for bad_args in [r#"-H "Authorization: Bearer"#, r#"-d '{"a":1}"#] {
            let tool = ExternalTool {
                name: "BadQuotes".into(),
                command: "curl".into(),
                args: bad_args.into(),
                ..Default::default()
            };
            let prev = preview_tool_command(&tool, &ctx, None);
            assert_eq!(
                prev.severity,
                PreviewSeverity::Error,
                "unclosed quote {bad_args:?} must be PreviewSeverity::Error"
            );
            assert!(
                prev.warning
                    .as_deref()
                    .is_some_and(|w| w.to_ascii_lowercase().contains("unclosed")),
                "expected unclosed quote error in preview warning, got {:?}",
                prev.warning
            );

            let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
            let id = runs.begin(&tool.name, RunOrigin::Program(tool.name.clone()), &ctx);
            run_tool_blocking(&tool, &ctx, &runs, id, &events);
            let run = runs.get(id).expect("run recorded");
            assert_eq!(run.status, RunStatus::Failed);
            assert!(
                run.stderr.to_ascii_lowercase().contains("unclosed"),
                "expected unclosed quote error in stderr, got {:?}",
                run.stderr
            );
        }
    }

    #[test]
    fn manual_url_context_defaults_method_to_get_and_path_to_root() {
        let manual = tool_context("https://example.test", "", "");
        assert_eq!(manual.method, "GET");
        assert_eq!(manual.path, "/");

        let curl = starter_presets()
            .into_iter()
            .find(|p| p.command == "curl")
            .unwrap()
            .to_tool();
        assert_eq!(curl.args, "-i -s {url}");
        let prev = preview_tool_command(&curl, &manual, None);
        assert_eq!(prev.command_line, "curl -i -s https://example.test");

        // Captured exchange still uses the real captured method and path.
        let captured = tool_context(
            "https://example.test/api/v1?a=1&b=2",
            "DELETE /api/v1?a=1&b=2 HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "",
        );
        assert_eq!(captured.method, "DELETE");
        assert_eq!(captured.path, "/api/v1?a=1&b=2");
    }

    #[test]
    fn command_preview_quotes_special_args_and_escapes_backslashes() {
        let ctx = tool_context("https://shop.test/items?a=1&b=2", "", "");
        let tool = ExternalTool {
            name: "Probe".into(),
            command: "curl".into(),
            args: r#"-H "Host: {host}" -H "X-Quote: it's \"ok\"\\" {url}"#.into(),
            ..Default::default()
        };
        let prev = preview_tool_command(&tool, &ctx, None);
        assert_eq!(prev.severity, PreviewSeverity::Ok);
        // Must round-trip back to the exact argv passed to Command::args
        let expected_argv = fill(&tokenize(&tool.args), &ctx, None, None);
        let reparsed = tokenize(&prev.command_line);
        assert_eq!(reparsed[0], "curl");
        assert_eq!(&reparsed[1..], expected_argv.as_slice());
        // Query string with `&` should be quoted in display preview
        assert!(
            prev.command_line.contains("'https://shop.test/items?a=1&b=2'"),
            "expected query URL with & to be quoted in preview: {}",
            prev.command_line
        );
    }

    #[test]
    fn missing_executable_reports_actionable_path_message() {
        let missing = ExternalTool {
            name: "Nuclei".into(),
            command: "forgeproxy-definitely-missing-bin".into(),
            args: "-u {url}".into(),
            ..Default::default()
        };
        let ctx = tool_context("https://example.test", "", "");
        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin(&missing.name, RunOrigin::Program(missing.name.clone()), &ctx);
        run_tool_blocking(&missing, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("run recorded");
        assert_eq!(run.status, RunStatus::Failed);
        assert!(
            run.stderr.contains("forgeproxy-definitely-missing-bin")
                && run.stderr.contains("not found in PATH")
                && run.stderr.contains("Browse..."),
            "expected actionable NotFound message, got {:?}",
            run.stderr
        );
    }

    #[test]
    fn windows_terminal_uses_encoded_command_and_safe_cmd_quoting() {
        let argv = vec![
            "-H".to_string(),
            "Authorization: Bearer a;b&c$HOME`id`\"q\"'s'".to_string(),
            "https://shop.test/?a=1&b=2%20c".to_string(),
        ];
        let spec_wt = TerminalLaunchSpec {
            program: "curl",
            argv: &argv,
            stdin_file: None,
            cleanup_files: &[],
            macos_script_path: None,
            os: TargetOs::Windows,
            env_terminal: None,
        };
        let inv_wt = build_terminal_invocation(&spec_wt, |b| b == "wt.exe" || b == "pwsh.exe")
            .expect("wt.exe");
        assert!(
            inv_wt.args.contains(&"-EncodedCommand".to_string()),
            "wt.exe should pass PowerShell -EncodedCommand to avoid semicolon splitting: {:?}",
            inv_wt.args
        );
        let encoded = inv_wt.args.last().expect("encoded payload");
        assert!(
            !encoded.contains(';'),
            "encoded PowerShell payload must not contain raw semicolons: {encoded}"
        );

        // cmd_quote handles %, embedded ", and trailing \
        let q_pct = super::terminal::cmd_quote("https://x.test/?a=1&b=2%20c");
        assert!(!q_pct.contains("%20") || q_pct.contains("^%"), "cmd_quote must escape %: {q_pct}");
        let q_bs = super::terminal::cmd_quote(r#"C:\dir with space\"#);
        assert!(q_bs.ends_with(r#"\\""#), "cmd_quote must double trailing backslash before closing quote: {q_bs}");

        // powershell_single_quote escapes Unicode smart single quotes too
        let ps_q = super::terminal::powershell_single_quote("it\u{2019}s");
        assert_eq!(ps_q, "'it\u{2019}\u{2019}s'");
    }

    #[test]
    fn sweep_stale_temp_files_also_cleans_pipeline_step_handoffs() {
        let dir = std::env::temp_dir().join(format!("fp-sweep-step-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let step_file = dir.join("step1-123-0-0");
        std::fs::write(&step_file, b"output").unwrap();
        let removed = sweep_stale_temp_files_in(&dir, std::time::Duration::ZERO);
        assert_eq!(removed, 1);
        assert!(!step_file.exists(), "pipeline step handoff should be swept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_truncation_keeps_recent_output_single_banner_and_preserves_cr_overwrites() {
        let runs = RunLog::default();
        let ctx = tool_context("https://example.test/", "", "");
        let id = runs.begin("Verbose", RunOrigin::Program("Verbose".into()), &ctx);

        // Emit > MAX_STREAM_KEPT of early banner/noise lines followed by a final summary line.
        let noise_line = format!("{}\n", "x".repeat(200));
        for _ in 0..220 {
            runs.append_stdout(id, &noise_line);
        }
        runs.append_stdout(id, "progress 10%\rprogress 100%\nFINAL_SUMMARY_HIT\n");

        let run = runs.get(id).expect("run recorded");
        assert!(
            run.stdout.len() <= MAX_STREAM_KEPT,
            "stdout must stay within MAX_STREAM_KEPT ({} > {MAX_STREAM_KEPT})",
            run.stdout.len()
        );
        assert!(
            run.stdout.contains("FINAL_SUMMARY_HIT"),
            "tail truncation must preserve recent output/summary"
        );
        assert!(
            run.stdout.contains("progress 100%") && !run.stdout.contains("progress 10%"),
            "CR overwrite must still work after truncation"
        );
        assert_eq!(
            run.stdout.matches("[earlier output truncated]\n").count(),
            1,
            "truncation banner must appear once, never repeated per chunk"
        );
    }

    #[test]
    fn ffuf_url_slash_normalization_avoids_double_slash_without_breaking_paths() {
        let ffuf = starter_presets()
            .into_iter()
            .find(|p| p.command == "ffuf")
            .expect("ffuf preset")
            .to_tool();

        let cases = [
            ("https://shop.test/", "https://shop.test/FUZZ"),
            ("https://shop.test", "https://shop.test/FUZZ"),
            ("https://shop.test/api", "https://shop.test/api/FUZZ"),
            ("https://shop.test/api/", "https://shop.test/api/FUZZ"),
        ];
        for (url, expected_target) in cases {
            let ctx = tool_context(url, "", "");
            let argv = fill(&tokenize(&ffuf.args), &ctx, None, None);
            assert_eq!(
                argv[1], expected_target,
                "url {url:?} should resolve to {expected_target:?}, got {argv:?}"
            );
        }

        // Standalone {url} without trailing `/...` stays untouched.
        let ctx_root = tool_context("https://shop.test/", "", "");
        let curl_argv = fill(&tokenize("-i -s {url}"), &ctx_root, None, None);
        assert_eq!(curl_argv[2], "https://shop.test/");
    }

    #[test]
    fn pipeline_notes_stay_out_of_stdout_and_interactive_steps_warn() {
        let runs = RunLog::default();
        let ctx = tool_context("https://shop.test/", "", "");
        let id = runs.begin("Pipe", RunOrigin::Pipeline("Pipe".into()), &ctx);
        runs.note(id, "Step 1 of 2: Fetch");
        runs.set_command_line(id, "curl -i -s https://shop.test/");
        runs.append_stdout(id, "body-from-step-1\n");
        runs.note(id, "Step 2 of 2: Parse");
        runs.set_command_line(id, "jq . /tmp/step1");
        runs.append_stdout(id, "parsed-from-step-2\n");

        let run = runs.get(id).expect("pipeline run");
        assert_eq!(
            run.stdout, "body-from-step-1\nparsed-from-step-2\n",
            "RunLog::note must stay out of raw stdout"
        );
        assert!(
            run.combined.contains("Step 1 of 2: Fetch")
                && run.combined.contains("Step 2 of 2: Parse"),
            "Combined stream must retain pipeline notes: {:?}",
            run.combined
        );
        assert_eq!(
            run.command_lines,
            vec![
                "curl -i -s https://shop.test/".to_string(),
                "jq . /tmp/step1".to_string(),
            ],
            "all pipeline step command lines must be preserved in order"
        );
        assert!(
            run.combined_segments
                .iter()
                .any(|s| s.stream == ConsoleStream::Note && s.text.contains("Step 1 of 2: Fetch")),
            "Combined segments must tag pipeline notes as ConsoleStream::Note"
        );

        // Interactive tool inside a pipeline warns in preview.
        let interactive_tool = ExternalTool {
            name: "TUI".into(),
            command: "less".into(),
            args: "{req_file}".into(),
            interactive: true,
            ..Default::default()
        };
        let step = PipelineStep {
            tool_name: "TUI".into(),
            ..Default::default()
        };
        let prev = preview_pipeline_step(&step, 0, &[interactive_tool], &ctx, Some(1));
        assert_eq!(prev.severity, PreviewSeverity::Warning);
        assert!(
            prev.warning
                .as_deref()
                .is_some_and(|w| w.to_ascii_lowercase().contains("interactive") && w.contains("piped")),
            "expected interactive-in-pipeline warning, got {:?}",
            prev.warning
        );
    }
}
