use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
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

    /// Every placeholder advertised is one `fill_with_files` actually replaces, so the
    /// list shown to the user cannot drift from what works.
    #[test]
    fn every_advertised_placeholder_is_filled_in() {
        let ctx = ToolContext {
            url: "https://shop.test:8443/cart?a=1".into(),
            origin: "https://shop.test:8443".into(),
            scheme: "https".into(),
            host: "shop.test:8443".into(),
            port: "8443".into(),
            method: "POST".into(),
            path: "/cart?a=1".into(),
            request: "POST /cart?a=1 HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1".into(),
            response: "HTTP/1.1 200 OK\r\n\r\nok".into(),
            selection: "selected-token".into(),
            proxy_url: "http://127.0.0.1:8080".into(),
            ca_cert_path: "/tmp/ca.crt".into(),
            urls: vec!["https://shop.test:8443/cart".into()],
            hosts: vec!["https://shop.test:8443".into()],
        };
        assert_eq!(
            PLACEHOLDERS.map(|(t, _)| t),
            [
                "{url}",
                "{origin}",
                "{host}",
                "{path}",
                "{req_file}",
                "{res_file}",
                "{selection}",
                "{proxy}",
                "{ca_cert}",
                "{urls_file}",
                "{hosts_file}",
            ]
        );
        let files = FillFiles {
            req_file: Some("/tmp/req"),
            res_file: Some("/tmp/res"),
            urls_file: Some("/tmp/urls"),
            hosts_file: Some("/tmp/hosts"),
        };
        for (token, _) in PLACEHOLDERS {
            let argv = fill_with_files(&tokenize(token), &ctx, files);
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
            "{prev_out_file}",
            "{var:KEY}",
            "{var:TOKEN}",
            "{not_a_placeholder}",
        ] {
            let argv = fill_with_files(&tokenize(literal), &ctx, files);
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
            std::fs::read_dir(crate::paths::data_dir().join("tmp"))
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
    fn run_log_snapshot_meta_rev_is_newest_first_and_matches_full_runs() {
        let log = RunLog::new(None);
        let ctx1 = ToolContext { url: "https://a.test/1".into(), ..Default::default() };
        let ctx2 = ToolContext { url: "https://b.test/2".into(), ..Default::default() };
        let id1 = log.begin("tool-a", RunOrigin::Program("tool-a".into()), &ctx1);
        log.append_stdout(id1, "large stdout 1");
        let id2 = log.begin("tool-b", RunOrigin::Program("tool-b".into()), &ctx2);
        log.finish(id2, RunStatus::Failed, Some(2), 1500);

        let meta = log.snapshot_meta_rev();
        assert_eq!(meta.len(), 2);
        assert_eq!(meta[0].id, id2);
        assert_eq!(meta[0].label, "tool-b");
        assert_eq!(meta[0].target_url, "https://b.test/2");
        assert_eq!(meta[0].status_text(), "Failed (2)");
        assert_eq!(meta[0].elapsed_text(), "1.5 s");
        assert_eq!(meta[1].id, id1);
        assert_eq!(meta[1].status_text(), "Running");
        assert_eq!(log.get(id1).unwrap().stdout, "large stdout 1");
    }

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

        // "critical" in ForgeJSON maps to Severity::Critical
        let crit = parse_findings(r#"[{"title":"RCE","severity":"critical"}]"#, &ctx).expect("reads");
        assert_eq!(crit[0].severity, Severity::Critical);
    }

    /// Severity and confidence names are read whatever their case, and a word this build does
    /// not know falls back rather than costing the finding.
    #[test]
    fn severity_and_confidence_names_are_normalised_matrix() {
        let severities: [(&str, Severity); 13] = [
            ("critical", Severity::Critical),
            ("CRITICAL", Severity::Critical),
            ("  Critical  ", Severity::Critical),
            ("high", Severity::High),
            ("HIGH", Severity::High),
            ("  High  ", Severity::High),
            ("medium", Severity::Medium),
            ("Medium", Severity::Medium),
            ("low", Severity::Low),
            ("info", Severity::Info),
            ("information", Severity::Info),
            ("INFORMATION", Severity::Info),
            ("something else entirely", Severity::Info),
        ];
        assert_table!(severities, |idx, (name, want)| {
            assert_eq!(Severity::from_name(name), want, "case #{idx}: {name:?}");
        });
        assert_eq!(Severity::parse("something else entirely"), None);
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
            findings_format: FindingsFormat::ForgeJson,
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
            findings_format: FindingsFormat::ForgeJson,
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
        assert_eq!(
            ExternalTool::default().findings_format,
            FindingsFormat::None,
            "and does not read its output as findings"
        );
    }

}
#[cfg(test)]
mod tool_json_tests {
    use super::*;
    use crate::test_utils::assert_table;

    fn tool(name: &str, command: &str) -> ExternalTool {
        ExternalTool {
            name: name.into(),
            command: command.into(),
            ..Default::default()
        }
    }

    #[test]
    fn lean_tools_json_round_trips_arrays_and_single_objects() {
        let tools = vec![
            tool("Collect", "/bin/collect"),
            ExternalTool {
                name: "Report".into(),
                command: "/bin/report".into(),
                args: "-u {url}".into(),
                description: "Generate report".into(),
                ..Default::default()
            },
        ];
        let json = format_tools_json(&tools).expect("serialize array");
        assert_eq!(parse_tools_json(&json).expect("parse array"), tools);

        // Single bare tool object convenience
        let single_json = serde_json::to_string(&tools[0]).expect("serialize single");
        assert_eq!(
            parse_tools_json(&single_json).expect("parse single"),
            vec![tools[0].clone()]
        );

        // File I/O round-trip
        let dir = std::env::temp_dir().join(format!("fp-tools-json-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("tools.json");
        write_tools_json(&tools, &path).expect("write tools json");
        assert_eq!(read_tools_json(&path).expect("read tools json"), tools);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lean_tools_json_rejects_empty_and_malformed_inputs_matrix() {
        let cases: [(&str, &str); 6] = [
            ("not json", "Invalid JSON"),
            ("[]", "no external tools"),
            ("{}", "does not look like"),
            (r#"{"foo":"bar"}"#, "does not look like"),
            (r#"[1, 2, 3]"#, "must be an external tool"),
            ("42", "Expected a JSON array"),
        ];
        assert_table!(cases, |idx, (input, expected_err)| {
            let err = parse_tools_json(input)
                .expect_err(&format!("case #{idx}: {input:?} should fail"));
            assert!(
                err.contains(expected_err),
                "case #{idx}: got {err:?}, wanted substring {expected_err:?}"
            );
        });
    }

    #[test]
    fn import_tools_numbers_colliding_names_without_overwriting() {
        let mut existing = vec![tool("Collect", "/bin/mine")];
        let incoming = vec![
            tool("Collect", "/bin/theirs"),
            tool("Collect", "/bin/third"),
            tool("Fresh", "/bin/fresh"),
        ];
        let registered = import_tools(&mut existing, &incoming);
        assert_eq!(registered, vec!["Collect (2)", "Collect (3)", "Fresh"]);
        assert_eq!(existing.len(), 4);
        assert_eq!(existing[0].command, "/bin/mine");
        assert_eq!(existing[1].name, "Collect (2)");
        assert_eq!(existing[1].command, "/bin/theirs");
        assert_eq!(existing[2].name, "Collect (3)");
        assert_eq!(existing[3].name, "Fresh");
    }

    #[test]
    fn external_tool_ignores_legacy_show_in_menu_field() {
        let json = r#"{"name":"curl","command":"curl","args":"{url}","show_in_menu":false}"#;
        let parsed = parse_tools_json(json).expect("legacy show_in_menu ignored");
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].is_runnable());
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
        assert_eq!(ffuf.args, "-u {origin}/FUZZ -w ");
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
        let mut full_ctx = tool_context(
            "https://shop.test/cart?id=7",
            "POST /cart?id=7 HTTP/1.1\r\nHost: shop.test\r\n\r\nitem=1",
            "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}",
        );
        full_ctx.proxy_url = "http://127.0.0.1:8080".into();
        let mut url_only_ctx = tool_context("https://shop.test/cart", "", "");
        url_only_ctx.proxy_url = "http://127.0.0.1:8080".into();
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

        // 2. curl with captured exchange and active proxy
        let curl = starter_presets()
            .into_iter()
            .find(|p| p.command == "curl")
            .unwrap()
            .to_tool();
        let prev = preview_tool_command(&curl, &full_ctx, Some(1518));
        assert_eq!(
            prev.command_line,
            "curl -i -s -x http://127.0.0.1:8080 https://shop.test/cart?id=7"
        );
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
        assert_eq!(
            prev.command_line,
            "sqlmap -r <req_file> --batch --proxy http://127.0.0.1:8080"
        );
        assert_eq!(prev.severity, PreviewSeverity::Warning);
        assert!(prev.warning.as_deref().is_some_and(|w| w.contains("{req_file}")));

        // 6. Missing executable is an error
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
        assert_eq!(run.combined_text(), "out-1\nerr-1\nstep 2\nerr-2\n");
        assert!(run.revision >= 5, "revision increments on every run mutation");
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
        let combined = run.combined_text();
        assert!(
            combined.contains("fc=") && combined.contains("err-line"),
            "combined should contain stdout and stderr: {:?}",
            combined
        );
        if std::env::var_os("NO_COLOR").is_none() && std::env::var_os("FORCE_COLOR").is_none() {
            assert!(
                run.stdout.contains("fc=1"),
                "expected FORCE_COLOR=1 on non-findings run, got {:?}",
                run.stdout
            );
        }

        // Findings import run (findings_format != None): must not force FORCE_COLOR
        tool.findings_format = FindingsFormat::ForgeJson;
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
            env_vars: &[],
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
                .as_chunks::<2>()
                .0
                .iter()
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
                .as_chunks::<2>()
                .0
                .iter()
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
            ..Default::default()
        };
        let ctx = tool_context(
            "https://example.test/login",
            "GET /login HTTP/1.1\r\nHost: example.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nhi",
        );

        let detached =
            prepare_detached_temp_files(&tool, &ctx).expect("prepare detached temp files");
        assert!(detached.req_file.is_some());
        assert!(detached.res_file.is_some());
        assert!(detached.stdin_file.is_some());
        assert_eq!(detached.all_paths.len(), 3);
        for path in &detached.all_paths {
            assert!(path.exists(), "temp file must stay on disk after prepare: {path:?}");
        }

        register_detached_temp_files(detached.all_paths.clone());
        for path in &detached.all_paths {
            assert!(path.exists(), "temp file must remain until exit cleanup: {path:?}");
        }

        let removed = cleanup_detached_temp_files();
        assert!(removed >= 3, "expected at least 3 detached files removed, got {removed}");
        for path in &detached.all_paths {
            assert!(!path.exists(), "temp file should be removed on app exit: {path:?}");
        }
    }

    #[test]
    fn external_tool_ignores_legacy_interactive_field_on_deserialize() {
        let legacy = r#"{"name":"curl","command":"curl","args":"{url}","interactive":true}"#;
        let tool: ExternalTool = serde_json::from_str(legacy).expect("legacy ExternalTool JSON");
        assert_eq!(tool.name, "curl");
        assert!(tool.is_runnable());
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
        let mut manual = tool_context("https://example.test", "", "");
        manual.proxy_url = "http://127.0.0.1:8080".into();
        assert_eq!(manual.method, "GET");
        assert_eq!(manual.path, "/");
        assert_eq!(manual.origin, "https://example.test");

        let curl = starter_presets()
            .into_iter()
            .find(|p| p.command == "curl")
            .unwrap()
            .to_tool();
        assert_eq!(curl.args, "-i -s -x {proxy} {url}");
        let prev = preview_tool_command(&curl, &manual, None);
        assert_eq!(
            prev.command_line,
            "curl -i -s -x http://127.0.0.1:8080 https://example.test"
        );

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
            env_vars: &[],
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
        let q_inj = super::terminal::cmd_quote(r#"https://x.test/"&calc&"end"#);
        assert!(!q_inj.contains(r#"\""#), "cmd_quote must not emit backslash-escaped quote for cmd.exe: {q_inj}");
        assert_eq!(
            q_inj.bytes().filter(|&b| b == b'"').count() % 2,
            0,
            "cmd_quote must keep quote count balanced for cmd.exe: {q_inj}"
        );
        // Verify `&calc&` stays inside double-quoted state in cmd.exe.
        let mut in_quotes = false;
        let mut found_amp = false;
        for ch in q_inj.chars() {
            if ch == '"' {
                in_quotes = !in_quotes;
            } else if ch == '&' {
                found_amp = true;
                assert!(in_quotes, "& must stay inside cmd.exe quotes: {q_inj}");
            }
        }
        assert!(found_amp, "expected & in quoted payload: {q_inj}");
        let cmd_wrap = super::terminal::build_cmd_wrapper_command(
            "echo",
            &[r#"a"&calc&"b"#.to_string()],
            None,
            &[],
            &[("FORGEPROXY_URL", "https://x.test/?p=%PATH%".to_string())],
        );
        assert!(
            cmd_wrap.contains("^%PATH^%"),
            "cmd wrapper env_vars must escape %: {cmd_wrap}"
        );
        let cmd_inter = super::terminal::build_interactive_cmd_command(
            "https://x.test/a(1)^%PATH%&calc",
            &[("FORGEPROXY_URL", "https://x.test/?p=%PATH%".to_string())],
            &[],
        );
        assert!(
            cmd_inter.contains("^%PATH^%"),
            "interactive cmd wrapper env_vars must escape %: {cmd_inter}"
        );
        assert!(
            !cmd_inter.contains("Target: https://x.test/a(1)"),
            "interactive cmd echo must sanitize parentheses: {cmd_inter}"
        );
        assert!(
            !cmd_inter.contains("echo [ForgeProxy] Target: https://x.test/a 1 ^%PATH%"),
            "interactive cmd echo must sanitize ^ and %: {cmd_inter}"
        );
        assert!(
            !cmd_inter.contains("&calc"),
            "interactive cmd echo must sanitize &: {cmd_inter}"
        );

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
            let url_argv = fill(&tokenize("-u {url}/FUZZ"), &ctx, None, None);
            assert_eq!(
                url_argv[1], expected_target,
                "url {url:?} should resolve to {expected_target:?}, got {url_argv:?}"
            );
            let ffuf_argv = fill(&tokenize(&ffuf.args), &ctx, None, None);
            assert_eq!(
                ffuf_argv[1], "https://shop.test/FUZZ",
                "ffuf preset targets origin/FUZZ for {url:?}, got {ffuf_argv:?}"
            );
        }

        // Standalone {url} without trailing `/...` stays untouched.
        let ctx_root = tool_context("https://shop.test/", "", "");
        let curl_argv = fill(&tokenize("-i -s {url}"), &ctx_root, None, None);
        assert_eq!(curl_argv[2], "https://shop.test/");
    }

    #[test]
    fn runner_notes_stay_out_of_stdout_and_preserve_command_lines() {
        let runs = RunLog::default();
        let ctx = tool_context("https://shop.test/", "", "");
        let id = runs.begin("Fetch", RunOrigin::Program("Fetch".into()), &ctx);
        runs.note(id, "Starting fetch");
        runs.set_command_line(id, "curl -i -s https://shop.test/");
        runs.append_stdout(id, "body-from-fetch\n");
        runs.note(id, "Finished fetch");

        let run = runs.get(id).expect("tool run");
        assert_eq!(
            run.stdout, "body-from-fetch\n",
            "RunLog::note must stay out of raw stdout"
        );
        let combined = run.combined_text();
        assert!(
            combined.contains("Starting fetch")
                && combined.contains("Finished fetch"),
            "Combined stream must retain runner notes: {:?}",
            combined
        );
        assert_eq!(
            run.command_lines,
            vec!["curl -i -s https://shop.test/".to_string()],
            "command lines must be preserved in order"
        );
        assert!(
            run.combined_segments
                .iter()
                .any(|s| s.stream == ConsoleStream::Note && s.text.contains("Starting fetch")),
            "Combined segments must tag runner notes as ConsoleStream::Note"
        );
    }

    #[test]
    fn all_eleven_placeholders_table_including_origin_slash_selection_and_shell_safety() {
        let mut ctx = tool_context(
            "https://app.test:8443/v1/items?q=a;id$(whoami)`uname`",
            "GET /v1/items HTTP/1.1\r\nHost: app.test:8443\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nbody",
        );
        ctx.proxy_url = "http://127.0.0.1:8080".into();
        ctx.ca_cert_path = "/etc/forge/ca.crt".into();
        ctx.selection = String::new(); // empty selection case

        let files = FillFiles {
            req_file: Some("/tmp/req-1"),
            res_file: Some("/tmp/res-1"),
            urls_file: Some("/tmp/urls-1"),
            hosts_file: Some("/tmp/hosts-1"),
        };

        let cases: [(&str, &str, &str); 13] = [
            ("url", "{url}", "https://app.test:8443/v1/items?q=a;id$(whoami)`uname`"),
            ("origin", "{origin}", "https://app.test:8443"),
            ("origin slash join", "{origin}/FUZZ", "https://app.test:8443/FUZZ"),
            ("host", "{host}", "app.test:8443"),
            ("path", "{path}", "/v1/items?q=a;id$(whoami)`uname`"),
            ("req_file", "{req_file}", "/tmp/req-1"),
            ("res_file", "{res_file}", "/tmp/res-1"),
            ("empty selection", "{selection}", ""),
            ("proxy", "{proxy}", "http://127.0.0.1:8080"),
            ("ca_cert", "{ca_cert}", "/etc/forge/ca.crt"),
            ("urls_file", "{urls_file}", "/tmp/urls-1"),
            ("hosts_file", "{hosts_file}", "/tmp/hosts-1"),
            ("no double expansion", "{origin}/{host}", "https://app.test:8443/app.test:8443"),
        ];
        assert_table!(cases, |idx, (name, template, want)| {
            let argv = fill_with_files(&[template.to_string()], &ctx, files);
            assert_eq!(argv, vec![want.to_string()], "case #{idx} ({name})");
        });

        // Explicit trailing slash on origin still avoids `//FUZZ`
        let mut slash_ctx = ctx.clone();
        slash_ctx.origin = "https://app.test:8443/".into();
        assert_eq!(
            fill_with_files(&["{origin}/FUZZ".into()], &slash_ctx, files),
            vec!["https://app.test:8443/FUZZ"]
        );

        // Default ports are stripped from normalized origin
        assert_eq!(tool_context("https://app.test:443/x", "", "").origin, "https://app.test");
        assert_eq!(tool_context("http://app.test:80/x", "", "").origin, "http://app.test");

        // Non-empty selection with metacharacters stays inside a single argv element
        let mut sel_ctx = ctx.clone();
        sel_ctx.selection = "token; rm -rf / && $(id)".into();
        let argv = fill_with_files(&["--val".into(), "{selection}".into()], &sel_ctx, files);
        assert_eq!(argv, vec!["--val", "token; rm -rf / && $(id)"]);
    }

    #[test]
    fn urls_and_hosts_files_are_created_deduplicated_and_cleaned_up_via_raii() {
        let dir = std::env::temp_dir().join(format!("fp-batch-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        #[cfg(unix)]
        let tool = {
            let script = dir.join("dump_batch.sh");
            std::fs::write(
                &script,
                "printf 'URLS_PATH=%s\\nHOSTS_PATH=%s\\n---URLS---\\n' \"$1\" \"$2\"\ncat \"$1\"\nprintf -- '---HOSTS---\\n'\ncat \"$2\"\n",
            )
            .unwrap();
            ExternalTool {
                name: "dump_batch".into(),
                command: "/bin/sh".into(),
                args: format!("\"{}\" {{urls_file}} {{hosts_file}}", script.display()),
                ..Default::default()
            }
        };
        #[cfg(windows)]
        let tool = {
            let script = dir.join("dump_batch.ps1");
            std::fs::write(
                &script,
                "Write-Output \"URLS_PATH=$($args[0])\"\nWrite-Output \"HOSTS_PATH=$($args[1])\"\nWrite-Output '---URLS---'\nGet-Content -Raw $args[0]\nWrite-Output '---HOSTS---'\nGet-Content -Raw $args[1]\n",
            )
            .unwrap();
            ExternalTool {
                name: "dump_batch".into(),
                command: "powershell".into(),
                args: format!(
                    "-NoProfile -ExecutionPolicy Bypass -File \"{}\" {{urls_file}} {{hosts_file}}",
                    script.display()
                ),
                ..Default::default()
            }
        };

        let mut ctx = tool_context("https://a.test/one", "", "");
        ctx.urls = vec![
            "https://a.test/one".into(),
            "https://a.test/two".into(),
            "https://a.test/one".into(),
            "  ".into(),
        ];
        ctx.hosts = vec![
            "https://a.test".into(),
            "https://b.test".into(),
            "https://a.test".into(),
        ];

        let (runs, events) = (RunLog::new(None), Arc::new(Mutex::new(Default::default())));
        let id = runs.begin("dump_batch", RunOrigin::Program("dump_batch".into()), &ctx);
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
        let run = runs.get(id).expect("run recorded");
        assert_eq!(run.status, RunStatus::Succeeded, "stderr: {}", run.stderr);

        let urls_path = run
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("URLS_PATH="))
            .expect("URLS_PATH in stdout");
        let hosts_path = run
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("HOSTS_PATH="))
            .expect("HOSTS_PATH in stdout");

        // Deduplicated content was readable by the child process
        assert_eq!(run.stdout.matches("https://a.test/one").count(), 1);
        assert_eq!(run.stdout.matches("https://a.test/two").count(), 1);
        assert_eq!(run.stdout.matches("https://b.test").count(), 1);

        // StepFiles RAII drop removed both temporary files once execution ended
        assert!(
            !std::path::Path::new(urls_path.trim()).exists(),
            "urls_file must be cleaned up after run: {urls_path}"
        );
        assert!(
            !std::path::Path::new(hosts_path.trim()).exists(),
            "hosts_file must be cleaned up after run: {hosts_path}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sarif_findings_parser_table() {
        let ctx = tool_context(
            "https://shop.test/login",
            "GET /login HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
        );
        let valid_sarif = r#"{
          "version": "2.1.0",
          "runs": [{
            "tool": {
              "driver": {
                "name": "Semgrep",
                "rules": [
                  {
                    "id": "xss-rule",
                    "shortDescription": { "text": "Reflected XSS" },
                    "defaultConfiguration": { "level": "error" },
                    "help": { "text": "Encode HTML output." },
                    "properties": { "tags": ["security", "external/cwe/cwe-79"] }
                  },
                  {
                    "id": "info-rule",
                    "name": "Verbose Banner",
                    "properties": { "cwe": "CWE-200", "security-severity": "4.5" }
                  },
                  {
                    "id": "crit-rule",
                    "name": "Remote Code Execution",
                    "properties": { "cwe": "CWE-78", "security-severity": "9.8" }
                  }
                ]
              }
            },
            "results": [
              {
                "ruleId": "xss-rule",
                "message": { "text": "Unsanitized input reflected" },
                "locations": [{
                  "physicalLocation": {
                    "artifactLocation": { "uri": "https://shop.test/search?q=1" }
                  }
                }]
              },
              {
                "ruleId": "info-rule",
                "level": "note",
                "message": { "text": "Server banner exposed" },
                "locations": [{
                  "physicalLocation": {
                    "artifactLocation": { "uri": "src/server.rs" }
                  }
                }]
              },
              {
                "ruleId": "crit-rule",
                "level": "error",
                "message": { "text": "OS command execution" },
                "locations": [{
                  "physicalLocation": {
                    "artifactLocation": { "uri": "https://shop.test/run" }
                  }
                }]
              }
            ]
          }]
        }"#;

        let parsed = parse_findings_with_format(FindingsFormat::Sarif, valid_sarif, &ctx)
            .expect("valid SARIF parses");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "Reflected XSS");
        assert_eq!(parsed[0].severity, Severity::High);
        assert_eq!(parsed[0].cwe, 79);
        assert_eq!(parsed[0].host, "shop.test");
        assert_eq!(parsed[0].path, "/search?q=1");
        assert_eq!(parsed[0].remediation, "Encode HTML output.");

        assert_eq!(parsed[1].name, "Verbose Banner");
        assert_eq!(parsed[1].severity, Severity::Medium);
        assert_eq!(parsed[1].cwe, 200);
        assert_eq!(parsed[1].host, "shop.test");
        assert_eq!(parsed[1].path, "/login");
        assert_eq!(parsed[1].point, "src/server.rs");

        assert_eq!(parsed[2].name, "Remote Code Execution");
        assert_eq!(parsed[2].severity, Severity::Critical);
        assert_eq!(parsed[2].cwe, 78);

        // Error & empty cases
        let bad_cases: [(&str, &str, bool); 4] = [
            ("empty output", "   ", true),
            ("not json", "plain text", true),
            ("missing runs", r#"{"version":"2.1.0"}"#, true),
            ("empty results", r#"{"version":"2.1.0","runs":[{"results":[]}]}"#, false),
        ];
        assert_table!(bad_cases, |idx, (name, input, expect_err)| {
            let res = parse_sarif_findings(input, &ctx);
            assert_eq!(res.is_err(), expect_err, "case #{idx} ({name}): {res:?}");
        });
    }

    #[test]
    fn nuclei_jsonl_findings_parser_table() {
        let ctx = tool_context("https://api.test/v1", "GET /v1 HTTP/1.1\r\n\r\n", "");
        let mixed_jsonl = r#"
[INF] Using Nuclei Engine 3.0
{"template-id":"cve-2024-0001","matched-at":"https://api.test/admin","info":{"name":"Admin Panel Exposure","severity":"critical","description":"Admin panel reachable without auth.","remediation":"Restrict access.","classification":{"cwe-id":["cwe-284"]}},"request":"GET /admin HTTP/1.1\r\nHost: api.test\r\n\r\n","response":"HTTP/1.1 200 OK\r\n\r\nadmin"}
not-json-banner-line
{"template-id":"missing-hsts","matched-at":"https://api.test/v1","info":{"name":"Missing HSTS","severity":"low","classification":{"cwe-id":"CWE-319"}}}
{"template-id":"missing-hsts","matched-at":"https://api.test/v1","info":{"name":"Missing HSTS","severity":"low","classification":{"cwe-id":"CWE-319"}}}
"#;

        let parsed = parse_findings_with_format(FindingsFormat::NucleiJsonl, mixed_jsonl, &ctx)
            .expect("mixed nuclei jsonl parses");
        assert_eq!(parsed.len(), 3, "parses all valid JSONL lines while skipping non-JSON lines");
        assert_eq!(parsed[0].name, "Admin Panel Exposure");
        assert_eq!(parsed[0].severity, Severity::Critical, "critical maps to Critical");
        assert_eq!(parsed[0].cwe, 284);
        assert_eq!(parsed[0].host, "api.test");
        assert_eq!(parsed[0].path, "/admin");
        assert_eq!(parsed[0].remediation, "Restrict access.");
        assert!(parsed[0].request.starts_with("GET /admin"));

        assert_eq!(parsed[1].name, "Missing HSTS");
        assert_eq!(parsed[1].severity, Severity::Low);
        assert_eq!(parsed[1].cwe, 319);

        // Consolidation deduplicates identical Nuclei findings cleanly
        let consolidated = forgeproxy_core::findings::merge_findings(&[], parsed);
        assert_eq!(consolidated.len(), 2, "duplicate HSTS lines merge into one finding");

        // Error cases
        assert!(parse_nuclei_jsonl_findings("", &ctx).is_err());
        assert!(parse_nuclei_jsonl_findings("only plain text\nno json here\n", &ctx).is_err());

        // Bare-host DNS/network Nuclei finding (no URL scheme in `matched-at`)
        let empty_ctx = tool_context("", "", "");
        let dns_jsonl = r#"
{"template-id":"dns-txt-fingerprint","type":"dns","matched-at":"example.com","info":{"name":"DNS TXT Record Detected","severity":"info","description":"Found TXT record."}}
{"template-id":"network-banner","type":"network","matched-at":"ns1.example.com:53","info":{"name":"DNS Service Banner","severity":"low"}}
"#;
        let dns_parsed = parse_findings_with_format(FindingsFormat::NucleiJsonl, dns_jsonl, &empty_ctx)
            .expect("bare-host DNS/network nuclei jsonl parses");
        assert_eq!(dns_parsed.len(), 2);
        assert_eq!(dns_parsed[0].name, "DNS TXT Record Detected");
        assert_eq!(dns_parsed[0].host, "example.com");
        assert_eq!(dns_parsed[0].path, "/");
        assert_eq!(dns_parsed[0].severity, Severity::Info);

        assert_eq!(dns_parsed[1].name, "DNS Service Banner");
        assert_eq!(dns_parsed[1].host, "ns1.example.com:53");
        assert_eq!(dns_parsed[1].path, "/");
        assert_eq!(dns_parsed[1].severity, Severity::Low);
    }

    #[test]
    fn route_via_proxy_env_overrides_and_terminal_wrappers() {
        let mut ctx = tool_context("https://target.test/", "", "");
        ctx.proxy_url = "http://127.0.0.1:8080".into();
        ctx.ca_cert_path = "/home/user/.config/forgeproxy/ca.crt".into();

        // Disabled -> empty
        assert!(proxy_env_overrides(false, &ctx, |_| None).is_empty());

        // Enabled with empty env -> all 4 vars injected
        let vars = proxy_env_overrides(true, &ctx, |_| None);
        assert_eq!(
            vars,
            vec![
                ("HTTP_PROXY", "http://127.0.0.1:8080".to_string()),
                ("HTTPS_PROXY", "http://127.0.0.1:8080".to_string()),
                (
                    "SSL_CERT_FILE",
                    "/home/user/.config/forgeproxy/ca.crt".to_string()
                ),
                (
                    "REQUESTS_CA_BUNDLE",
                    "/home/user/.config/forgeproxy/ca.crt".to_string()
                ),
            ]
        );

        // Explicit user env vars are never overridden
        let vars_partial =
            proxy_env_overrides(true, &ctx, |k| (k == "HTTP_PROXY").then(|| "http://custom:9000".into()));
        assert!(!vars_partial.iter().any(|(k, _)| *k == "HTTP_PROXY"));
        assert!(vars_partial.iter().any(|(k, _)| *k == "HTTPS_PROXY"));

        // Terminal wrappers include exported proxy vars across POSIX, PowerShell, and cmd.exe
        let posix = super::terminal::build_posix_wrapper_script("nuclei", &[], None, &[], &vars);
        assert!(posix.contains("export HTTP_PROXY=http://127.0.0.1:8080"));
        assert!(posix.contains("export SSL_CERT_FILE=/home/user/.config/forgeproxy/ca.crt"));

        let ps = super::terminal::build_powershell_wrapper_script("nuclei", &[], None, &[], &vars);
        assert!(ps.contains("$env:HTTP_PROXY = 'http://127.0.0.1:8080'"));
        assert!(ps.contains("$env:REQUESTS_CA_BUNDLE = '/home/user/.config/forgeproxy/ca.crt'"));

        let cmd = super::terminal::build_cmd_wrapper_command("nuclei", &[], None, &[], &vars);
        assert!(cmd.contains("set \"HTTP_PROXY=http://127.0.0.1:8080\""));
    }

    #[test]
    fn detached_status_is_finished_and_formats_without_exit_code() {
        let runs = RunLog::default();
        let ctx = tool_context("https://shop.test/", "", "");
        let id = runs.begin("ffuf", RunOrigin::Program("ffuf".into()), &ctx);
        runs.finish(id, RunStatus::Detached, None, 0);
        let run = runs.get(id).expect("run recorded");
        assert_eq!(run.status, RunStatus::Detached);
        assert!(run.status.finished());
        assert_eq!(run.exit_code, None);
        assert_eq!(run.status_text(), "Detached");
        assert_eq!(runs.running(), 0);
    }

    #[test]
    fn starter_presets_match_expected_engine_defaults() {
        let by_id = |id: &str| {
            STARTER_PRESETS
                .iter()
                .find(|p| p.id == id)
                .expect("preset exists")
                .to_tool()
        };
        let nuclei = by_id("nuclei");
        assert_eq!(nuclei.findings_format, FindingsFormat::NucleiJsonl);
        assert!(nuclei.route_via_proxy);
        assert_eq!(nuclei.args, "-u {url} -jsonl -silent");

        let ffuf = by_id("ffuf");
        assert_eq!(ffuf.launch_mode, ToolLaunchMode::Terminal);
        assert!(ffuf.edit_before_run);
        assert!(ffuf.route_via_proxy);
        assert_eq!(ffuf.args, "-u {origin}/FUZZ -w ");

        let sqlmap = by_id("sqlmap");
        assert!(sqlmap.edit_before_run);
        assert_eq!(sqlmap.args, "-r {req_file} --batch --proxy {proxy}");

        let jq = by_id("jq");
        assert_eq!(jq.stdin_mode, ToolStdinMode::JsonEnvelope);
        assert_eq!(jq.args, ".");

        let curl = by_id("curl");
        assert_eq!(curl.args, "-i -s -x {proxy} {url}");
    }

    #[test]
    fn parse_findings_auto_detects_sarif_forgejson_nuclei_and_rejects_invalid() {
        let ctx = tool_context("https://shop.test/api", "", "");

        let sarif = r#"{
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "semgrep", "rules": [{ "id": "xss-1", "shortDescription": { "text": "Reflected XSS" }, "properties": { "tags": ["CWE-79"] } }] } },
                "results": [{ "ruleId": "xss-1", "level": "error", "message": { "text": "Untrusted input" }, "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "https://shop.test/search?q=1" } } }] }]
            }]
        }"#;
        let (fmt, findings) = parse_findings_auto(sarif, &ctx).expect("SARIF auto-detect");
        assert_eq!(fmt, FindingsFormat::Sarif);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].name, "Reflected XSS");
        assert_eq!(findings[0].cwe, 79);

        let forge_obj = r#"{"findings":[{"title":"Cookie missing HttpOnly","severity":"medium","url":"https://shop.test/login"}]}"#;
        let (fmt, findings) = parse_findings_auto(forge_obj, &ctx).expect("ForgeJSON object");
        assert_eq!(fmt, FindingsFormat::ForgeJson);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].name, "Cookie missing HttpOnly");

        let forge_arr = "\u{feff}[{\"title\":\"Bare array finding\",\"severity\":\"low\"}]";
        let (fmt, findings) = parse_findings_auto(forge_arr, &ctx).expect("ForgeJSON array + BOM");
        assert_eq!(fmt, FindingsFormat::ForgeJson);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].name, "Bare array finding");

        let nuclei_single = r#"{"template-id":"git-config","info":{"name":"Git Config Exposure","severity":"medium"},"matched-at":"https://shop.test/.git/config"}"#;
        let (fmt, findings) = parse_findings_auto(nuclei_single, &ctx).expect("Nuclei single-line");
        assert_eq!(fmt, FindingsFormat::NucleiJsonl);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].name, "Git Config Exposure");

        let nuclei_multi = "[INF] Starting scan\n{\"template-id\":\"a\",\"info\":{\"name\":\"First\",\"severity\":\"high\"},\"matched-at\":\"https://shop.test/a\"}\n{\"template-id\":\"b\",\"info\":{\"name\":\"Second\",\"severity\":\"info\"},\"matched-at\":\"https://shop.test/b\"}\n";
        let (fmt, findings) = parse_findings_auto(nuclei_multi, &ctx).expect("Nuclei multi-line");
        assert_eq!(fmt, FindingsFormat::NucleiJsonl);
        assert_eq!(findings.len(), 2);

        assert!(parse_findings_auto("   ", &ctx).is_err(), "empty input rejected");
        assert!(parse_findings_auto("not json at all", &ctx).is_err(), "plain text rejected");
        assert!(parse_findings_auto(r#"{"hello":"world"}"#, &ctx).is_err(), "arbitrary JSON object rejected");
    }

    #[test]
    fn open_interactive_terminal_wrappers_cover_single_batch_and_all_platforms() {
        use std::path::PathBuf;

        // 1. Single exchange without response -> $RES must be omitted, $REQ/$URL/$HOST/$PROXY/$CA_CERT exported
        let mut single_ctx = tool_context(
            "https://shop.test/login",
            "GET /login HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "",
        );
        single_ctx.proxy_url = "http://127.0.0.1:8080".into();
        single_ctx.ca_cert_path = "/tmp/ca.crt".into();
        let (summary, env_vars, cleanup) =
            super::terminal::prepare_interactive_terminal_env(&single_ctx).expect("single env");
        assert_eq!(summary, "https://shop.test/login");
        assert!(env_vars.iter().any(|(k, v)| *k == "URL" && v == "https://shop.test/login"));
        assert!(env_vars.iter().any(|(k, v)| *k == "HOST" && v == "shop.test"));
        assert!(env_vars.iter().any(|(k, _)| *k == "REQ"));
        assert!(!env_vars.iter().any(|(k, _)| *k == "RES"), "$RES must be omitted when response is empty");
        assert!(env_vars.iter().any(|(k, v)| *k == "PROXY" && v == "http://127.0.0.1:8080"));
        assert!(env_vars.iter().any(|(k, v)| *k == "CA_CERT" && v == "/tmp/ca.crt"));
        assert_eq!(cleanup.len(), 1);
        for p in &cleanup {
            let _ = std::fs::remove_file(p);
        }

        // 2. Single exchange with response -> $RES is written and exported
        let with_res_ctx = tool_context(
            "https://shop.test/login",
            "GET /login HTTP/1.1\r\nHost: shop.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\nok",
        );
        let (_, res_env, res_cleanup) =
            super::terminal::prepare_interactive_terminal_env(&with_res_ctx).expect("with res env");
        assert!(res_env.iter().any(|(k, _)| *k == "REQ"));
        assert!(res_env.iter().any(|(k, _)| *k == "RES"));
        assert_eq!(res_cleanup.len(), 2);
        for p in &res_cleanup {
            let _ = std::fs::remove_file(p);
        }

        // 3. Batch context -> $URLS and $HOSTS exported
        let mut batch_ctx = tool_context("https://shop.test/", "", "");
        batch_ctx.urls = vec!["https://shop.test/a".into(), "https://shop.test/b".into()];
        batch_ctx.hosts = vec!["https://shop.test".into()];
        batch_ctx.proxy_url = "http://127.0.0.1:8080".into();
        let (batch_summary, batch_env, batch_cleanup) =
            super::terminal::prepare_interactive_terminal_env(&batch_ctx).expect("batch env");
        assert!(batch_summary.contains("2 URL(s)"));
        assert!(batch_env.iter().any(|(k, _)| *k == "URLS"));
        assert!(batch_env.iter().any(|(k, _)| *k == "HOSTS"));
        assert!(!batch_env.iter().any(|(k, _)| *k == "REQ"));
        for p in &batch_cleanup {
            let _ = std::fs::remove_file(p);
        }

        // 4. Cross-platform wrapper assertions (Linux, macOS, Windows PowerShell + cmd.exe)
        let fake_cleanup = vec![PathBuf::from("/tmp/fp-req.txt")];
        let fake_env = vec![
            ("URL", "https://shop.test/a".to_string()),
            ("REQ", "/tmp/fp-req.txt".to_string()),
        ];

        // Linux: child "${SHELL:-/bin/sh}" -i (NO exec), trap cleanup, 2-line banner
        let linux_inv = build_interactive_terminal_invocation(
            &InteractiveTerminalSpec {
                target_summary: "https://shop.test/a",
                env_vars: &fake_env,
                cleanup_files: &fake_cleanup,
                macos_script_path: None,
                os: TargetOs::Linux,
                env_terminal: Some("kitty"),
            },
            |bin| bin == "kitty",
        )
        .expect("linux invocation");
        assert_eq!(linux_inv.program, "kitty");
        let linux_script = linux_inv.args.last().expect("script arg");
        assert!(linux_script.contains("trap cleanup EXIT HUP INT TERM"));
        assert!(linux_script.contains("export URL=https://shop.test/a"));
        assert!(linux_script.contains("[ForgeProxy] Target:"));
        assert!(linux_script.contains("[ForgeProxy] Exported:"));
        assert!(linux_script.contains("\"${SHELL:-/bin/sh}\" -i"));
        assert!(!linux_script.contains("exec "), "wrapper must NOT exec shell so trap runs");

        // macOS: .command launcher script cleans up itself + temp files
        let mac_path = PathBuf::from("/tmp/shell-1.command");
        let mac_inv = build_interactive_terminal_invocation(
            &InteractiveTerminalSpec {
                target_summary: "https://shop.test/a",
                env_vars: &fake_env,
                cleanup_files: &fake_cleanup,
                macos_script_path: Some(&mac_path),
                os: TargetOs::MacOs,
                env_terminal: None,
            },
            |_| true,
        )
        .expect("macos invocation");
        assert_eq!(mac_inv.program, "open");
        let (_, mac_body) = mac_inv.launcher_script.expect("macos launcher script");
        assert!(mac_body.starts_with("#!/bin/sh\n"));
        assert!(mac_body.contains("/tmp/shell-1.command"));
        assert!(mac_body.contains("\"${SHELL:-/bin/sh}\" -i"));
        assert!(!mac_body.contains("exec "));

        // Windows PowerShell: try { ... } finally { Remove-Item ... }
        let ps = super::terminal::build_interactive_powershell_script(
            "pwsh.exe",
            "https://shop.test/a",
            &fake_env,
            &fake_cleanup,
        );
        assert!(ps.contains("$env:URL = 'https://shop.test/a'"));
        assert!(ps.contains("try { & 'pwsh.exe' -NoLogo } finally { Remove-Item -Force -ErrorAction SilentlyContinue -- '/tmp/fp-req.txt' }"));

        let win_inv = build_interactive_terminal_invocation(
            &InteractiveTerminalSpec {
                target_summary: "https://shop.test/a",
                env_vars: &fake_env,
                cleanup_files: &fake_cleanup,
                macos_script_path: None,
                os: TargetOs::Windows,
                env_terminal: None,
            },
            |bin| bin == "wt.exe" || bin == "pwsh.exe",
        )
        .expect("windows wt invocation");
        assert_eq!(win_inv.program, "wt.exe");
        assert!(win_inv.args.iter().any(|a| a == "-EncodedCommand"));
    }

    #[test]
    fn sarif_and_json_report_export_import_round_trip_is_lossless() {
        let mut f1 = Finding::new(
            crate::findings::SQL_INJECTION,
            Confidence::Certain,
            "api.test",
            "/v1/users?active=true",
            "Parameter id triggered database syntax error.",
        );
        f1.scheme = "https".into();
        f1.method = "POST".into();
        f1.point = "json field \"id\"".into();
        f1.payload = "1'".into();
        f1.request = "POST /v1/users?active=true HTTP/1.1\r\nHost: api.test\r\n\r\n{\"id\":\"1'\"}".into();
        f1.response = "HTTP/1.1 500 Internal Server Error\r\n\r\nsql syntax error".into();
        f1.req_highlights = vec![(56, 58)];
        f1.resp_highlights = vec![(36, 52)];
        f1.entry_id = Some(42);
        f1.remediation = "Use parameterized queries.".into();
        f1.notes = "Reproduced on staging".into();
        f1.set_status(crate::findings::FindingStatus::Confirmed);
        f1.set_severity_override(Some(Severity::Critical));

        // Second finding: imported Nuclei-style finding dismissed as FP with original_severity preserved
        let mut f2 = Finding {
            cwe: crate::findings::NO_CWE,
            name: "CVE-2026-9999 Custom High".into(),
            severity: Severity::High,
            original_severity: Some(Severity::High),
            confidence: Confidence::Firm,
            scheme: "http".into(),
            host: "legacy.test".into(),
            method: "GET".into(),
            path: "/status".into(),
            detail: "Banner matched".into(),
            notes: "False alert on mock endpoint".into(),
            ..Default::default()
        };
        f2.set_false_positive(true);

        let originals = vec![f1, f2];
        let empty_ctx = ToolContext::default();

        for (fmt, expected_kind) in [
            (forgeproxy_store::export::ReportFormat::Sarif, FindingsFormat::Sarif),
            (forgeproxy_store::export::ReportFormat::Json, FindingsFormat::ForgeJson),
        ] {
            let exported = forgeproxy_store::export::report(&originals, fmt);
            let (detected, mut imported) =
                parse_findings_auto(&exported, &empty_ctx).expect("exported report re-imports");
            assert_eq!(detected, expected_kind, "{fmt:?}");
            assert_eq!(imported.len(), originals.len(), "{fmt:?}");

            for (orig, imp) in originals.iter().zip(imported.iter_mut()) {
                assert_eq!(imp.cwe, orig.cwe);
                assert_eq!(imp.name, orig.name);
                assert_eq!(imp.severity, orig.severity);
                assert_eq!(imp.original_severity, orig.original_severity);
                assert_eq!(imp.severity_override, orig.severity_override);
                assert_eq!(imp.confidence, orig.confidence);
                assert_eq!(imp.scheme, orig.scheme);
                assert_eq!(imp.host, orig.host);
                assert_eq!(imp.method, orig.method);
                assert_eq!(imp.path, orig.path);
                assert_eq!(imp.point, orig.point);
                assert_eq!(imp.payload, orig.payload);
                assert_eq!(imp.status, orig.status);
                assert_eq!(imp.notes, orig.notes);
                assert_eq!(imp.detail, orig.detail);
                assert_eq!(imp.remediation, orig.remediation);
                assert_eq!(imp.request, orig.request);
                assert_eq!(imp.response, orig.response);
                assert_eq!(imp.req_highlights, orig.req_highlights);
                assert_eq!(imp.resp_highlights, orig.resp_highlights);
                assert_eq!(imp.entry_id, orig.entry_id);
                assert_eq!(imp.dedup_key(), orig.dedup_key());
                assert_eq!(
                    forgeproxy_store::export::finding_fingerprint(imp),
                    forgeproxy_store::export::finding_fingerprint(orig)
                );

                // Undoing FP on re-imported f2 restores its High original_severity, not Info
                if imp.is_false_positive() {
                    imp.set_false_positive(false);
                    assert_eq!(imp.severity, Severity::High);
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn cancelling_external_tool_kills_grandchild_process_group() {
        let dir = std::env::temp_dir().join(format!("fp-pgroup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");

        let tool = ExternalTool {
            name: "pgroup-test".into(),
            command: "/bin/sh".into(),
            args: format!(
                "-c 'sleep 30 & echo $! > \"{}\" ; wait'",
                pid_file.display()
            ),
            timeout_secs: 30,
            ..Default::default()
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let pid_file_bg = pid_file.clone();
        let killer = std::thread::spawn(move || {
            for _ in 0..100 {
                if pid_file_bg.exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            cancel_bg.store(true, Ordering::SeqCst);
        });

        let outcome = execute(&tool, &ToolContext::default(), None, 0, &cancel);
        let _ = killer.join();
        assert_eq!(outcome.status, RunStatus::Cancelled);

        let pid_str = std::fs::read_to_string(&pid_file).expect("grandchild pid written");
        let pid: i32 = pid_str.trim().parse().expect("valid pid");
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let mut alive = true;
        for _ in 0..40 {
            // SAFETY: signal 0 only checks process existence without delivering a signal.
            let rc = unsafe { kill(pid, 0) };
            if rc != 0 {
                alive = false;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!alive, "grandchild pid {pid} should be terminated with process group");
    }
}
