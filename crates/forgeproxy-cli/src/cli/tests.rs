use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;
    use crate::tooling::ExternalTool;

    /// A command line written as it would be typed.
    fn line(text: &str) -> Vec<String> {
        text.split_whitespace().map(String::from).collect()
    }

    fn parsed(text: &str) -> Options {
        parse(line(text)).unwrap_or_else(|e| panic!("{text:?} should read: {e}"))
    }

    fn refused(text: &str) -> String {
        parse(line(text)).expect_err(&format!("{text:?} should be refused"))
    }

    /// Every flag that takes a value reads the same whether the value follows it or is joined
    /// to it with an equals sign.
    #[test]
    fn a_value_may_follow_its_flag_or_be_joined_to_it_matrix() {
        struct Case {
            apart: &'static str,
            joined: &'static str,
            want: fn(&Options) -> bool,
        }
        let cases = [
            Case {
                apart: "--config /tmp/cfg",
                joined: "--config=/tmp/cfg",
                want: |o| o.config.as_deref() == Some(Path::new("/tmp/cfg")),
            },
            Case {
                apart: "--project /tmp/a.forge",
                joined: "--project=/tmp/a.forge",
                want: |o| o.project.as_deref() == Some("/tmp/a.forge"),
            },
            Case {
                apart: "--bind 127.0.0.1",
                joined: "--bind=127.0.0.1",
                want: |o| o.bind.as_deref() == Some("127.0.0.1"),
            },
            Case { apart: "--port 9090", joined: "--port=9090", want: |o| o.port == Some(9090) },
            Case {
                apart: "--target http://shop.test/",
                joined: "--target=http://shop.test/",
                want: |o| o.target.as_deref() == Some("http://shop.test/"),
            },
            Case { apart: "--tab Proxy", joined: "--tab=Proxy", want: |o| o.tab.as_deref() == Some("Proxy") },
            Case {
                apart: "--screenshot /tmp/s.png",
                joined: "--screenshot=/tmp/s.png",
                want: |o| o.screenshot.as_deref() == Some("/tmp/s.png"),
            },
        ];
        assert_table!(cases, |idx, case| {
            let apart = parsed(case.apart);
            let joined = parsed(case.joined);
            assert!((case.want)(&apart), "case #{idx}: {:?} did not land", case.apart);
            assert_eq!(apart, joined, "case #{idx}: {:?} and {:?} read the same", case.apart, case.joined);
        });
    }

    /// The flags that carry no value, and the short forms beside their long ones.
    #[test]
    fn the_flags_that_carry_no_value() {
        assert!(parsed("--light").light);
        assert_eq!(parsed("-h"), parsed("--help"));
        assert!(parsed("-h").help);
        assert_eq!(parsed("-V"), parsed("--version"));
        assert!(parsed("-V").version);
        // and one of them given a value is a mistake worth saying so about
        assert!(refused("--light=yes").contains("takes no value"), "{}", refused("--light=yes"));
    }

    /// A bare argument is the project to open, which is what a file manager hands over.
    #[test]
    fn a_bare_argument_is_the_project_to_open() {
        assert_eq!(parsed("/tmp/triage.forge").project.as_deref(), Some("/tmp/triage.forge"));
        // beside other flags, in any order
        let mixed = parsed("--light /tmp/triage.forge --port 8081");
        assert_eq!(mixed.project.as_deref(), Some("/tmp/triage.forge"));
        assert_eq!((mixed.light, mixed.port), (true, Some(8081)));
        // and it is the same thing as the flag
        assert_eq!(parsed("/tmp/triage.forge").project, parsed("--project /tmp/triage.forge").project);
    }

    /// Everything the command line can get wrong is refused with a line saying what, rather
    /// than guessed at.
    #[test]
    fn a_command_line_that_cannot_be_read_is_refused_matrix() {
        let cases: [(&str, &str); 11] = [
            ("--nope", "is not a flag"),
            ("-x", "is not a flag"),
            ("--port", "needs a port number"),
            ("--port=", "needs a port number"),
            ("--port eighty", "is not a port number"),
            ("--port 70000", "is not a port number"),
            ("--port 0", "is not a port number"),
            ("--bind --light", "needs an address"),
            ("--config", "needs a directory"),
            ("a.forge b.forge", "Only one project"),
            ("a.forge --project b.forge", "Only one project"),
        ];
        assert_table!(cases, |idx, (text, want)| {
            let got = refused(text);
            assert!(got.contains(want), "case #{idx}: {text:?} should mention {want:?}, said {got:?}");
        });
    }

    /// `--help` and `--version` print and stop, touching nothing else.
    #[test]
    fn help_and_version_print_and_stop() {
        for (text, want) in [("--help", "tool"), ("--version", env!("CARGO_PKG_NAME"))] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run(&parsed(text), &mut out, &mut err);
            let printed = String::from_utf8(out).expect("text");
            assert_eq!(code, Some(EXIT_OK), "{text} ends well");
            assert!(printed.contains(want), "{text} prints {want:?}: {printed}");
            assert!(err.is_empty(), "{text} says nothing on the error stream");
        }
        // the usage text accounts for every exit code it can end with
        for code in ["0", "1", "2"] {
            assert!(USAGE.contains(&format!("  {code}  ")), "the usage text explains exit code {code}");
        }
        // and the version is the build's own
        let (mut out, mut err) = (Vec::new(), Vec::new());
        run(&parsed("-V"), &mut out, &mut err);
        assert_eq!(
            String::from_utf8(out).unwrap().trim(),
            format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
        );
    }

    /// Nothing to do without a window means the app opens as usual.
    #[test]
    fn an_ordinary_command_line_opens_the_app() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&parsed("--light --port 8081"), &mut out, &mut err), None);
        assert!(out.is_empty() && err.is_empty(), "and says nothing while doing it");
        // what the app itself is told, from the same command line
        let s = parsed("--bind 0.0.0.0 --port 8081 --target http://shop.test/ --project /tmp/a.forge").startup();
        assert_eq!(s.bind.as_deref(), Some("0.0.0.0"));
        assert_eq!(s.port, Some(8081));
        assert_eq!(s.target.as_deref(), Some("http://shop.test/"));
        assert_eq!(s.project.as_deref(), Some("/tmp/a.forge"));
    }

    fn tool_entry(name: &str) -> ExternalTool {
        ExternalTool { name: name.into(), command: "true".into(), ..Default::default() }
    }

    /// The program a name asks for: exactly, else but for its capitals, and never guessed at
    /// between two that both answer to it.
    #[test]
    fn the_tool_asked_for_is_found_by_name_matrix() {
        let tools = [tool_entry("Nightly sweep"), tool_entry("Header survey")];
        let cases: [(&str, Result<&str, &str>); 6] = [
            ("Nightly sweep", Ok("Nightly sweep")),
            ("  Nightly sweep  ", Ok("Nightly sweep")),
            ("nightly SWEEP", Ok("Nightly sweep")),
            ("header survey", Ok("Header survey")),
            ("Nothing like it", Err("No program is called")),
            ("", Err("No program is called")),
        ];
        assert_table!(cases, |idx, (asked, want)| {
            match (find_tool(&tools, asked), want) {
                (Ok(t), Ok(name)) => assert_eq!(t.name, name, "case #{idx}: {asked:?}"),
                (Err(e), Err(part)) => {
                    assert!(e.contains(part), "case #{idx}: {asked:?} said {e:?}");
                    assert!(e.contains("Nightly sweep"), "case #{idx}: and listed what there is: {e:?}");
                }
                (got, want) => panic!("case #{idx}: {asked:?} gave {got:?}, wanted {want:?}"),
            }
        });
        let twins = [tool_entry("Sweep"), tool_entry("SWEEP")];
        let e = find_tool(&twins, "sweep").expect_err("ambiguous");
        assert!(e.contains("More than one"), "{e}");
        assert_eq!(find_tool(&twins, "SWEEP").expect("exact").name, "SWEEP");
        let e = find_tool(&[], "anything").expect_err("none saved");
        assert!(e.contains("Automation tab"), "{e}");
    }

    // ---- an unattended run, end to end ---------------------------------
    // The steps are shell scripts handed to the interpreter rather than executed themselves,
    // for the reason given in `tooling`'s own tests: a file this process has only just written
    // cannot reliably be executed while sibling tests are starting programs of their own.

    #[cfg(unix)]
    const SHELL: &str = "/bin/sh";

    /// A findings document naming two issues, as a program that audits something would write.
    #[cfg(unix)]
    const TWO_FINDINGS: &str = r#"{"findings":[
      {"title":"Transport protection not enforced","severity":"medium","confidence":"certain",
       "url":"http://shop.test/account","detail":"The response left the setting off."},
      {"title":"Folder contents listed","severity":"low","url":"http://shop.test/files/"}
    ]}"#;

    /// A directory of this test's own.
    #[cfg(unix)]
    fn work_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("forge-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a place to work");
        dir
    }

    /// A registered program that runs `body` as a script, with `args` after the script's path.
    #[cfg(unix)]
    fn shell_tool(dir: &Path, name: &str, body: &str, args: &str) -> ExternalTool {
        let path = dir.join(format!("{name}.sh"));
        std::fs::write(&path, body).expect("the script");
        ExternalTool {
            name: name.to_string(),
            command: SHELL.to_string(),
            args: format!("{} {args}", path.display()).trim_end().to_string(),
            ..Default::default()
        }
    }

    /// Settings saved in `dir`, holding `tools`, as `--config` would find them.
    #[cfg(unix)]
    fn saved_settings(dir: &Path, tools: Vec<ExternalTool>) {
        let settings = crate::settings::UserSettings {
            external_tools: tools,
            ..Default::default()
        };
        settings.save(dir).expect("settings.json");
    }

    /// Run a `tool` subcommand line as `main` would, giving back (exit code, stdout, stderr).
    #[cfg(unix)]
    fn run_tool_cli(text: &str) -> (i32, String, String) {
        let argv = line(text);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_subcommand(&argv, &mut out, &mut err)
            .unwrap_or_else(|| panic!("{text:?} should dispatch as a subcommand"));
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    /// `forgeproxy tool list` prints registered external tools or an empty notice.
    #[cfg(unix)]
    #[test]
    fn tool_list_prints_registered_programs() {
        let dir = work_dir("tool-list");
        let cfg = dir.join("config");
        saved_settings(&cfg, Vec::new());
        let (code, out, err) = run_tool_cli(&format!("tool list --config {}", cfg.display()));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(out.contains("No external tools registered."), "{out}");

        let survey = shell_tool(&dir, "Survey", "echo ok\n", "{url}");
        let note = ExternalTool {
            name: "Ping".into(),
            command: "echo".into(),
            args: String::new(),
            ..Default::default()
        };
        saved_settings(&cfg, vec![survey, note]);
        let (code, out, err) = run_tool_cli(&format!("tool list --config {}", cfg.display()));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(out.contains("Survey\t"), "{out}");
        assert!(out.contains("Ping\techo"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `forgeproxy tool run` consolidates findings into the project, persists the run in
    /// SQLite `tool_runs`, and writes reports.
    #[cfg(unix)]
    #[test]
    fn an_unattended_run_keeps_what_it_finds_in_the_project_and_the_report() {
        let dir = work_dir("whole-run");
        let cfg = dir.join("config");
        let mut survey = shell_tool(
            &dir,
            "Survey",
            &format!("cat <<'DOC'\n{TWO_FINDINGS}\nDOC\n"),
            "{url} {host}",
        );
        survey.findings_format = crate::tooling::FindingsFormat::ForgeJson;
        saved_settings(&cfg, vec![survey]);

        let project = dir.join("triage.forge");
        let report = dir.join("out").join("report.html");
        let (code, out, err) = run_tool_cli(&format!(
            "tool run survey --config {} --target http://shop.test/account --project {} --report {}",
            cfg.display(),
            project.display(),
            report.display()
        ));
        assert_eq!(code, EXIT_OK, "a clean run ends well. out: {out}\nerr: {err}");
        assert!(err.contains("Survey on http://shop.test/account."), "{err}");
        assert!(err.contains("Succeeded after"), "{err}");
        assert!(err.contains("[Medium] Transport protection not enforced"), "{err}");
        assert!(err.contains("2 reported, 2 new."), "{err}");
        assert!(!out.contains("Survey on http://shop.test/account."), "banner must not leak to stdout: {out}");
        assert!(!out.contains("2 reported, 2 new."), "summary must not leak to stdout: {out}");

        let saved = crate::project::read_all(&project.display().to_string()).expect("the project was written");
        let names: Vec<&str> = saved.imported_findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Transport protection not enforced", "Folder contents listed"], "{names:?}");
        assert_eq!(saved.version, crate::project::FORMAT, "written as the app writes a new project");
        assert!(!saved.skip_extensions.is_empty(), "with the lists that have defaults of their own");

        // The completed run is also persisted in the project's SQLite `tool_runs` table.
        let store = crate::store::Store::at(&project).expect("store opens");
        let stored_runs = store.list_tool_runs().expect("tool_runs readable");
        assert_eq!(stored_runs.len(), 1);
        assert_eq!(stored_runs[0].tool_name, "Survey");
        assert_eq!(stored_runs[0].target_url, "http://shop.test/account");
        assert_eq!(stored_runs[0].status, "succeeded");
        assert_eq!(stored_runs[0].imported_count, 2);
        drop(store);

        let html = std::fs::read_to_string(&report).expect("the report was written");
        assert!(html.starts_with("<!doctype html>"), "{html}");
        assert!(html.contains("Transport protection not enforced"), "{html}");
        assert!(err.contains("Wrote the HTML report"), "{err}");

        let (code, out, err) = run_tool_cli(&format!(
            "tool run Survey --config {} --target http://shop.test/account --project {}",
            cfg.display(),
            project.display()
        ));
        assert_eq!(code, EXIT_OK);
        assert!(err.contains("2 reported, 0 new."), "the repeat was merged: {err}");
        assert!(!out.contains("2 reported, 0 new."), "summary must not leak to stdout: {out}");
        let again = crate::project::read_all(&project.display().to_string()).expect("still a project");
        assert_eq!(again.imported_findings.len(), 2, "and the project still holds two");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An `.xml` report path writes the XML report instead, from the same findings.
    #[cfg(unix)]
    #[test]
    fn a_report_path_ending_in_xml_writes_the_xml_report() {
        let dir = work_dir("xml-report");
        let cfg = dir.join("config");
        let mut survey = shell_tool(&dir, "survey", &format!("cat <<'DOC'\n{TWO_FINDINGS}\nDOC\n"), "");
        survey.findings_format = crate::tooling::FindingsFormat::ForgeJson;
        saved_settings(&cfg, vec![survey]);
        let report = dir.join("report.xml");
        let (code, out, err) = run_tool_cli(&format!(
            "tool run survey --config {} --target http://shop.test/ --report {}",
            cfg.display(),
            report.display()
        ));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        let xml = std::fs::read_to_string(&report).expect("the report was written");
        assert!(xml.starts_with("<?xml version=\"1.0\"?>"), "{xml}");
        assert!(xml.contains("<severity>Medium</severity>"), "{xml}");
        assert!(err.contains("Wrote the XML report"), "{err}");
        assert!(!out.contains("Wrote the XML report"), "report notice must not leak to stdout: {out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn tool_run_project_preserves_prior_triage_on_confidence_upgrade() {
        let dir = work_dir("tool-triage");
        let cfg = dir.join("config");
        let firm_doc = r#"{"findings":[
          {"title":"Custom RCE","severity":"high","confidence":"firm","url":"https://shop.test/api?v=1","method":"POST","point":"json field \"cmd\""},
          {"title":"Verbose Banner","severity":"medium","confidence":"firm","url":"https://shop.test/api"}
        ]}"#;
        let certain_doc = r#"{"findings":[
          {"title":"Custom RCE","severity":"high","confidence":"certain","url":"https://shop.test/api?v=2","method":"POST","point":"json field \"cmd\""},
          {"title":"Verbose Banner","severity":"medium","confidence":"certain","url":"https://shop.test/api"}
        ]}"#;
        let mut t_firm = shell_tool(&dir, "ScannerA", &format!("cat <<'DOC'\n{firm_doc}\nDOC\n"), "");
        t_firm.findings_format = crate::tooling::FindingsFormat::ForgeJson;
        let mut t_certain = shell_tool(&dir, "ScannerB", &format!("cat <<'DOC'\n{certain_doc}\nDOC\n"), "");
        t_certain.findings_format = crate::tooling::FindingsFormat::ForgeJson;
        saved_settings(&cfg, vec![t_firm, t_certain]);

        let project = dir.join("triage.forge");
        let (code, _, err) = run_tool_cli(&format!(
            "tool run ScannerA --config {} --target https://shop.test/api --project {}",
            cfg.display(),
            project.display()
        ));
        assert_eq!(code, EXIT_OK, "first tool run: {err}");

        // Analyst triages both findings
        let mut file = crate::project::read_all(&project.display().to_string()).expect("project");
        assert_eq!(file.imported_findings.len(), 2);
        for f in &mut file.imported_findings {
            if f.name == "Custom RCE" {
                f.set_false_positive(true);
                f.notes = "Mock endpoint only".into();
            } else {
                f.set_status(crate::scan::FindingStatus::Confirmed);
                f.set_severity_override(Some(crate::scan::Severity::Low));
                f.notes = "Confirmed low priority".into();
            }
        }
        crate::project::write(&file, &project.display().to_string()).expect("save triaged project");

        // Second run reports the same findings at Certain confidence
        let (code, _, err) = run_tool_cli(&format!(
            "tool run ScannerB --config {} --target https://shop.test/api --project {}",
            cfg.display(),
            project.display()
        ));
        assert_eq!(code, EXIT_OK, "second tool run: {err}");

        let after = crate::project::read_all(&project.display().to_string()).expect("reload project");
        assert_eq!(after.imported_findings.len(), 2);
        let rce = after.imported_findings.iter().find(|f| f.name == "Custom RCE").unwrap();
        assert_eq!(rce.confidence, crate::scan::Confidence::Certain);
        assert_eq!(rce.status, crate::scan::FindingStatus::FalsePositive);
        assert_eq!(rce.severity, crate::scan::Severity::FalsePositive);
        assert_eq!(rce.original_severity, Some(crate::scan::Severity::High));
        assert_eq!(rce.notes, "Mock endpoint only");

        let banner = after.imported_findings.iter().find(|f| f.name == "Verbose Banner").unwrap();
        assert_eq!(banner.confidence, crate::scan::Confidence::Certain);
        assert_eq!(banner.status, crate::scan::FindingStatus::Confirmed);
        assert_eq!(banner.severity_override, Some(crate::scan::Severity::Low));
        assert_eq!(banner.severity, crate::scan::Severity::Low);
        assert_eq!(banner.original_severity, Some(crate::scan::Severity::Medium));
        assert_eq!(banner.notes, "Confirmed low priority");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--fail-on-findings` turns a clean run that reported findings (ForgeJson, SARIF 2.1.0,
    /// or Nuclei JSONL) into exit code 2, and leaves one that reported nothing at 0.
    #[cfg(unix)]
    #[test]
    fn fail_on_findings_reports_through_the_exit_code_matrix() {
        let dir = work_dir("fail-on-findings");
        let cfg = dir.join("config");
        let mut quiet = shell_tool(&dir, "Quiet", "echo '{\"findings\":[]}'\n", "");
        quiet.findings_format = crate::tooling::FindingsFormat::ForgeJson;
        let mut noisy = shell_tool(&dir, "Noisy", &format!("cat <<'DOC'\n{TWO_FINDINGS}\nDOC\n"), "");
        noisy.findings_format = crate::tooling::FindingsFormat::ForgeJson;

        let sarif_doc = r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"sec","rules":[{"id":"R1","name":"Weak TLS"}]}},"results":[{"ruleId":"R1","level":"error","message":{"text":"Weak cipher"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"https://shop.test/login"}}}]}]}]}"#;
        let mut sarif_tool = shell_tool(&dir, "SarifTool", &format!("cat <<'DOC'\n{sarif_doc}\nDOC\n"), "");
        sarif_tool.findings_format = crate::tooling::FindingsFormat::Sarif;

        let nuclei_doc = r#"{"template-id":"git-config","info":{"name":"Exposed Git Config","severity":"high"},"matched-at":"https://shop.test/.git/config"}"#;
        let mut nuclei_tool = shell_tool(&dir, "NucleiTool", &format!("cat <<'DOC'\n{nuclei_doc}\nDOC\n"), "");
        nuclei_tool.findings_format = crate::tooling::FindingsFormat::NucleiJsonl;

        saved_settings(&cfg, vec![quiet, noisy, sarif_tool, nuclei_tool]);
        let cases: [(&str, bool, i32); 6] = [
            ("Quiet", false, EXIT_OK),
            ("Quiet", true, EXIT_OK),
            ("Noisy", false, EXIT_OK),
            ("Noisy", true, EXIT_FINDINGS),
            ("SarifTool", true, EXIT_FINDINGS),
            ("NucleiTool", true, EXIT_FINDINGS),
        ];
        assert_table!(cases, |idx, (name, strict, want)| {
            let flag = if strict { " --fail-on-findings" } else { "" };
            let (code, out, err) = run_tool_cli(&format!(
                "tool run {name} --config {} --target http://shop.test/{flag}",
                cfg.display()
            ));
            assert_eq!(code, want, "case #{idx}: {name}{flag}\nout: {out}\nerr: {err}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Everything `tool run` can refuse to do, and what it says about it.
    #[cfg(unix)]
    #[test]
    fn an_unattended_run_that_cannot_finish_ends_with_one_matrix() {
        let dir = work_dir("failures");
        let cfg = dir.join("config");
        let refuse = shell_tool(&dir, "Broken", "echo 'it would not start' >&2\nexit 3\n", "");
        let note = shell_tool(&dir, "Fine", "echo 'this one is fine'\n", "");
        saved_settings(&cfg, vec![refuse, note]);
        struct Case {
            name: &'static str,
            line: String,
            want: i32,
            says: &'static str,
            on_err: bool,
        }
        let cases = [
            Case {
                name: "no program of that name",
                line: format!("tool run Nothing --config {} --target http://shop.test/", cfg.display()),
                want: EXIT_FAILED,
                says: "No program is called",
                on_err: true,
            },
            Case {
                name: "no address to run it on",
                line: format!("tool run Fine --config {}", cfg.display()),
                want: EXIT_FAILED,
                says: "needs --target",
                on_err: true,
            },
            Case {
                name: "a program that failed",
                line: format!("tool run Broken --config {} --target http://shop.test/", cfg.display()),
                want: EXIT_FAILED,
                says: "Failed (exit status 3)",
                on_err: true,
            },
            Case {
                name: "a project that is not a project",
                line: format!(
                    "tool run Fine --config {} --target http://shop.test/ --project {}",
                    cfg.display(),
                    dir.join("Broken.sh").display()
                ),
                want: EXIT_FAILED,
                says: "Not a project file",
                on_err: true,
            },
        ];
        assert_table!(cases, |idx, case| {
            let (code, out, err) = run_tool_cli(&case.line);
            assert_eq!(code, case.want, "case #{idx} ({}):\nout: {out}\nerr: {err}", case.name);
            let looked_in = if case.on_err { &err } else { &out };
            assert!(
                looked_in.contains(case.says),
                "case #{idx} ({}): expected {:?}\nout: {out}\nerr: {err}",
                case.name,
                case.says
            );
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Legacy flat top-level tool flags are removed; every flag advertised in USAGE is parsed.
    #[test]
    fn legacy_flat_tool_flags_are_refused_and_usage_matches_parser() {
        for flag in [
            "--tool Survey",
            "--req /tmp/req.txt",
            "--res /tmp/res.txt",
            "--report /tmp/r.html",
            "--fail-on-findings",
            "--import /tmp/tools.json",
            "--export Survey",
            "--export-all",
            "--out /tmp/tools.json",
            "--run-plan Nightly",
            "--list-plans",
            "--run-file /tmp/b.json",
            "--on-conflict skip",
        ] {
            let got = refused(flag);
            assert!(got.contains("is not a flag"), "{flag:?} should be refused, said {got:?}");
        }
        // every flag the usage text advertises (except subcommand-only --fail-on-findings in exit-code note)
        // is one the top-level parser knows
        for word in USAGE.split_whitespace().filter(|w| w.starts_with("--") && w.len() > 2) {
            let flag = word.trim_end_matches(|c: char| !c.is_alphanumeric() && c != '-');
            if flag == "--fail-on-findings" {
                continue;
            }
            let e = parse(vec![flag.to_string()]).err().unwrap_or_default();
            assert!(!e.contains("is not a flag"), "{flag:?} is in the usage text but not in the parser");
        }
    }

    /// `tool export` and `tool import` round-trip external tools as lean JSON arrays
    /// and assign unique numbered names on collision.
    #[cfg(unix)]
    #[test]
    fn export_and_import_tools_json_round_trip() {
        let dir = work_dir("tools-json-cli");
        let (theirs, mine) = (dir.join("theirs"), dir.join("mine"));
        let note = shell_tool(&dir, "note", "echo first\n", "{url}");
        let other = shell_tool(&dir, "other", "echo second\n", "");
        saved_settings(&theirs, vec![note, other]);

        // Export a single tool
        let single_path = dir.join("note.json");
        let (code, out, err) = run_tool_cli(&format!(
            "tool export note --config {} --out {}",
            theirs.display(),
            single_path.display()
        ));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(out.contains("Wrote 1 program"), "{out}");

        // Export all tools (omit <name>)
        let all_path = dir.join("all.json");
        let (code, out, err) = run_tool_cli(&format!(
            "tool export --config {} --out {}",
            theirs.display(),
            all_path.display()
        ));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(out.contains("Wrote 2 programs"), "{out}");

        // Import into empty config
        let (code, out, err) = run_tool_cli(&format!(
            "tool import {} --config {}",
            single_path.display(),
            mine.display()
        ));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(out.contains("Program \"note\": registered"), "{out}");

        // Importing all tools numbers the colliding "note" as "note (2)"
        let (code, out, err) = run_tool_cli(&format!(
            "tool import {} --config {}",
            all_path.display(),
            mine.display()
        ));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(out.contains("Program \"note (2)\": registered"), "{out}");
        let after = crate::settings::UserSettings::load(&mine).expect("readable");
        let names: Vec<&str> = after.external_tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["note", "note (2)", "other"]);

        // Error paths
        let (code, _, e) = run_tool_cli(&format!("tool export --config {}", theirs.display()));
        assert_eq!(code, EXIT_FAILED);
        assert!(e.contains("needs --out"), "{e}");
        let (code, _, e) = run_tool_cli(&format!(
            "tool export Nothing --config {} --out {}",
            theirs.display(),
            all_path.display()
        ));
        assert_eq!(code, EXIT_FAILED);
        assert!(e.contains("No program is called"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `tool run` passes `--req`, `--res`, `--proxy`, and one-off `--args` overrides cleanly.
    #[cfg(unix)]
    #[test]
    fn a_single_program_runs_with_the_files_and_values_it_was_given() {
        let dir = work_dir("single-tool");
        let cfg = dir.join("config");
        let mut survey = shell_tool(
            &dir,
            "survey",
            "echo \"host=$1\"\necho \"proxy=$4\"\necho \"env_proxy=$HTTP_PROXY\"\nhead -n 1 \"$2\"\nhead -n 1 \"$3\"\n",
            "{host} {req_file} {res_file} {proxy}",
        );
        survey.stdin_mode = crate::tooling::ToolStdinMode::RawRequest;
        survey.route_via_proxy = true;
        let unfinished = ExternalTool { name: "unfinished".into(), ..Default::default() };
        saved_settings(&cfg, vec![survey, unfinished]);
        let req = dir.join("request.txt");
        let res = dir.join("response.txt");
        std::fs::write(&req, "GET /account HTTP/1.1\r\nHost: shop.test\r\n\r\n").expect("a request");
        std::fs::write(&res, "HTTP/1.1 200 OK\r\n\r\nok").expect("a response");

        let (code, out, err) = run_tool_cli(&format!(
            "tool run survey --config {} --target http://shop.test/account --req {} --res {} --proxy http://127.0.0.1:8080",
            cfg.display(),
            req.display(),
            res.display()
        ));
        assert_eq!(code, EXIT_OK, "out: {out}\nerr: {err}");
        assert!(err.contains("survey on http://shop.test/account."), "{err}");
        assert!(out.contains("host=shop.test"), "the host placeholder reached the template: {out}");
        assert!(out.contains("proxy=http://127.0.0.1:8080"), "{{proxy}} placeholder reached the template: {out}");
        assert!(out.contains("env_proxy=http://127.0.0.1:8080"), "route_via_proxy injected HTTP_PROXY: {out}");
        assert!(out.contains("GET /account HTTP/1.1"), "{{req_file}} held the request: {out}");
        assert!(out.contains("HTTP/1.1 200 OK"), "{{res_file}} held the response: {out}");
        assert!(err.contains("0 reported, 0 new."), "{err}");
        assert!(!out.contains("survey on http://shop.test/account."), "banner must not leak to stdout: {out}");
        assert!(!out.contains("0 reported, 0 new."), "summary must not leak to stdout: {out}");

        // `--args` overrides the template for this run without mutating saved settings.
        let mut override_args = vec![
            "tool".to_string(),
            "run".to_string(),
            "survey".to_string(),
            "--config".to_string(),
            cfg.display().to_string(),
            "--target".to_string(),
            "http://shop.test/override".to_string(),
            "--args".to_string(),
            format!("{} {{path}} /dev/null /dev/null custom-proxy", dir.join("survey.sh").display()),
        ];
        let (mut out_buf, mut err_buf) = (Vec::new(), Vec::new());
        let code = run_subcommand(&override_args, &mut out_buf, &mut err_buf).unwrap();
        let out_s = String::from_utf8_lossy(&out_buf);
        assert_eq!(code, EXIT_OK, "out: {out_s}\nerr: {}", String::from_utf8_lossy(&err_buf));
        assert!(out_s.contains("host=/override"), "override args used: {out_s}");
        assert!(out_s.contains("proxy=custom-proxy"), "override args used: {out_s}");
        let reloaded = crate::settings::UserSettings::load(&cfg).unwrap();
        assert!(reloaded.external_tools[0].args.contains("{req_file}"), "saved args unchanged");
        override_args.clear();

        let cases: [(String, &str); 3] = [
            (format!("tool run nothing --config {} --target http://shop.test/", cfg.display()), "No program is called"),
            (
                format!("tool run unfinished --config {} --target http://shop.test/", cfg.display()),
                "cannot be run",
            ),
            (
                format!(
                    "tool run survey --config {} --target http://shop.test/ --req {}",
                    cfg.display(),
                    dir.join("not-there.txt").display()
                ),
                "Couldn't read the request",
            ),
        ];
        assert_table!(cases, |idx, (text, says)| {
            let (code, out, err) = run_tool_cli(&text);
            assert_eq!(code, EXIT_FAILED, "case #{idx}: out: {out}\nerr: {err}");
            assert!(err.contains(says), "case #{idx}: wanted {says:?}, said {err:?}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod terminal_out_tests {
    use super::*;
    use crate::test_utils::assert_table;

    /// At a terminal, output that does not end in a newline gets one, so the shell prompt does
    /// not land glued to the last byte. Redirected or piped, the bytes are left exactly as the
    /// subcommand wrote them -- `decode gzip-decode > out.bin` must not gain a stray byte.
    #[test]
    fn a_trailing_newline_is_added_only_at_a_terminal() {
        let cases = [
            ("needs one", true, "%61%20%62", "%61%20%62\n"),
            ("already has one", true, "line\n", "line\n"),
            ("nothing written", true, "", ""),
            ("redirected, untouched", false, "%61%20%62", "%61%20%62"),
            ("redirected binary", false, "\u{1}\u{2}\u{0}", "\u{1}\u{2}\u{0}"),
        ];
        assert_table!(cases, |(name, tty, written, expected)| {
            let mut sink: Vec<u8> = Vec::new();
            {
                let mut out = TerminalOut::new(&mut sink, tty);
                out.write_all(written.as_bytes()).unwrap();
                out.finish();
            }
            assert_eq!(String::from_utf8_lossy(&sink), expected, "{name}");
        });
    }
}

#[cfg(test)]
mod subcommand_tests {
    use super::*;
    use crate::test_utils::assert_table;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// Run a subcommand engine with these argument strings, returning (exit, stdout, stderr).
    fn run(f: fn(&[String], &mut dyn Write, &mut dyn Write) -> i32, args: &[&str]) -> (i32, String, String) {
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = f(&argv, &mut out, &mut err);
        (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
    }

    /// A directory of this test's own.
    fn work_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("forge-sub-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a place to work");
        dir
    }

    /// A local HTTP server that answers each request with `handler(path, body) -> (code, body)`,
    /// serving on a loopback port for the life of the test. Returns its origin URL.
    fn serve(handler: impl Fn(&str, &str) -> (u16, String) + Send + Sync + 'static) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let Ok(peek) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(peek);
                let mut head = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    head.push_str(&line);
                }
                let path = head.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_string();
                let clen = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                let mut body = vec![0u8; clen];
                let _ = reader.read_exact(&mut body);
                let (code, rbody) = handler(&path, &String::from_utf8_lossy(&body));
                let reason = if code == 200 { "OK" } else { "Not Found" };
                // it answers one request per connection and says so: a client that kept the
                // connection for the next request would find it closed, and Windows resets a
                // request sent on one rather than letting it be retried
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    rbody.len(),
                    rbody
                );
                let mut stream = stream;
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        origin
    }

    // ---- parsing and routing --------------------------------------------

    /// A subcommand is the first argument when it names one; a flag or a path is not one, so
    /// the flat flags keep it.
    #[test]
    fn a_leading_subcommand_name_routes_and_nothing_else_does() {
        for name in SUBCOMMANDS {
            assert_eq!(subcommand_of(&[name.to_string()]), Some(name));
            assert_eq!(subcommand_of(&[name.to_string(), "--help".into()]), Some(name));
        }
        for not_a_sub in [vec!["--light"], vec!["triage.forge"], vec!["--run-plan", "scan"], vec![]] {
            let argv: Vec<String> = not_a_sub.iter().map(|s| s.to_string()).collect();
            assert_eq!(subcommand_of(&argv), None, "{not_a_sub:?} is not a subcommand");
        }
        // the top-level usage names every subcommand it routes
        for name in SUBCOMMANDS {
            assert!(USAGE.contains(name), "the usage text lists {name:?}");
        }
    }

    /// Every subcommand prints its own help and stops, touching no network.
    #[test]
    fn each_subcommand_has_its_own_help() {
        type SubFn = fn(&[String], &mut dyn Write, &mut dyn Write) -> i32;
        let subs: [(&str, SubFn); 8] = [
            ("scan", sub_scan),
            ("intruder", sub_intruder),
            ("repeat", sub_repeat),
            ("proxy", sub_proxy),
            ("sequence", sub_sequence),
            ("decode", sub_decode),
            ("discover", sub_discover),
            ("tool", sub_tool),
        ];
        assert_table!(subs, |idx, (name, f)| {
            let (code, out, err) = run(f, &["--help"]);
            assert_eq!(code, EXIT_OK, "case #{idx}: {name} --help ends well");
            assert!(out.contains(&format!("forgeproxy {name}")), "case #{idx}: {name} prints its own usage: {out}");
            assert!(err.is_empty(), "case #{idx}: {name} --help says nothing on the error stream");
        });
        // an unknown flag on a subcommand is refused, naming it
        let (code, _, err) = run(sub_decode, &["url-decode", "--nope"]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("--nope is not a flag"), "{err}");
    }

    /// The flat flags still parse cleanly for opening the desktop app.
    #[test]
    fn the_flat_flags_are_untouched() {
        // a positional project path is still that, and is not mistaken for a subcommand
        let o = parse(vec!["triage.forge".into()]).expect("reads");
        assert_eq!(o.project.as_deref(), Some("triage.forge"));
        let o = parse(vec!["--target".into(), "http://h/".into(), "--port".into(), "8081".into()]).expect("reads");
        assert_eq!(o.target.as_deref(), Some("http://h/"));
        assert_eq!(o.port, Some(8081));
    }

    // ---- decode ---------------------------------------------------------

    /// Transform chains run left to right, encode and decode are inverses, and an unknown
    /// transform (or a decode of input that does not fit) is reported with the step.
    #[test]
    fn decode_runs_transform_chains_matrix() {
        let chain = |c: &str, input: &str| -> Result<String, String> {
            let ts = parse_transforms(c)?;
            run_chain(&ts, input.as_bytes().to_vec(), None).map(|b| String::from_utf8_lossy(&b).into_owned())
        };
        // base64 of "hello" is "aGVsbG8="; url-decode first turns %3D into =
        assert_eq!(chain("url-decode,base64-decode", "aGVsbG8%3D").unwrap(), "hello");
        // a round trip returns the input
        assert_eq!(chain("base64-encode,base64-decode", "round trip").unwrap(), "round trip");
        assert_eq!(chain("url-encode,url-decode", "a b&c=d").unwrap(), "a b&c=d");
        // gzip-encode then base64-encode is a pipeline that reverses cleanly
        let packed = chain("gzip-encode,base64-encode", "compress me").unwrap();
        assert_eq!(chain("base64-decode,gzip-decode", &packed).unwrap(), "compress me");
        // A18 codecs and aliases round-trip cleanly through CLI chains
        for slug in ["unicode", "js", "javascript", "css", "base32", "quoted-printable", "qp", "deflate", "raw-deflate", "zlib", "brotli", "br"] {
            let spec = format!("{slug}-encode,{slug}-decode");
            assert_eq!(chain(&spec, "Hi <ü> ✓ 🚀").unwrap(), "Hi <ü> ✓ 🚀", "CLI round-trip {spec}");
        }
        // hashes (including SHA-3) can be chained directly
        assert_eq!(
            chain("base64-decode,sha3-256", "YWJj").unwrap(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        // HMAC requires a key when omitted
        let e = chain("hmac-sha256", "msg").unwrap_err();
        assert!(e.contains("step 1 (hmac-sha256)") && e.contains("--key"), "{e}");
        // an unknown transform is refused, naming it
        let e = chain("url-decode,frobnicate", "x").unwrap_err();
        assert!(e.contains("\"frobnicate\" is not a transform"), "{e}");
        // a decode that cannot be done names the step and what it expected (plain text is
        // not a gzip stream, so gzip-decode cannot make anything of it)
        let e = chain("gzip-decode", "not compressed").unwrap_err();
        assert!(e.contains("step 1") && e.to_lowercase().contains("gzip"), "{e}");
    }

    /// decode reads its input from --input or --file, and writes the result to stdout; --json
    /// wraps it with the chain that produced it.
    #[test]
    fn decode_reads_input_and_writes_output() {
        let (code, out, _) = run(sub_decode, &["base64-decode", "--input", "aGVsbG8="]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(out, "hello");

        let dir = work_dir("decode-file");
        let path = dir.join("in.txt");
        std::fs::write(&path, "aGVsbG8=").unwrap();
        let (code, out, _) = run(sub_decode, &["base64-decode", "--file", path.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert_eq!(out, "hello");

        let (code, out, _) = run(sub_decode, &["base64-decode", "--input", "aGVsbG8=", "--json"]);
        assert_eq!(code, EXIT_OK);
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(v["output"], "hello");
        assert_eq!(v["transforms"][0], "base64-decode");

        // HMAC with --key and --key-hex
        let (code, out, err) = run(
            sub_decode,
            &["hmac-sha256", "--key", "key", "--input", "The quick brown fox jumps over the lazy dog"],
        );
        assert_eq!(code, EXIT_OK, "{err}");
        assert_eq!(out, "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");

        let (code, out, err) = run(
            sub_decode,
            &["hmac-sha3-256", "--key-hex", "6b6579", "--input", "The quick brown fox jumps over the lazy dog"],
        );
        assert_eq!(code, EXIT_OK, "{err}");
        assert_eq!(out, "8c6e0683409427f8931711b10ca92a506eb1fafa48fadd66d76126f47ac2c333");

        // Conflicting or invalid key flags are rejected
        let (code, _, err) = run(sub_decode, &["hmac-sha256", "--key", "a", "--key-hex", "61", "--input", "x"]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("not both"), "{err}");
        let (code, _, err) = run(sub_decode, &["hmac-sha256", "--key-hex", "zz", "--input", "x"]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("--key-hex"), "{err}");

        // a JWT is read into its header and payload
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMiLCJuYW1lIjoiQSJ9.sig";
        let (code, out, _) = run(sub_decode, &["jwt-decode", "--input", jwt]);
        assert_eq!(code, EXIT_OK, "{out}");
        assert!(out.contains("\"sub\": \"123\"") && out.contains("HS256"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- sequence -------------------------------------------------------

    /// A predictable set of tokens measures as low entropy and fails the bitstream test; a
    /// high-entropy set measures near the maximum and passes.
    #[test]
    fn sequence_tells_predictable_tokens_from_random_ones() {
        let dir = work_dir("sequence");
        let low = dir.join("low.txt");
        let high = dir.join("high.txt");
        // counting in hex: each token differs from the last in only its lowest digits
        std::fs::write(&low, (0..200).map(|i| format!("{i:032x}")).collect::<Vec<_>>().join("\n")).unwrap();
        // a cheap but well-mixed sequence: a linear congruential generator, hex-encoded
        let mut x: u128 = 0x1234_5678_9abc_def0;
        let hi: Vec<String> = (0..200)
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                format!("{x:032x}")
            })
            .collect();
        std::fs::write(&high, hi.join("\n")).unwrap();

        let analyse = |p: &std::path::Path| -> serde_json::Value {
            let (code, out, _) = run(sub_sequence, &["--file", p.to_str().unwrap(), "--json"]);
            assert_eq!(code, EXIT_OK, "{out}");
            serde_json::from_str(&out).expect("json")
        };
        let lo = analyse(&low);
        let hi = analyse(&high);
        assert_eq!(lo["sample_count"], 200);
        let lo_bits = lo["entropy_bits_per_char"].as_f64().unwrap();
        let hi_bits = hi["entropy_bits_per_char"].as_f64().unwrap();
        assert!(lo_bits < hi_bits, "predictable ({lo_bits}) is less random than mixed ({hi_bits})");
        assert!(hi_bits > 3.5, "a well-mixed hex sample is near 4 bits per character: {hi_bits}");

        // the text summary is served too
        let (code, out, _) = run(sub_sequence, &["--file", high.to_str().unwrap()]);
        assert_eq!(code, EXIT_OK);
        assert!(out.contains("Tokens analysed: 200"), "{out}");

        // neither source given is an error that says what is needed
        let (code, _, err) = run(sub_sequence, &[]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("--file") && err.contains("--url"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- repeat ---------------------------------------------------------

    /// repeat sends a raw request and shows the response, as text and as a JSON envelope, and
    /// keeps the exchange in a project when one is named.
    #[test]
    fn repeat_sends_a_request_and_persists_it() {
        let origin = serve(|path, _| (200, format!("you asked for {path}")));
        let dir = work_dir("repeat");
        let req = dir.join("req.txt");
        std::fs::write(&req, "GET /hello HTTP/1.1\r\nHost: h.test\r\n\r\n").unwrap();

        let (code, out, _) = run(sub_repeat, &["--req", req.to_str().unwrap(), "--target", &origin]);
        assert_eq!(code, EXIT_OK, "{out}");
        assert!(out.contains("200 OK") && out.contains("you asked for /hello"), "{out}");

        let project = dir.join("r.forge");
        let (code, out, _) = run(
            sub_repeat,
            &["--req", req.to_str().unwrap(), "--target", &origin, "--json", "--project", project.to_str().unwrap()],
        );
        assert_eq!(code, EXIT_OK);
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(v["status_code"], 200);
        assert!(v["response"].as_str().unwrap().contains("you asked for /hello"));
        let saved = crate::project::read_all(&project.display().to_string()).expect("the project");
        assert_eq!(saved.history.len(), 1);
        assert_eq!(saved.history[0].tool, "Repeater");
        assert_eq!(saved.history[0].path, "/hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- intruder -------------------------------------------------------

    /// A payload with a space reaches the target whole, and --raw-payloads turns that off.
    ///
    /// Unencoded, the space ends the request line: the target reads the rest as the HTTP
    /// version and sees only the first word, while the result still comes back 200.
    #[test]
    fn intruder_encodes_payloads_unless_told_to_send_them_raw() {
        // 200 only when the whole payload arrived as one query value; a raw space ends the
        // request line, so the target then sees just "1" and answers 404
        let origin = serve(|path, _| {
            if path == "/s?q=1%20OR%201" { (200, "whole".into()) } else { (404, "truncated".into()) }
        });
        let dir = work_dir("intruder-encode");
        let req = dir.join("req.txt");
        std::fs::write(&req, "GET /s?q=\u{00a7}x\u{00a7} HTTP/1.1\r\nHost: h.test\r\n\r\n").unwrap();
        let words = dir.join("words.txt");
        std::fs::write(&words, "1 OR 1\n").unwrap();

        let args = [
            "--req", req.to_str().unwrap(), "--wordlist", words.to_str().unwrap(),
            "--target", &origin, "--json",
        ];
        let (code, out, _) = run(sub_intruder, &args);
        assert_eq!(code, EXIT_OK, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(v["results"][0]["status"], "200 OK", "the whole payload reached the target: {out}");

        let mut raw_args = args.to_vec();
        raw_args.push("--raw-payloads");
        let (code, out, _) = run(sub_intruder, &raw_args);
        assert_eq!(code, EXIT_OK, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(v["results"][0]["status"], "404 Not Found", "raw sends the bytes as typed, space and all: {out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// intruder substitutes each word into the marked position, filters by status and length,
    /// and records the exchanges.
    #[test]
    fn intruder_replays_filters_and_persists() {
        // the server says 200 for the word "admin", 404 for anything else, echoing the body
        let origin = serve(|_, body| if body.contains("admin") { (200, "welcome".into()) } else { (404, "no".into()) });
        let dir = work_dir("intruder");
        let req = dir.join("req.txt");
        // the body is exactly the marked position, so each word becomes the whole body
        std::fs::write(&req, "POST /login HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\n\r\n\u{00a7}x\u{00a7}").unwrap();
        let words = dir.join("words.txt");
        std::fs::write(&words, "admin\nguest\nroot\n").unwrap();

        // all three, as JSON
        let (code, out, _) = run(
            sub_intruder,
            &["--req", req.to_str().unwrap(), "--wordlist", words.to_str().unwrap(), "--target", &origin, "--json"],
        );
        assert_eq!(code, EXIT_OK, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        let results = v["results"].as_array().unwrap();
        assert_eq!(results.len(), 3, "one per word");
        let admin = results.iter().find(|r| r["payload"] == "admin").unwrap();
        assert_eq!(admin["status_code"], 200, "the substitution reached the body");
        assert!(results.iter().any(|r| r["payload"] == "guest" && r["status_code"] == 404));

        // keep only the 200s
        let (code, out, _) = run(
            sub_intruder,
            &["--req", req.to_str().unwrap(), "--wordlist", words.to_str().unwrap(), "--target", &origin, "--match-status", "200"],
        );
        assert_eq!(code, EXIT_OK);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 1, "only the matching one: {out}");
        assert!(lines[0].contains("admin") && lines[0].contains("200 OK"), "{out}");

        // hide the length the 404s share ("no" -> 2)
        let (code, out, _) = run(
            sub_intruder,
            &["--req", req.to_str().unwrap(), "--wordlist", words.to_str().unwrap(), "--target", &origin, "--hide-length", "2"],
        );
        assert_eq!(code, EXIT_OK);
        assert!(out.lines().all(|l| l.contains("admin")), "the 404s were hidden by length: {out}");

        // and the exchanges are kept
        let project = dir.join("i.forge");
        let (code, _, _) = run(
            sub_intruder,
            &["--req", req.to_str().unwrap(), "--wordlist", words.to_str().unwrap(), "--target", &origin, "--project", project.to_str().unwrap()],
        );
        assert_eq!(code, EXIT_OK);
        let saved = crate::project::read_all(&project.display().to_string()).expect("the project");
        assert_eq!(saved.history.len(), 3);
        assert!(saved.history.iter().all(|e| e.tool == "Intruder"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The resource pool a run uses is the settings file's, with the command line's
    /// --delay-ms, --retries and --no-backoff over it, held to sane bounds.
    #[test]
    fn pool_options_override_the_settings() {
        let settings = crate::settings::UserSettings { pool_retries: 4, pool_back_off: true, ..Default::default() };
        let parse = |args: &[&str]| SubArgs::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), &["--delay-ms", "--retries"], &["--no-backoff"], &[]).unwrap();
        let p = pool_options(&parse(&[]), &settings, 3, 250).unwrap();
        assert_eq!((p.concurrency, p.delay_ms, p.retries, p.back_off), (3, 250, 4, true));
        let p = pool_options(&parse(&["--delay-ms", "1000", "--retries", "0", "--no-backoff"]), &settings, 3, 250).unwrap();
        assert_eq!((p.delay_ms, p.retries, p.back_off), (1000, 0, false));
        let p = pool_options(&parse(&["--retries", "99"]), &settings, 3, 0).unwrap();
        assert_eq!(p.retries, 10, "held to the bound");
        assert!(pool_options(&parse(&["--delay-ms", "soon"]), &settings, 3, 0).is_err());
    }

    /// intruder takes its values from a generated set as well as a file: a number range,
    /// zero-padded and prefixed, or every string of a character set, and says what is wrong
    /// with a set it can't use.
    #[test]
    fn intruder_generates_its_input_sets() {
        let origin = serve(|_, body| if body == "id007" { (200, "found".into()) } else { (404, "no".into()) });
        let dir = work_dir("intruder-gen");
        let req = dir.join("req.txt");
        std::fs::write(&req, "POST /look HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\n\r\n\u{00a7}x\u{00a7}").unwrap();
        let req = req.to_str().unwrap();

        let (code, out, _) = run(sub_intruder, &["--req", req, "--numbers", "1:10:1:3", "--prefix", "id", "--target", &origin, "--json"]);
        assert_eq!(code, EXIT_OK, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        let results = v["results"].as_array().unwrap();
        assert_eq!(results.len(), 10, "one per number");
        assert!(results.iter().any(|r| r["payload"] == "id007" && r["status_code"] == 200), "{out}");

        let (code, out, _) = run(sub_intruder, &["--req", req, "--charset", "ab", "--length", "1:2", "--target", &origin, "--json"]);
        assert_eq!(code, EXIT_OK, "{out}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        let mut sent: Vec<String> = v["results"].as_array().unwrap().iter().map(|r| r["payload"].as_str().unwrap().to_string()).collect();
        sent.sort();
        assert_eq!(sent, ["a", "aa", "ab", "b", "ba", "bb"]);

        for (args, says) in [
            (vec!["--numbers", "1-10"], "FROM:TO"),
            (vec!["--numbers", "1:10:0"], "step by 0"),
            (vec!["--charset", "ab", "--length", "0"], "--length"),
            (vec!["--numbers", "1:2", "--charset", "ab"], "only one of"),
            (vec![], "one of --wordlist"),
        ] {
            let mut argv = vec!["--req", req, "--target", &origin];
            argv.extend(args.iter().copied());
            let (code, _, err) = run(sub_intruder, &argv);
            assert_eq!(code, EXIT_FAILED, "{args:?}");
            assert!(err.contains(says), "{args:?}: {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- scan -----------------------------------------------------------

    /// scan audits a page, reporting the issues it finds, writing a report and a project, and
    /// ending with code 2 when asked to fail on findings.
    #[test]
    fn scan_detects_reports_and_sets_the_exit_code() {
        // a directory-listing page that reflects the query value: two findings at least
        let origin = serve(|path, _| {
            let q = path.split("q=").nth(1).unwrap_or("").split('&').next().unwrap_or("");
            (200, format!("<title>Index of /files</title>reflected:{q}"))
        });
        let dir = work_dir("scan");
        let report = dir.join("out").join("report.xml");
        let project = dir.join("s.forge");
        let url = format!("{origin}/files/");

        let (code, out, _) = run(
            sub_scan,
            &[&url, "--report", report.to_str().unwrap(), "--project", project.to_str().unwrap()],
        );
        assert_eq!(code, EXIT_OK, "without --fail-on-findings a scan that found things still ends 0: {out}");
        assert!(out.contains("Directory listing"), "{out}");
        assert!(out.contains("reflected") || out.contains("Input returned"), "{out}");

        let xml = std::fs::read_to_string(&report).expect("the report");
        assert!(xml.starts_with("<?xml") && xml.contains("Directory listing"), "{xml}");
        let saved = crate::project::read_all(&project.display().to_string()).expect("the project");
        assert!(!saved.imported_findings.is_empty(), "findings kept");
        assert!(!saved.history.is_empty(), "traffic kept");

        // the JSON shape, and the exit code when told to fail on findings
        let (code, out, _) = run(sub_scan, &[&url, "--json", "--fail-on-findings"]);
        assert_eq!(code, EXIT_FINDINGS, "fail-on-findings turns a finding into exit 2");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert!(v["findings"].as_array().unwrap().iter().any(|f| f["name"] == "Directory listing"), "{out}");

        // a scan with no URL says so
        let (code, _, err) = run(sub_scan, &["--json"]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("needs a URL"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Credentials given on the command line that never reach a login form are reported on
    /// stderr, so a headless run cannot quietly come back as an anonymous visitor's view of the
    /// site while looking like a full authenticated audit.
    #[test]
    fn scan_says_so_when_the_login_never_happened() {
        let origin = serve(|_path, _| (200, "<html><body>no form here</body></html>".to_string()));
        let (code, _out, err) = run(
            sub_scan,
            &[&origin, "--login-user", "agent", "--login-password", "secret", "--intensity", "passive"],
        );
        assert_eq!(code, EXIT_OK, "the scan still finishes: {err}");
        assert!(err.contains("never submitted"), "the unused credentials are reported: {err}");
        assert!(err.contains("no login form"), "and why: {err}");
    }

    /// scan given an Interactor relay plants out-of-band canaries, polls the relay, and turns a
    /// callback into a reported finding that drives the --fail-on-findings exit code to 2.
    #[test]
    fn scan_reports_out_of_band_callbacks_and_fails_on_them() {
        let mocks = crate::test_utils::OastMocks::start();
        let url = format!("{}/app", mocks.target);

        let (code, out, _) = run(
            sub_scan,
            &[&url, "--json", "--fail-on-findings", "--interactor", &mocks.relay, "--oast-settle-ms", "150"],
        );
        assert_eq!(code, EXIT_FINDINGS, "an out-of-band callback is a finding, so --fail-on-findings exits 2: {out}");
        let v: serde_json::Value = serde_json::from_str(&out).expect("json");
        let names: Vec<&str> = v["findings"].as_array().unwrap().iter().filter_map(|f| f["name"].as_str()).collect();
        assert!(names.iter().any(|n| n.contains("SSRF")), "the SSRF callback is reported: {names:?}");
        assert!(!mocks.seen.lock().unwrap().is_empty(), "canaries reached the target");
    }

    // ---- proxy ----------------------------------------------------------

    /// proxy runs for its duration with no window, forwards a request to a real server, and
    /// writes what it captured to the project.
    #[test]
    fn proxy_captures_a_request_and_writes_the_project() {
        let origin = serve(|path, _| (200, format!("served {path}")));
        let host_port = origin.trim_start_matches("http://").to_string();
        let dir = work_dir("proxy");
        let project = dir.join("cap.forge");

        // the proxy runs on its own thread so this one can drive a request through it
        let proxy_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let p = l.local_addr().unwrap().port();
            drop(l);
            p
        };
        let project_arg = project.display().to_string();
        let handle = std::thread::spawn(move || {
            let argv: Vec<String> = ["--port", &proxy_port.to_string(), "--project", &project_arg, "--duration", "3"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            // a flag of its own, so the test process's Ctrl+C is left alone
            sub_proxy_until(&argv, &mut out, &mut err, Some(Arc::new(AtomicBool::new(false))))
        });

        // Wait for the listener to come up, then send an absolute-form request as a browser's proxy would.
        let answer = through_proxy(proxy_port, &host_port, "/proxied");
        assert!(answer.contains("served /proxied"), "proxy forwarded the response: {answer:?}");

        let code = handle.join().expect("the proxy thread");
        assert_eq!(code, EXIT_OK);
        let saved = crate::project::read_all(&project.display().to_string()).expect("the project was written");
        assert!(saved.history.iter().any(|e| e.path == "/proxied"), "the proxied request was captured: {:?}",
            saved.history.iter().map(|e| e.path.clone()).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A free loopback port, released for the proxy to take.
    fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    /// Send one absolute-form request through the proxy on `proxy_port`, retrying while the
    /// listener comes up, and read the whole answer.
    fn through_proxy(proxy_port: u16, host_port: &str, path: &str) -> String {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match std::net::TcpStream::connect(("127.0.0.1", proxy_port)) {
                Ok(mut stream) => {
                    let req = format!("GET http://{host_port}{path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
                    stream.write_all(req.as_bytes()).expect("the request is sent");
                    let mut answer = String::new();
                    let _ = stream.read_to_string(&mut answer);
                    return answer;
                }
                Err(_) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(e) => panic!("the proxy never listened on {proxy_port}: {e}"),
            }
        }
    }

    /// Raising the shutdown flag ends a long --duration run within moments: the listener closes,
    /// everything captured is in the project, and the exit code is 0.
    #[test]
    fn proxy_stops_at_once_when_the_shutdown_flag_is_raised() {
        let origin = serve(|path, _| (200, format!("served {path}")));
        let host_port = origin.trim_start_matches("http://").to_string();
        let dir = work_dir("proxy-stop");
        let project = dir.join("stop.forge");
        let proxy_port = free_port();
        let project_arg = project.display().to_string();
        let shutdown = Arc::new(AtomicBool::new(false));
        let raised = shutdown.clone();
        let handle = std::thread::spawn(move || {
            let argv: Vec<String> = ["--bind", "127.0.0.1", "--port", &proxy_port.to_string(), "--project", &project_arg, "--duration", "600"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = sub_proxy_until(&argv, &mut out, &mut err, Some(raised));
            (code, String::from_utf8_lossy(&err).into_owned())
        });

        for path in ["/first", "/second"] {
            let answer = through_proxy(proxy_port, &host_port, path);
            assert!(answer.contains(&format!("served {path}")), "the proxy forwarded {path}: {answer:?}");
        }

        let asked = std::time::Instant::now();
        shutdown.store(true, Ordering::SeqCst);
        let (code, err) = handle.join().expect("the proxy thread");
        let took = asked.elapsed();
        assert_eq!(code, EXIT_OK, "{err}");
        assert!(took < std::time::Duration::from_secs(2), "stopped in {took:?}, not at the 600 s deadline");
        assert!(err.contains("Captured 2 requests") && err.contains(&project.display().to_string()), "{err}");

        // the listener is closed: the proxy no longer forwards on its port. (The port itself may
        // already belong to a listener of another test running alongside, so what is checked is
        // that nothing there forwards a request through to the origin.)
        if let Ok(mut s) = std::net::TcpStream::connect(("127.0.0.1", proxy_port)) {
            use std::io::{Read, Write};
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(500)));
            let _ = s.write_all(format!("GET http://{host_port}/third HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n").as_bytes());
            let mut answer = Vec::new();
            let _ = s.read_to_end(&mut answer);
            assert!(!String::from_utf8_lossy(&answer).contains("served /third"), "the proxy still forwards after shutdown");
        }

        let saved = crate::project::read_all(&project.display().to_string()).expect("the project was written");
        let mut paths: Vec<String> = saved.history.iter().map(|e| e.path.clone()).collect();
        paths.sort();
        assert_eq!(paths, ["/first", "/second"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_browser_crawl_falls_back_gracefully_and_validates_login_json() {
        let origin = serve(|_path, _| (200, "<html><body>ok</body></html>".into()));
        let dir = work_dir("cli-browser-crawl");

        // Invalid --browser-login JSON fails fast with a clear error.
        let bad_login = dir.join("bad-login.json");
        std::fs::write(&bad_login, "not json").unwrap();
        let bad_login_s = bad_login.display().to_string();
        let (code, _out, err) = run(sub_scan, &[&origin, "--browser-login", &bad_login_s]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("Couldn't parse --browser-login"), "{err}");

        // Unavailable --browser-binary warns and still completes the static scan cleanly.
        let missing_bin = dir.join("no-such-chromium").display().to_string();
        let (code, _out, err) = run(
            sub_scan,
            &[
                &origin,
                "--crawl",
                "--intensity",
                "passive",
                "--browser-crawl",
                "--browser-binary",
                &missing_bin,
            ],
        );
        assert_eq!(code, EXIT_OK, "{err}");
        assert!(err.contains("Browser crawl (CDP) unavailable"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_ci_profile_sarif_markdown_and_baseline_gating() {
        // Proxy URL parser validation
        let http_p = parse_cli_proxy("http://alice:secret@127.0.0.1:8081").unwrap();
        assert_eq!(http_p.proxy_type, crate::upstream::UpstreamProxyType::HttpConnect);
        assert_eq!(http_p.host, "127.0.0.1");
        assert_eq!(http_p.port, 8081);
        assert_eq!(http_p.username, "alice");
        assert_eq!(http_p.password, "secret");
        let socks_p = parse_cli_proxy("socks5://127.0.0.1:1085").unwrap();
        assert_eq!(socks_p.proxy_type, crate::upstream::UpstreamProxyType::Socks5);
        assert_eq!(socks_p.port, 1085);
        assert!(parse_cli_proxy("ftp://127.0.0.1:21").is_err());

        let origin = serve(|_path, _| {
            (200, "<html><body><form method=\"POST\" action=\"/submit\"><input name=\"x\"></form></body></html>".into())
        });
        let dir = work_dir("cli-ci-mode");
        let sarif_path = dir.join("scan.sarif");
        let md_path = dir.join("scan.md");
        let sarif_s = sarif_path.display().to_string();
        let md_s = md_path.display().to_string();

        // Unknown profile fails fast.
        let (code, _, err) = run(sub_scan, &[&origin, "--profile", "NoSuchProfile"]);
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("Unknown scan profile"), "{err}");

        // Built-in Quick Passive profile + SARIF report + --fail-on-findings exits 2.
        let (code, _out, err) = run(
            sub_scan,
            &[
                &origin,
                "--profile",
                "Quick Passive",
                "--include",
                &origin,
                "--exclude",
                "/logout",
                "--insecure",
                "--timeout",
                "5",
                "--report",
                &sarif_s,
                "--fail-on-findings",
            ],
        );
        assert_eq!(code, EXIT_FINDINGS, "{err}");
        let sarif_doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
        assert_eq!(sarif_doc["version"], "2.1.0");
        assert!(!sarif_doc["runs"][0]["results"].as_array().unwrap().is_empty());

        // Re-scanning the exact same target with that SARIF report as --baseline suppresses all
        // existing findings and passes --fail-on-findings with EXIT_OK!
        let (code, out, err) = run(
            sub_scan,
            &[
                &origin,
                "--profile",
                "Quick Passive",
                "--baseline",
                &sarif_s,
                "--report",
                &md_s,
                "--fail-on-findings",
            ],
        );
        assert_eq!(code, EXIT_OK, "baseline should suppress existing issues: out={out} err={err}");
        assert!(err.contains("Baseline suppressed"), "{err}");
        let md = std::fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("## Executive Summary"), "{md}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn docs_no_open_prints_an_existing_index() {
        let dir = std::env::temp_dir().join(format!("forgeproxy-cli-docs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_s = dir.to_string_lossy().to_string();

        let args: Vec<String> = vec!["--no-open".into(), "--dir".into(), dir_s];
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sub_docs(&args, &mut out, &mut err);
        let out_s = String::from_utf8_lossy(&out);
        let err_s = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_OK, "stderr: {err_s}");
        assert!(err_s.is_empty(), "unexpected stderr: {err_s}");
        let path_str = out_s
            .lines()
            .find_map(|l| l.strip_prefix("Manual: "))
            .unwrap_or_else(|| panic!("missing Manual: line in stdout: {out_s}"));
        let index_path = Path::new(path_str.trim());
        assert!(index_path.is_file(), "expected index file to exist: {}", index_path.display());
        assert!(index_path.ends_with("index.html"));

        // Browser launch failure still prints Manual: <path>, warns to stderr, and exits 0.
        let args_open: Vec<String> = vec!["--dir".into(), dir.to_string_lossy().to_string()];
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = sub_docs_with(&args_open, &mut out2, &mut err2, |_url| {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no browser"))
        });
        assert_eq!(code2, EXIT_OK);
        assert!(String::from_utf8_lossy(&out2).contains("Manual: "));
        let err2_s = String::from_utf8_lossy(&err2);
        assert!(err2_s.contains("Could not open a browser (no browser). Open the file above manually."), "{err2_s}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn docs_unknown_page_exits_failed_and_lists_pages() {
        let args: Vec<String> = vec!["nonexistent-page".into(), "--no-open".into()];
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sub_docs(&args, &mut out, &mut err);
        let err_s = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_FAILED, "expected EXIT_FAILED (1), got {code}; stderr={err_s}");
        assert!(err_s.contains("nonexistent-page"), "{err_s}");
        assert!(err_s.contains("index"), "should list available pages: {err_s}");
        assert!(err_s.contains("cli"), "should list available pages: {err_s}");
    }

    #[test]
    fn scan_json_report_links_issues_to_project_entry_ids() {
        let origin = serve(|path, _| {
            let q = path.split("q=").nth(1).unwrap_or("").split('&').next().unwrap_or("");
            (200, format!("<title>Index of /files</title>reflected:{q}"))
        });
        let dir = work_dir("scan-entry-id");
        let report1 = dir.join("report1.json");
        let report2 = dir.join("report2.json");
        let report_no_proj = dir.join("report_no_proj.json");
        let project = dir.join("s.forge");
        let url = format!("{origin}/files/");

        let (code, _, err) = run(
            sub_scan,
            &[&url, "--report", report1.to_str().unwrap(), "--project", project.to_str().unwrap()],
        );
        assert_eq!(code, EXIT_OK, "first scan failed: {err}");
        let v1: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&report1).unwrap()).unwrap();
        let issues1 = v1["issues"].as_array().expect("issues array");
        assert!(!issues1.is_empty(), "expected findings");
        let saved1 = crate::project::read_all(&project.display().to_string()).expect("project 1");
        let ids1: std::collections::HashSet<usize> = saved1.history.iter().map(|e| e.id).collect();
        for issue in issues1 {
            let eid = issue["entry_id"].as_u64().unwrap_or_else(|| panic!("missing entry_id on issue: {issue}")) as usize;
            assert!(ids1.contains(&eid), "entry_id {eid} not found in saved history {ids1:?}");
            assert!(!issue["request"].as_str().unwrap_or("").is_empty(), "expected resolved request on issue: {issue}");
            assert!(!issue["response"].as_str().unwrap_or("").is_empty(), "expected resolved response on issue: {issue}");
        }
        assert!(
            issues1.iter().any(|i| i["name"] == crate::scan::DIRECTORY_LISTING.1 && i["response"].as_str().unwrap_or("").contains("Index of /files")),
            "passive directory listing should resolve response evidence: {issues1:?}"
        );
        let max_id_after_first = *ids1.iter().max().unwrap();

        // Second scan appending to the same project must offset entry_id past the first scan's entries.
        let (code, _, err) = run(
            sub_scan,
            &[&url, "--report", report2.to_str().unwrap(), "--project", project.to_str().unwrap()],
        );
        assert_eq!(code, EXIT_OK, "second scan failed: {err}");
        let v2: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&report2).unwrap()).unwrap();
        let issues2 = v2["issues"].as_array().expect("issues2 array");
        assert!(!issues2.is_empty(), "expected findings in second scan");
        let saved2 = crate::project::read_all(&project.display().to_string()).expect("project 2");
        let ids2: std::collections::HashSet<usize> = saved2.history.iter().map(|e| e.id).collect();
        for issue in issues2 {
            let eid = issue["entry_id"].as_u64().unwrap_or_else(|| panic!("missing entry_id on issue2: {issue}")) as usize;
            assert!(
                eid > max_id_after_first && ids2.contains(&eid),
                "second scan entry_id {eid} should exceed {max_id_after_first} and exist in history"
            );
        }

        // Without --project, no .forge store is written so entry_id should be null.
        let (code, _, err) = run(
            sub_scan,
            &[&url, "--report", report_no_proj.to_str().unwrap()],
        );
        assert_eq!(code, EXIT_OK, "no-project scan failed: {err}");
        let v3: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&report_no_proj).unwrap()).unwrap();
        let issues3 = v3["issues"].as_array().expect("issues3 array");
        assert!(!issues3.is_empty());
        for issue in issues3 {
            assert!(issue["entry_id"].is_null(), "expected null entry_id without --project: {issue}");
            assert!(!issue["request"].as_str().unwrap_or("").is_empty(), "expected resolved request even without --project: {issue}");
            assert!(!issue["response"].as_str().unwrap_or("").is_empty(), "expected resolved response even without --project: {issue}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_max_duration_stops_early_and_flushes_partial_results() {
        let origin = serve(|path, _| {
            if path != "/p0" {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            let links: String = (1..=25).map(|i| format!("<a href=\"/p{i}\">p{i}</a>")).collect();
            (200, format!("<html><head><title>Index of {path}</title></head><body>{links}</body></html>"))
        });
        let dir = work_dir("scan-max-duration");
        let project = dir.join("partial.forge");
        let report = dir.join("partial.json");
        let url = format!("{origin}/p0");
        let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let argv: Vec<String> = [
            url.as_str(),
            "--crawl",
            "--intensity",
            "passive",
            "--max-duration",
            "1",
            "--project",
            project.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = scan_cmd::sub_scan_until(&argv, &mut out, &mut err, Some(shutdown));
        let err_s = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_OK, "stderr: {err_s}");
        assert!(err_s.contains("--max-duration"), "expected duration notice: {err_s}");

        let saved = crate::project::read_all(&project.display().to_string()).expect("partial project saved");
        assert!(!saved.history.is_empty(), "expected at least one captured exchange");
        assert!(saved.history.len() < 20, "expected scan to stop before crawling all 25 pages, got {}", saved.history.len());
        let rep: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&report).expect("report")).expect("json");
        assert!(!rep["issues"].as_array().unwrap().is_empty(), "expected partial findings in report");

        // Invalid values are refused cleanly.
        let (code0, _, err0) = run(sub_scan, &[&url, "--max-duration", "0"]);
        assert_eq!(code0, EXIT_FAILED);
        assert!(err0.contains("--max-duration"), "{err0}");
        let (code_bad, _, err_bad) = run(sub_scan, &[&url, "--max-duration", "abc"]);
        assert_eq!(code_bad, EXIT_FAILED);
        assert!(err_bad.contains("--max-duration"), "{err_bad}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_subcommand_is_documented() {
        let html = forgeproxy_manual::page("cli").expect("manual should contain cli.html");
        for name in SUBCOMMANDS {
            let anchor = format!("id=\"cli-{name}\"");
            assert!(
                html.contains(&anchor),
                "cli.html is missing heading anchor {anchor} for subcommand {name}"
            );
        }
    }

    #[test]
    fn every_cli_flag_is_documented() {
        let html = forgeproxy_manual::page("cli").expect("manual should contain cli.html");
        let mut texts = vec![USAGE.to_string()];
        for name in SUBCOMMANDS {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let args = vec![name.to_string(), "--help".to_string()];
            let code = run_subcommand(&args, &mut out, &mut err).expect("subcommand routed");
            assert_eq!(code, EXIT_OK, "{name} --help failed");
            texts.push(String::from_utf8_lossy(&out).into_owned());
        }
        let mut flags = std::collections::BTreeSet::new();
        for text in &texts {
            for word in text.split_whitespace() {
                let cleaned = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
                if let Some(rest) = cleaned.strip_prefix("--") {
                    if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
                        flags.insert(cleaned.to_string());
                    }
                }
            }
        }
        assert!(!flags.is_empty(), "expected to extract CLI flags from usage text");
        for flag in &flags {
            assert!(
                html.contains(flag.as_str()),
                "cli.html is missing CLI flag {flag}"
            );
        }
    }

    #[test]
    fn fail_on_rejects_unknown_severity_and_supports_critical() {
        for bad in ["hihg", "bogus", "false positive"] {
            let (code, _, err) = run(sub_scan, &["http://127.0.0.1:1/", "--fail-on", bad]);
            assert_eq!(code, EXIT_FAILED, "unknown --fail-on {bad:?} must fail");
            assert!(err.contains("--fail-on"), "{err}");
            assert!(err.contains("critical"), "{err}");
        }

        let origin = serve(|_path, _| (200, "<html><body>ok</body></html>".to_string()));
        let (code_crit, _, err_crit) = run(
            sub_scan,
            &[&origin, "--intensity", "passive", "--fail-on", "critical"],
        );
        assert_eq!(code_crit, EXIT_OK, "info/low findings must not trigger --fail-on critical: {err_crit}");

        let (code_info, _, err_info) = run(
            sub_scan,
            &[&origin, "--intensity", "passive", "--fail-on", "info"],
        );
        assert_eq!(code_info, EXIT_FINDINGS, "missing security headers trigger --fail-on info: {err_info}");
    }

    #[test]
    fn min_confidence_filters_plain_and_json_stdout() {
        let origin = serve(|_path, _| {
            (
                200,
                "<html><script>var x = location.hash; document.body.innerHTML = x;</script></html>".to_string(),
            )
        });
        let (code_all, json_all, _) = run(sub_scan, &[&origin, "--intensity", "passive", "--json"]);
        assert_eq!(code_all, EXIT_OK);
        let parsed_all: serde_json::Value = serde_json::from_str(&json_all).expect("json");
        let all_arr = parsed_all["findings"].as_array().expect("findings array");
        assert!(
            all_arr.iter().any(|f| f["confidence"] == "Tentative"),
            "expected at least one Tentative finding before filtering: {json_all}"
        );

        let (code_json, json_certain, _) = run(
            sub_scan,
            &[&origin, "--intensity", "passive", "--min-confidence", "certain", "--json"],
        );
        assert_eq!(code_json, EXIT_OK);
        let parsed_certain: serde_json::Value = serde_json::from_str(&json_certain).expect("json");
        let certain_arr = parsed_certain["findings"].as_array().expect("findings array");
        assert!(!certain_arr.is_empty(), "expected Certain findings to remain");
        assert!(
            certain_arr.iter().all(|f| f["confidence"] == "Certain"),
            "expected only Certain findings in --json stdout: {json_certain}"
        );

        let (code_plain, plain_certain, _) = run(
            sub_scan,
            &[&origin, "--intensity", "passive", "--min-confidence", "certain"],
        );
        assert_eq!(code_plain, EXIT_OK);
        assert!(!plain_certain.contains("Tentative"), "plain stdout leaked Tentative: {plain_certain}");
        assert!(!plain_certain.contains("Firm"), "plain stdout leaked Firm: {plain_certain}");
    }

    #[test]
    fn scan_project_preserves_prior_triage_and_json_baseline_matches_active_point_and_host_level() {
        let origin = serve(|path, _| {
            let raw_q = path
                .split_once('?')
                .and_then(|(_, qs)| qs.split('&').find_map(|p| p.strip_prefix("q=")))
                .unwrap_or("");
            let q = raw_q
                .replace("%22", "\"")
                .replace("%3C", "<")
                .replace("%3c", "<")
                .replace("%3E", ">")
                .replace("%3e", ">");
            (200, format!("<html><body>echo:{q}</body></html>"))
        });

        let dir = std::env::temp_dir().join(format!("forge-scan-triage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("work dir");
        let project = dir.join("scan.forge");
        let proj_str = project.display().to_string();

        // 1. Initial scan with --project and --json
        let url1 = format!("{origin}/search?q=one&page=1");
        let (code, json1, err) = run(sub_scan, &[&url1, "--intensity", "light", "--project", &proj_str, "--json"]);
        assert_eq!(code, EXIT_OK, "initial scan failed: {err}");
        let doc1: serde_json::Value = serde_json::from_str(&json1).expect("scan --json");
        let arr1 = doc1["findings"].as_array().expect("findings array");
        let xss_item = arr1
            .iter()
            .find(|item| item["name"] == crate::scan::REFLECTED_XSS.1)
            .expect("expected reflected XSS in light scan");
        assert_eq!(xss_item["scheme"], "http");
        assert_eq!(xss_item["method"], "GET");
        assert_eq!(xss_item["point"], "query parameter \"q\"");
        assert_eq!(xss_item["status"], "New");

        // 2. Triage the reflected XSS in the saved project, then re-scan with --project
        let mut file = crate::project::read_all(&proj_str).expect("read saved project");
        let xss_saved = file
            .imported_findings
            .iter_mut()
            .find(|f| f.name == crate::scan::REFLECTED_XSS.1)
            .expect("saved XSS");
        xss_saved.set_false_positive(true);
        xss_saved.notes = "Intentional echo endpoint".into();
        crate::project::write(&file, &proj_str).expect("write triaged project");

        let url2 = format!("{origin}/search?q=one&page=2");
        let (code, _, err) = run(sub_scan, &[&url2, "--intensity", "light", "--project", &proj_str]);
        assert_eq!(code, EXIT_OK, "second scan failed: {err}");
        let reloaded = crate::project::read_all(&proj_str).expect("reload project");
        let xss_after = reloaded
            .imported_findings
            .iter()
            .find(|f| f.name == crate::scan::REFLECTED_XSS.1)
            .expect("reloaded XSS");
        assert_eq!(xss_after.status, crate::scan::FindingStatus::FalsePositive);
        assert_eq!(xss_after.severity, crate::scan::Severity::FalsePositive);
        assert_eq!(xss_after.original_severity, Some(crate::scan::Severity::High));
        assert_eq!(xss_after.notes, "Intentional echo endpoint");

        // 3. Use scan --json as --baseline against a scan with different query string & host-level path
        let baseline_path = dir.join("baseline.json");
        std::fs::write(&baseline_path, &json1).expect("write baseline");
        let base_str = baseline_path.display().to_string();
        let (code, json_diff, err_diff) = run(
            sub_scan,
            &[&url2, "--intensity", "light", "--baseline", &base_str, "--json"],
        );
        assert_eq!(code, EXIT_OK, "baseline scan failed: {err_diff}");
        let doc_diff: serde_json::Value = serde_json::from_str(&json_diff).expect("diff json");
        let diff_arr = doc_diff["findings"].as_array().expect("diff findings array");
        assert!(
            diff_arr.is_empty(),
            "all existing active-point and host-level findings must be suppressed by scan --json baseline: {json_diff}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeat_preserves_vhost_binary_body_custom_cl_scoped_mr_and_cancels() {
        use std::io::{Read, Write};
        use std::sync::Mutex;
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let rec_srv = received.clone();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some((i, sep)) = crate::http::find_head_body_sep(&buf) {
                        if buf.len() >= i + sep.len() + 6 {
                            break;
                        }
                    }
                }
                rec_srv.lock().unwrap().push(buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });

        let dir = work_dir("repeat-parity");
        let project = dir.join("p.forge");
        let mut pf = crate::project::ProjectFile::fresh("Repeat parity");
        pf.target_scope.add("https://other-host.example");
        pf.match_replace.push(crate::rewrite::Rule {
            enabled: true,
            kind: crate::rewrite::RuleType::RequestHeader,
            match_text: "X-Keep: yes".into(),
            replace_text: "X-Keep: rewritten".into(),
            regex: false,
            comment: "scoped only".into(),
            case_sensitive: false,
            in_scope_only: true,
            host_pattern: String::new(),
        });
        crate::project::write(&pf, project.to_str().unwrap()).unwrap();

        let req_path = dir.join("bin.req");
        let mut raw = b"POST /upload HTTP/1.1\r\nHost: vhost.internal\r\nX-Keep: yes\r\nContent-Length: 88\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0x89, 0x50, 0x4e, 0x47, 0x00, 0xff]);
        std::fs::write(&req_path, &raw).unwrap();

        let origin = format!("http://127.0.0.1:{port}");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let argv: Vec<String> = [
            "--req", req_path.to_str().unwrap(),
            "--target", &origin,
            "--project", project.to_str().unwrap(),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let code = sub_repeat_until(&argv, &mut out, &mut err, Some(Arc::new(AtomicBool::new(false))));
        srv.join().unwrap();
        assert_eq!(code, EXIT_OK, "{}", String::from_utf8_lossy(&err));

        let wire = received.lock().unwrap()[0].clone();
        let (head, body) = crate::http::split_head_body_bytes(&wire);
        let head_str = String::from_utf8_lossy(head);
        assert!(head_str.contains("Host: vhost.internal\r\n"), "explicit Host preserved: {head_str}");
        assert!(head_str.contains("X-Keep: yes\r\n"), "out-of-scope M&R must not rewrite: {head_str}");
        assert!(head_str.contains("Content-Length: 88\r\n"), "custom CL preserved: {head_str}");
        assert_eq!(body, &[0x89, 0x50, 0x4e, 0x47, 0x00, 0xff], "binary body intact");

        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        let release = Arc::new(AtomicBool::new(false));
        let rel_srv = release.clone();
        let srv2 = std::thread::spawn(move || {
            if let Ok((_s, _)) = l2.accept() {
                while !rel_srv.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let kicker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(120));
            stop_bg.store(true, Ordering::SeqCst);
        });
        let origin2 = format!("http://127.0.0.1:{port2}");
        let argv2: Vec<String> = ["--req", req_path.to_str().unwrap(), "--target", &origin2]
            .into_iter()
            .map(String::from)
            .collect();
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let code2 = sub_repeat_until(&argv2, &mut out2, &mut err2, Some(stop));
        release.store(true, Ordering::SeqCst);
        kicker.join().unwrap();
        srv2.join().unwrap();
        assert_eq!(code2, EXIT_FAILED);
        assert!(String::from_utf8_lossy(&err2).contains("Cancelled"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn intruder_supports_pitchfork_cluster_bomb_script_config_streaming_project_and_ctrl_c() {
        let origin = serve(|path, _| (200, format!("hit:{path}")));
        let dir = work_dir("intruder-parity");
        let req = dir.join("req.txt");
        std::fs::write(&req, "GET /p?a=\u{00a7}1\u{00a7}&b=\u{00a7}2\u{00a7} HTTP/1.1\r\nHost: h.test\r\n\r\n").unwrap();
        let w1 = dir.join("w1.txt");
        let w2 = dir.join("w2.txt");
        std::fs::write(&w1, "u1\nu2\n").unwrap();
        std::fs::write(&w2, "p1\np2\n").unwrap();

        let project = dir.join("pf.forge");
        let argv: Vec<String> = [
            "--req", req.to_str().unwrap(),
            "--pitchfork",
            "--wordlist", w1.to_str().unwrap(),
            "--wordlist", w2.to_str().unwrap(),
            "--target", &origin,
            "--project", project.to_str().unwrap(),
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sub_intruder_until(&argv, &mut out, &mut err, Some(Arc::new(AtomicBool::new(false))));
        assert_eq!(code, EXIT_OK, "{}", String::from_utf8_lossy(&err));
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let results = v["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["payload"], "u1, p1");
        assert_eq!(results[1]["payload"], "u2, p2");
        let saved = crate::project::read_all(project.to_str().unwrap()).unwrap();
        assert_eq!(saved.history.len(), 2);

        let (code, out_cb, err_cb) = run(
            sub_intruder,
            &[
                "--req", req.to_str().unwrap(),
                "--cluster-bomb",
                "--wordlist", w1.to_str().unwrap(),
                "--numbers", "1:2",
                "--target", &origin,
                "--json",
            ],
        );
        assert_eq!(code, EXIT_OK, "{err_cb}");
        let v_cb: serde_json::Value = serde_json::from_str(&out_cb).unwrap();
        assert_eq!(v_cb["results"].as_array().unwrap().len(), 4);

        let cfg_dir = dir.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let mut settings = crate::settings::UserSettings::default();
        settings.scripts.push(forgeproxy_script::script::UserScript {
            id: 1,
            name: "GenScript".into(),
            kind: forgeproxy_script::script::ScriptKind::InputGenerator,
            enabled: true,
            source: "fn item_at(i) { \"gen-\" + i }".into(),
            ..Default::default()
        });
        settings.save(&cfg_dir).unwrap();
        let atk_cfg = crate::intruder::AttackConfig {
            version: 1,
            target: origin.clone(),
            template: "GET /s?v=\u{00a7}x\u{00a7} HTTP/1.1\nHost: h.test\n\n".into(),
            attack_type: crate::intruder::AttackType::Sniper,
            sets: vec![crate::intruder::PayloadSetConfig {
                source: crate::intruder::InputSource::Script { script_name: "GenScript".into(), count: 3 },
                list: String::new(),
                rules: Vec::new(),
            }],
            payload_encoding: crate::intruder::PayloadEncoding::Auto,
            update_host: true,
            grep_match: Vec::new(),
            grep_extract: Vec::new(),
            compare_baseline: false,
        };
        let atk_path = dir.join("atk.json");
        std::fs::write(&atk_path, serde_json::to_string(&atk_cfg).unwrap()).unwrap();
        let (code_s, out_s, err_s) = run(
            sub_intruder,
            &[
                "--attack-config", atk_path.to_str().unwrap(),
                "--config", cfg_dir.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(code_s, EXIT_OK, "{err_s}");
        let v_s: serde_json::Value = serde_json::from_str(&out_s).unwrap();
        let payloads: Vec<&str> = v_s["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["payload"].as_str().unwrap())
            .collect();
        assert_eq!(payloads, vec!["gen-0", "gen-1", "gen-2"]);

        let stop = Arc::new(AtomicBool::new(true));
        let mut out_stop = Vec::new();
        let mut err_stop = Vec::new();
        let argv_stop: Vec<String> = [
            "--req", req.to_str().unwrap(),
            "--numbers", "1:100",
            "--target", &origin,
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let code_stop = sub_intruder_until(&argv_stop, &mut out_stop, &mut err_stop, Some(stop));
        assert_eq!(code_stop, EXIT_OK);
        let v_stop: serde_json::Value = serde_json::from_slice(&out_stop).unwrap();
        assert!(v_stop["results"].as_array().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_seeds_v2_sqlite_sitemap_honors_scope_and_saves_project() {
        let origin = serve(|path, _| match path {
            "/from-sqlite" => (200, "found-from-sqlite-sitemap".into()),
            "/from-list" => (200, "found-from-wordlist".into()),
            _ => (404, "missing-404-baseline".into()),
        });
        let dir = work_dir("discover-parity");
        let project = dir.join("d.forge");
        let mut pf = crate::project::ProjectFile::fresh("Discover seed");
        pf.history.push(Arc::new(crate::http::HttpEntry {
            row: crate::http::EntryRow {
                id: 1,
                tool: "Proxy".into(),
                method: "GET".into(),
                host: origin.trim_start_matches("http://").to_string(),
                path: "/from-sqlite".into(),
                status: "200 OK".into(),
                url: format!("{origin}/from-sqlite"),
                ..Default::default()
            },
            request: "GET /from-sqlite HTTP/1.1\n\n".into(),
            response: "HTTP/1.1 200 OK\n\nok".into(),
        }));
        crate::project::write(&pf, project.to_str().unwrap()).unwrap();
        assert!(crate::project::read(project.to_str().unwrap()).unwrap().history.is_empty());

        let wl = dir.join("wl.txt");
        std::fs::write(&wl, "from-list\n").unwrap();
        let argv: Vec<String> = [
            &origin,
            "--wordlist", wl.to_str().unwrap(),
            "--depth", "0",
            "--project", project.to_str().unwrap(),
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sub_discover_until(&argv, &mut out, &mut err, Some(Arc::new(AtomicBool::new(false))));
        assert_eq!(code, EXIT_OK, "{}", String::from_utf8_lossy(&err));
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let urls: Vec<&str> = v["hits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["url"].as_str().unwrap())
            .collect();
        assert!(urls.iter().any(|u| u.ends_with("/from-sqlite")), "v2 SQLite SiteMap seed missing: {urls:?}");
        assert!(urls.iter().any(|u| u.ends_with("/from-list")), "wordlist hit missing: {urls:?}");

        let reloaded = crate::project::read_all(project.to_str().unwrap()).unwrap();
        assert!(reloaded.history.len() > 1, "discovered traffic must be saved into --project");

        // Verify CLI ProjectSession::site_map() filters Intruder & speculative probes consistently.
        let session = ProjectSession::open(project.to_str().unwrap(), "disc-test").unwrap();
        let mut intruder_entry = crate::test_utils::HttpFixture::get("127.0.0.1", "/intruder-noise")
            .with_response("200 OK", "noise")
            .into_history_entry(900, "Intruder");
        intruder_entry.row.site_map_eligible = Some(false);
        session.store.push(intruder_entry);
        let mut probe_entry = crate::test_utils::HttpFixture::get("127.0.0.1", "/.env")
            .with_response("404 Not Found", "not found")
            .into_history_entry(901, "Scanner");
        probe_entry.row.site_map_eligible = Some(false);
        session.store.push(probe_entry);
        let sm = session.site_map();
        assert!(!sm.contains_url("http://127.0.0.1/intruder-noise"), "CLI SiteMap must exclude Intruder");
        assert!(!sm.contains_url("http://127.0.0.1/.env"), "CLI SiteMap must exclude speculative probes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sequence_supports_req_cookie_extraction_threads_and_project_persistence() {
        use std::io::{Read, Write};
        use std::sync::atomic::AtomicUsize;
        let counter = Arc::new(AtomicUsize::new(0));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let cnt_srv = counter.clone();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_bg = stop_srv.clone();
        let srv = std::thread::spawn(move || {
            let _ = l.set_nonblocking(true);
            while !stop_srv_bg.load(Ordering::SeqCst) {
                if let Ok((mut s, _)) = l.accept() {
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("POST /token ") {
                        let id = cnt_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=tok{id:06}; Path=/\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        });

        let dir = work_dir("sequence-parity");
        let req = dir.join("post.req");
        std::fs::write(&req, "POST /token HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\r\ngo").unwrap();
        let project = dir.join("seq.forge");
        let origin = format!("http://127.0.0.1:{port}");
        let argv: Vec<String> = [
            "--req", req.to_str().unwrap(),
            "--target", &origin,
            "--cookie", "sid",
            "--count", "12",
            "--threads", "3",
            "--project", project.to_str().unwrap(),
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sub_sequence_until(&argv, &mut out, &mut err, Some(Arc::new(AtomicBool::new(false))));
        stop_srv.store(true, Ordering::SeqCst);
        let _ = srv.join();

        assert_eq!(code, EXIT_OK, "{}", String::from_utf8_lossy(&err));
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["sample_count"], 12);
        let saved = crate::project::read_all(project.to_str().unwrap()).unwrap();
        assert_eq!(saved.history.len(), 12);
        assert!(saved.history.iter().all(|e| e.tool == "Sequencer" && e.method == "POST"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_run_cancels_child_process_on_shutdown() {
        let dir = work_dir("tool-cancel");
        let cfg_dir = dir.join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let mut settings = crate::settings::UserSettings::default();
        #[cfg(windows)]
        let sleeper = ExternalTool {
            name: "Sleeper".into(),
            command: "cmd".into(),
            args: "/C ping -n 20 127.0.0.1".into(),
            ..Default::default()
        };
        #[cfg(not(windows))]
        let sleeper = ExternalTool {
            name: "Sleeper".into(),
            command: "/bin/sh".into(),
            args: "-c \"sleep 20\"".into(),
            ..Default::default()
        };
        settings.external_tools.push(sleeper);
        settings.save(&cfg_dir).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let kicker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            stop_bg.store(true, Ordering::SeqCst);
        });
        let argv: Vec<String> = [
            "Sleeper",
            "--target", "http://127.0.0.1:8080/",
            "--config", cfg_dir.to_str().unwrap(),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let started = std::time::Instant::now();
        let code = sub_tool_run_until(&argv, &mut out, &mut err, Some(stop));
        kicker.join().unwrap();
        assert_eq!(code, EXIT_FAILED);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "tool run must cancel promptly instead of waiting 20s: {:?}",
            started.elapsed()
        );
        let err_text = String::from_utf8_lossy(&err);
        let out_text = String::from_utf8_lossy(&out);
        assert!(err_text.contains("Cancelled"), "expected Cancelled status on stderr: {err_text}");
        assert!(!out_text.contains("Sleeper on "), "banner must not leak to stdout: {out_text}");
        assert!(!out_text.contains("Cancelled"), "status summary must not leak to stdout: {out_text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_accepts_header_cookie_proxy_insecure_and_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_headers = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_bg = seen_headers.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(4) {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                if let Ok(n) = std::io::Read::read(&mut stream, &mut buf) {
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    seen_bg.lock().unwrap().push(req.to_ascii_lowercase());
                }
                let body = "ok";
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = std::io::Write::write_all(&mut stream, resp.as_bytes());
            }
        });
        let dir = work_dir("discover-flags");
        let wl = dir.join("wl.txt");
        std::fs::write(&wl, "secret\n").unwrap();
        let url = format!("http://127.0.0.1:{port}/");
        let (code, _, err) = run(
            sub_discover,
            &[
                &url,
                "--wordlist", wl.to_str().unwrap(),
                "--depth", "0",
                "--threads", "1",
                "--header", "X-Test: alpha",
                "--cookie", "sid=123",
                "--insecure",
                "--timeout", "5",
            ],
        );
        assert_eq!(code, EXIT_OK, "{err}");
        let reqs = seen_headers.lock().unwrap();
        assert!(!reqs.is_empty());
        assert!(reqs.iter().all(|r| r.contains("x-test: alpha") && r.contains("cookie: sid=123")), "{reqs:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeat_accepts_identity_proxy_insecure_and_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_bg = seen.clone();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                if let Ok(n) = std::io::Read::read(&mut stream, &mut buf) {
                    *seen_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                }
                let _ = std::io::Write::write_all(&mut stream, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let dir = work_dir("repeat-flags");
        let proj_path = dir.join("p.forge");
        let mut pf = crate::project::ProjectFile::fresh("Repeat Test");
        pf.session.identities.push(crate::session::UserIdentity {
            name: "Alice".into(),
            enabled: true,
            role: "user".into(),
            cookie_header: "tok=alice".into(),
            headers: vec![("X-Role".into(), "alice".into())],
            macro_name: String::new(),
        });
        crate::project::write(&pf, proj_path.to_str().unwrap()).unwrap();
        let req_path = dir.join("req.txt");
        std::fs::write(&req_path, "GET /me HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let origin = format!("http://127.0.0.1:{port}");
        let (code, _, err) = run(
            sub_repeat,
            &[
                "--req", req_path.to_str().unwrap(),
                "--target", &origin,
                "--project", proj_path.to_str().unwrap(),
                "--identity", "Alice",
                "--insecure",
                "--timeout", "5",
            ],
        );
        assert_eq!(code, EXIT_OK, "{err}");
        let captured = seen.lock().unwrap();
        assert!(captured.contains("cookie: tok=alice"), "{captured}");
        assert!(captured.contains("x-role: alice"), "{captured}");

        // Bad --proxy is refused cleanly.
        let (code, _, err) = run(
            sub_repeat,
            &["--req", req_path.to_str().unwrap(), "--target", &origin, "--proxy", "ftp://bad"],
        );
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("--proxy"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_accepts_invisible_and_no_decrypt_flags() {
        let dir = work_dir("proxy-flags");
        let proj = dir.join("p.forge");
        let stop = Arc::new(AtomicBool::new(true));
        let argv: Vec<String> = [
            "--project", proj.to_str().unwrap(),
            "--bind", "127.0.0.1",
            "--port", "0",
            "--invisible",
            "--redirect-host", "127.0.0.1",
            "--redirect-port", "9000",
            "--force-tls",
            "--no-decrypt",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        // --port 0 is refused before listening; verify flag parsing accepts the new flags
        // and refuses invalid --redirect-port with a clear message.
        let code = sub_proxy_until(&argv, &mut out, &mut err, Some(stop));
        let err_text = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_FAILED);
        assert!(err_text.contains("--port"), "{err_text}");

        let (code, _, err) = run(
            sub_proxy,
            &["--project", proj.to_str().unwrap(), "--redirect-port", "notanumber"],
        );
        assert_eq!(code, EXIT_FAILED);
        assert!(err.contains("--redirect-port"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_run_fail_on_excludes_false_positives_and_checks_severity() {
        let dir = work_dir("tool-fail-on");
        let mut fp = crate::scan::Finding::new(
            (0, "FP Finding", crate::scan::Severity::Critical),
            crate::scan::Confidence::Certain,
            "https://host/",
            "",
            "",
        );
        fp.status = crate::scan::FindingStatus::FalsePositive;
        let low = crate::scan::Finding::new(
            (0, "Low Finding", crate::scan::Severity::Low),
            crate::scan::Confidence::Certain,
            "https://host/",
            "",
            "",
        );
        let outcome_fp = crate::tooling::HeadlessOutcome {
            status: crate::tooling::RunStatus::Succeeded,
            exit_code: Some(0),
            elapsed_ms: 1,
            findings: vec![fp],
            stored_run: None,
        };
        let setup_fp = super::tool_cmd::ToolRunSetup {
            target: "https://host".into(),
            ctx: crate::tooling::tool_context("https://host", "", ""),
            project: None,
            prior: Vec::new(),
        };
        let mut err = Vec::new();
        assert_eq!(
            super::tool_cmd::settle_tool_run(None, true, None, &mut err, outcome_fp, setup_fp),
            EXIT_OK,
            "FalsePositive findings must not trigger --fail-on-findings"
        );

        let outcome_low = crate::tooling::HeadlessOutcome {
            status: crate::tooling::RunStatus::Succeeded,
            exit_code: Some(0),
            elapsed_ms: 1,
            findings: vec![low],
            stored_run: None,
        };
        let setup_low_ok = super::tool_cmd::ToolRunSetup {
            target: "https://host".into(),
            ctx: crate::tooling::tool_context("https://host", "", ""),
            project: None,
            prior: Vec::new(),
        };
        assert_eq!(
            super::tool_cmd::settle_tool_run(
                None,
                false,
                Some(crate::scan::Severity::High),
                &mut err,
                outcome_low.clone(),
                setup_low_ok,
            ),
            EXIT_OK
        );
        let setup_low_fail = super::tool_cmd::ToolRunSetup {
            target: "https://host".into(),
            ctx: crate::tooling::tool_context("https://host", "", ""),
            project: None,
            prior: Vec::new(),
        };
        assert_eq!(
            super::tool_cmd::settle_tool_run(
                None,
                false,
                Some(crate::scan::Severity::Low),
                &mut err,
                outcome_low,
                setup_low_fail,
            ),
            EXIT_FINDINGS
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_flag_filters_project_store_and_validates_inputs() {
        let dir = work_dir("cli-query");
        let cfg = dir.join("cfg");
        let _ = std::fs::create_dir_all(&cfg);
        let proj_path = dir.join("traffic.forge");
        let proj_str = proj_path.to_string_lossy().to_string();

        // Missing --project fails cleanly.
        let opts = parse(vec!["--query".into(), "status:200".into()]).unwrap();
        let (mut out, mut err) = (Vec::<u8>::new(), Vec::<u8>::new());
        assert_eq!(super::run(&opts, &mut out, &mut err), Some(EXIT_FAILED));
        assert!(String::from_utf8_lossy(&err).contains("--project"));

        // Seed a .forge store with two entries.
        let mut pf = crate::project::ProjectFile::fresh("cli-query");
        pf.history.clear();
        let store = crate::store::Store::at(&proj_path).unwrap();
        let mk = |id: usize, method: &str, path: &str, status: &str, tool: &str| {
            crate::http::HttpEntry {
                row: crate::http::EntryRow {
                    id,
                    tool: tool.into(),
                    method: method.into(),
                    host: "example.test".into(),
                    path: path.into(),
                    status: status.into(),
                    url: format!("http://example.test{path}"),
                    ..Default::default()
                },
                request: format!("{method} {path} HTTP/1.1\nHost: example.test\n\n").into(),
                response: format!("HTTP/1.1 {status}\n\nok").into(),
            }
        };
        store.push(mk(1, "GET", "/ok", "200 OK", "Proxy"));
        store.push(mk(2, "POST", "/fail", "500 Error", "Repeater"));
        store.flush();
        crate::project::save_into(&pf, &store, &proj_str).unwrap();
        drop(store);

        // Invalid query syntax fails cleanly.
        let opts_bad = parse(vec![
            "--config".into(),
            cfg.to_string_lossy().into_owned(),
            "--project".into(),
            proj_str.clone(),
            "--query".into(),
            "preset:does-not-exist".into(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::<u8>::new(), Vec::<u8>::new());
        assert_eq!(super::run(&opts_bad, &mut out, &mut err), Some(EXIT_FAILED));
        assert!(!err.is_empty());

        // Matching query emits only matching rows as TSV.
        let opts_ok = parse(vec![
            "--config".into(),
            cfg.to_string_lossy().into_owned(),
            "--project".into(),
            proj_str,
            "--query".into(),
            "method:POST status:>=500".into(),
        ])
        .unwrap();
        let (mut out, mut err) = (Vec::<u8>::new(), Vec::<u8>::new());
        assert_eq!(super::run(&opts_ok, &mut out, &mut err), Some(EXIT_OK));
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
        let text = String::from_utf8_lossy(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{text}");
        assert!(lines[0].starts_with("2\tPOST\t500 Error\texample.test\t/fail\tRepeater\t"), "{}", lines[0]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
