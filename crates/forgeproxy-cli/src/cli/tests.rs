use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;
    use crate::tooling::PipelineStep;
    // the tests that register and run a program use a Unix shell
    #[cfg(unix)]
    use crate::tooling::{ExternalTool, StepFailurePolicy};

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
                apart: "--run-plan Nightly",
                joined: "--run-plan=Nightly",
                want: |o| o.run_plan.as_deref() == Some("Nightly"),
            },
            Case {
                apart: "--target http://shop.test/",
                joined: "--target=http://shop.test/",
                want: |o| o.target.as_deref() == Some("http://shop.test/"),
            },
            Case {
                apart: "--report /tmp/r.xml",
                joined: "--report=/tmp/r.xml",
                want: |o| o.report.as_deref() == Some(Path::new("/tmp/r.xml")),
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
        assert!(parsed("--fail-on-findings").fail_on_findings);
        assert!(parsed("--list-plans").list_plans);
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
        for (text, want) in [("--help", "--run-plan"), ("--version", env!("CARGO_PKG_NAME"))] {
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

    fn plan(name: &str, steps: usize) -> AutomationPlan {
        AutomationPlan { name: name.into(), steps: vec![PipelineStep::default(); steps], ..Default::default() }
    }

    /// The pipeline a name asks for: exactly, else but for its capitals, and never guessed at
    /// between two that both answer to it.
    #[test]
    fn the_pipeline_asked_for_is_found_by_name_matrix() {
        let plans = [plan("Nightly sweep", 2), plan("Header survey", 1)];
        let cases: [(&str, Result<&str, &str>); 6] = [
            ("Nightly sweep", Ok("Nightly sweep")),
            ("  Nightly sweep  ", Ok("Nightly sweep")),
            ("nightly SWEEP", Ok("Nightly sweep")),
            ("header survey", Ok("Header survey")),
            ("Nothing like it", Err("No pipeline is called")),
            ("", Err("No pipeline is called")),
        ];
        assert_table!(cases, |idx, (asked, want)| {
            match (find_plan(&plans, asked), want) {
                (Ok(p), Ok(name)) => assert_eq!(p.name, name, "case #{idx}: {asked:?}"),
                (Err(e), Err(part)) => {
                    assert!(e.contains(part), "case #{idx}: {asked:?} said {e:?}");
                    assert!(e.contains("Nightly sweep"), "case #{idx}: and listed what there is: {e:?}");
                }
                (got, want) => panic!("case #{idx}: {asked:?} gave {got:?}, wanted {want:?}"),
            }
        });
        // two that differ only in their capitals are not picked between
        let twins = [plan("Sweep", 1), plan("SWEEP", 1)];
        let e = find_plan(&twins, "sweep").expect_err("ambiguous");
        assert!(e.contains("More than one"), "{e}");
        // the exact name still reaches its own
        assert_eq!(find_plan(&twins, "SWEEP").expect("exact").name, "SWEEP");
        // and an empty registry says where pipelines come from
        let e = find_plan(&[], "anything").expect_err("none saved");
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

    /// Settings saved in `dir`, holding `tools` and `plans`, as `--config` would find them.
    #[cfg(unix)]
    fn saved_settings(dir: &Path, tools: Vec<ExternalTool>, plans: Vec<AutomationPlan>) {
        let settings = crate::settings::UserSettings {
            external_tools: tools,
            automation_plans: plans,
            ..Default::default()
        };
        settings.save(dir).expect("settings.json");
    }

    /// Run a command line as `main` would, giving back (exit code, what was printed, what was
    /// said on the error stream).
    #[cfg(unix)]
    fn headless(text: &str) -> (Option<i32>, String, String) {
        let opts = parse(line(text)).unwrap_or_else(|e| panic!("{text:?} should read: {e}"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&opts, &mut out, &mut err);
        (code, String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned())
    }

    /// A two-step pipeline, run with no window and no display server: the placeholders reach
    /// the steps, the output of each reaches the terminal, the findings the second reports are
    /// taken in, the project is written with them, and the report is written beside it.
    #[cfg(unix)]
    #[test]
    fn an_unattended_run_keeps_what_it_finds_in_the_project_and_the_report() {
        let dir = work_dir("whole-run");
        let cfg = dir.join("config");
        let note = shell_tool(&dir, "note", "echo \"looked at $1 over $2\"\n", "{url} {scheme}");
        let mut survey = shell_tool(&dir, "survey", &format!("cat <<'DOC'\n{TWO_FINDINGS}\nDOC\n"), "");
        survey.import_findings = true;
        saved_settings(
            &cfg,
            vec![note, survey],
            vec![AutomationPlan {
                name: "Nightly".into(),
                steps: vec![
                    PipelineStep { tool_index: 0, ..Default::default() },
                    PipelineStep { tool_index: 1, ..Default::default() },
                ],
                ..Default::default()
            }],
        );

        let project = dir.join("triage.forge");
        let report = dir.join("out").join("report.html");
        // asked for in lower case, to prove the fold reaches through the whole path
        let (code, out, err) = headless(&format!(
            "--config {} --run-plan nightly --target http://shop.test/account --project {} --report {}",
            cfg.display(),
            project.display(),
            report.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "a clean run ends well. out: {out}\nerr: {err}");
        assert!(out.contains("Nightly on http://shop.test/account: 2 steps"), "{out}");
        assert!(out.contains("looked at http://shop.test/account over http"), "the placeholders reached step 1: {out}");
        assert!(out.contains("Step 1 of 2") && out.contains("Step 2 of 2"), "each step said where it was: {out}");
        assert!(out.contains("Succeeded after"), "{out}");
        assert!(out.contains("[Medium] Transport protection not enforced"), "{out}");
        assert!(out.contains("2 reported, 2 new."), "{out}");

        // the project was created and holds the findings, highest severity first
        let saved = crate::project::read_all(&project.display().to_string()).expect("the project was written");
        let names: Vec<&str> = saved.imported_findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Transport protection not enforced", "Folder contents listed"], "{names:?}");
        assert_eq!(saved.version, crate::project::FORMAT, "written as the app writes a new project");
        assert!(!saved.skip_extensions.is_empty(), "with the lists that have defaults of their own");

        // and so does the report, in the format the path asked for
        let html = std::fs::read_to_string(&report).expect("the report was written");
        assert!(html.starts_with("<!doctype html>"), "{html}");
        assert!(html.contains("Transport protection not enforced"), "{html}");
        assert!(out.contains("Wrote the HTML report"), "{out}");

        // run again on the same project: the same findings are merged, not listed twice
        let (code, out, _) = headless(&format!(
            "--config {} --run-plan Nightly --target http://shop.test/account --project {}",
            cfg.display(),
            project.display()
        ));
        assert_eq!(code, Some(EXIT_OK));
        assert!(out.contains("2 reported, 0 new."), "the repeat was merged: {out}");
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
        survey.import_findings = true;
        saved_settings(
            &cfg,
            vec![survey],
            vec![AutomationPlan { name: "Survey".into(), steps: vec![PipelineStep::default()], ..Default::default() }],
        );
        let report = dir.join("report.xml");
        let (code, out, err) = headless(&format!(
            "--config {} --run-plan Survey --target http://shop.test/ --report {}",
            cfg.display(),
            report.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        let xml = std::fs::read_to_string(&report).expect("the report was written");
        assert!(xml.starts_with("<?xml version=\"1.0\"?>"), "{xml}");
        assert!(xml.contains("<severity>Medium</severity>"), "{xml}");
        assert!(out.contains("Wrote the XML report"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--fail-on-findings` turns a clean run that reported something into exit code 2, and
    /// leaves one that reported nothing at 0.
    #[cfg(unix)]
    #[test]
    fn fail_on_findings_reports_through_the_exit_code_matrix() {
        let dir = work_dir("fail-on-findings");
        let cfg = dir.join("config");
        let quiet = shell_tool(&dir, "quiet", "echo '{\"findings\":[]}'\n", "");
        let mut noisy = shell_tool(&dir, "noisy", &format!("cat <<'DOC'\n{TWO_FINDINGS}\nDOC\n"), "");
        noisy.import_findings = true;
        let mut quiet = quiet;
        quiet.import_findings = true;
        saved_settings(
            &cfg,
            vec![quiet, noisy],
            vec![
                AutomationPlan { name: "Quiet".into(), steps: vec![PipelineStep { tool_index: 0, ..Default::default() }], ..Default::default() },
                AutomationPlan { name: "Noisy".into(), steps: vec![PipelineStep { tool_index: 1, ..Default::default() }], ..Default::default() },
            ],
        );
        let cases: [(&str, bool, Option<i32>); 4] = [
            ("Quiet", false, Some(EXIT_OK)),
            ("Quiet", true, Some(EXIT_OK)),
            ("Noisy", false, Some(EXIT_OK)),
            ("Noisy", true, Some(EXIT_FINDINGS)),
        ];
        assert_table!(cases, |idx, (name, strict, want)| {
            let flag = if strict { " --fail-on-findings" } else { "" };
            let (code, out, err) = headless(&format!(
                "--config {} --run-plan {name} --target http://shop.test/{flag}",
                cfg.display()
            ));
            assert_eq!(code, want, "case #{idx}: {name}{flag}\nout: {out}\nerr: {err}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Everything an unattended run can refuse to do, and what it says about it.
    #[cfg(unix)]
    #[test]
    fn an_unattended_run_that_cannot_finish_ends_with_one_matrix() {
        let dir = work_dir("failures");
        let cfg = dir.join("config");
        let refuse = shell_tool(&dir, "refuse", "echo 'it would not start' >&2\nexit 3\n", "");
        let note = shell_tool(&dir, "note", "echo 'this one is fine'\n", "");
        saved_settings(
            &cfg,
            vec![refuse, note],
            vec![
                AutomationPlan { name: "Broken".into(), steps: vec![PipelineStep { tool_index: 0, ..Default::default() }], ..Default::default() },
                AutomationPlan {
                    name: "Broken then on".into(),
                    steps: vec![
                        PipelineStep { tool_index: 0, on_failure: StepFailurePolicy::Continue, ..Default::default() },
                        PipelineStep { tool_index: 1, ..Default::default() },
                    ],
                    ..Default::default()
                },
                AutomationPlan { name: "Fine".into(), steps: vec![PipelineStep { tool_index: 1, ..Default::default() }], ..Default::default() },
            ],
        );
        struct Case {
            name: &'static str,
            line: String,
            want: Option<i32>,
            says: &'static str,
            /// Is that said on the error stream rather than printed?
            on_err: bool,
        }
        let cases = [
            Case {
                name: "no pipeline of that name",
                line: format!("--config {} --run-plan Nothing --target http://shop.test/", cfg.display()),
                want: Some(EXIT_FAILED),
                says: "No pipeline is called",
                on_err: true,
            },
            Case {
                name: "no address to run it on",
                line: format!("--config {} --run-plan Fine", cfg.display()),
                want: Some(EXIT_FAILED),
                says: "needs --target",
                on_err: true,
            },
            Case {
                name: "a step that failed",
                line: format!("--config {} --run-plan Broken --target http://shop.test/", cfg.display()),
                want: Some(EXIT_FAILED),
                says: "Failed (exit status 3)",
                on_err: false,
            },
            Case {
                name: "a step that failed, carried on past",
                line: format!("--config {} --run-plan \"Broken then on\" --target http://shop.test/", cfg.display()),
                want: Some(EXIT_FAILED),
                says: "this one is fine",
                on_err: false,
            },
            Case {
                name: "a project that is not a project",
                line: format!(
                    "--config {} --run-plan Fine --target http://shop.test/ --project {}",
                    cfg.display(),
                    dir.join("refuse.sh").display()
                ),
                want: Some(EXIT_FAILED),
                says: "Not a project file",
                on_err: true,
            },
        ];
        assert_table!(cases, |idx, case| {
            // the pipeline whose name has a space in it is given as one argument
            let opts = match case.line.contains('"') {
                false => parse(line(&case.line)).expect("it reads"),
                true => {
                    let mut o = parse(line(&case.line.replace("\"Broken then on\"", "placeholder"))).expect("it reads");
                    o.run_plan = Some("Broken then on".to_string());
                    o
                }
            };
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = run(&opts, &mut out, &mut err);
            let (out, err) = (String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned());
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

    /// The flags that came with bundles and variables read the same both ways round, and
    /// `--var` may be given more than once.
    #[test]
    fn the_bundle_and_variable_flags_read_both_ways_round() {
        for (apart, joined) in [
            ("--run-file /tmp/b.json", "--run-file=/tmp/b.json"),
            ("--tool Survey", "--tool=Survey"),
            ("--req /tmp/req.txt", "--req=/tmp/req.txt"),
            ("--res /tmp/res.txt", "--res=/tmp/res.txt"),
            ("--import /tmp/b.json", "--import=/tmp/b.json"),
            ("--on-conflict replace", "--on-conflict=replace"),
            ("--export Nightly", "--export=Nightly"),
            ("--out /tmp/b.json", "--out=/tmp/b.json"),
            ("--var KEY=VALUE", "--var=KEY=VALUE"),
        ] {
            assert_eq!(parsed(apart), parsed(joined), "{apart:?} and {joined:?} read the same");
        }
        let o = parsed("--run-file /tmp/b.json --tool Survey --req /tmp/q --res /tmp/s --export-all --out /tmp/o.json");
        assert_eq!(o.run_file.as_deref(), Some(Path::new("/tmp/b.json")));
        assert_eq!(o.tool.as_deref(), Some("Survey"));
        assert_eq!(o.req.as_deref(), Some(Path::new("/tmp/q")));
        assert_eq!(o.res.as_deref(), Some(Path::new("/tmp/s")));
        assert!(o.export_all);
        assert_eq!(o.out.as_deref(), Some(Path::new("/tmp/o.json")));

        // --var carries a value with anything in it, equals signs included, and stacks up
        let o = parsed("--var ONE=first --var TWO=a=b --var THREE=");
        assert_eq!(o.vars.get("ONE").map(String::as_str), Some("first"));
        assert_eq!(o.vars.get("TWO").map(String::as_str), Some("a=b"), "only the first equals sign separates");
        assert_eq!(o.vars.get("THREE").map(String::as_str), Some(""), "and a key may be given as nothing");
        assert_eq!(o.vars.len(), 3);
        // the later of two for the same key wins, as an assignment does
        assert_eq!(parsed("--var K=one --var K=two").vars.get("K").map(String::as_str), Some("two"));

        // how a name already registered is settled, and its default
        assert_eq!(parsed("--on-conflict skip").conflict_policy(), crate::tooling::ConflictPolicy::Skip);
        assert_eq!(parsed("--on-conflict rename").conflict_policy(), crate::tooling::ConflictPolicy::KeepBoth);
        assert_eq!(parsed("--import /tmp/b.json").conflict_policy(), crate::tooling::ConflictPolicy::KeepBoth);

        // and what these can get wrong
        for (text, want) in [
            ("--var", "needs KEY=VALUE"),
            ("--var NOEQUALS", "no equals sign"),
            ("--var =value", "names no key"),
            ("--on-conflict sideways", "not one of rename, replace or skip"),
            ("--export-all=yes", "takes no value"),
            ("--run-file", "needs a bundle path"),
        ] {
            let got = refused(text);
            assert!(got.contains(want), "{text:?} should mention {want:?}, said {got:?}");
        }
        // every flag the usage text advertises is one the parser knows
        for word in USAGE.split_whitespace().filter(|w| w.starts_with("--") && w.len() > 2) {
            let flag = word.trim_end_matches(|c: char| !c.is_alphanumeric());
            let e = parse(vec![flag.to_string()]).err().unwrap_or_default();
            assert!(!e.contains("is not a flag"), "{flag:?} is in the usage text but not in the parser");
        }
    }

    /// A bundle exported from one registry runs on a workstation with nothing registered at
    /// all, straight out of the file: the programs it carries are enough.
    #[cfg(unix)]
    #[test]
    fn a_bundle_is_exported_and_then_run_from_the_file_it_was_written_to() {
        let dir = work_dir("bundle-round-trip");
        let (theirs, mine) = (dir.join("theirs"), dir.join("mine"));
        let note = shell_tool(&dir, "note", "echo \"step one saw $1\"\n", "{url}");
        let mut survey = shell_tool(&dir, "survey", &format!("cat <<'DOC'\n{TWO_FINDINGS}\nDOC\n"), "");
        survey.import_findings = true;
        // their registry: two programs, a pipeline over both, and one program it never runs
        saved_settings(
            &theirs,
            vec![note.clone(), survey.clone(), shell_tool(&dir, "unrelated", "true\n", "")],
            vec![AutomationPlan {
                name: "Nightly".into(),
                description: "Looks, then reports.".into(),
                steps: vec![
                    PipelineStep { tool_name: "note".into(), ..Default::default() },
                    PipelineStep { tool_name: "survey".into(), ..Default::default() },
                ],
            }],
        );

        // exported by name, with the programs its steps run and nothing else
        let bundle_path = dir.join("nightly.json");
        let (code, out, err) = headless(&format!(
            "--config {} --export Nightly --out {}",
            theirs.display(),
            bundle_path.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("Wrote 2 programs and 1 pipeline"), "{out}");
        let written = std::fs::read_to_string(&bundle_path).expect("the bundle");
        assert!(written.contains("\"name\": \"Nightly\""), "{written}");
        assert!(!written.contains("unrelated"), "only what the steps run: {written}");

        // and run from the file, against a config directory with nothing registered in it
        let project = dir.join("triage.forge");
        let (code, out, err) = headless(&format!(
            "--config {} --run-file {} --target http://shop.test/account --project {}",
            mine.display(),
            bundle_path.display(),
            project.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("2 programs carried, 0 registered"), "{out}");
        assert!(out.contains("step one saw http://shop.test/account"), "the carried program ran: {out}");
        assert!(out.contains("2 reported, 2 new."), "{out}");
        let saved = crate::project::read_all(&project.display().to_string()).expect("the project");
        assert_eq!(saved.imported_findings.len(), 2);
        // nothing was registered by running it
        let after = crate::settings::UserSettings::load(&mine).expect("still readable");
        assert!(after.external_tools.is_empty() && after.automation_plans.is_empty(), "a run registers nothing");

        // the same bundle imported, and then the pipeline run by name from the registry
        let (code, out, err) = headless(&format!("--config {} --import {}", mine.display(), bundle_path.display()));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("Program \"note\": added"), "{out}");
        assert!(out.contains("Pipeline \"Nightly\": added"), "{out}");
        assert!(out.contains("3 of 3 registered in"), "{out}");
        let after = crate::settings::UserSettings::load(&mine).expect("the settings were written");
        assert_eq!(after.external_tools.len(), 2);
        assert_eq!(after.automation_plans.len(), 1);
        assert_eq!(after.automation_plans[0].description, "Looks, then reports.", "the words came with it");
        let (code, out, err) = headless(&format!(
            "--config {} --run-plan Nightly --target http://shop.test/",
            mine.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("step one saw http://shop.test/"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--export-all` writes the whole registry, and importing it a second time settles the
    /// names already there the way `--on-conflict` says.
    #[cfg(unix)]
    #[test]
    fn export_all_writes_the_registry_and_on_conflict_settles_a_second_import_matrix() {
        let dir = work_dir("export-all");
        let cfg = dir.join("config");
        let note = shell_tool(&dir, "note", "echo first\n", "");
        saved_settings(
            &cfg,
            vec![note],
            vec![AutomationPlan {
                name: "Nightly".into(),
                steps: vec![PipelineStep { tool_name: "note".into(), ..Default::default() }],
                ..Default::default()
            }],
        );
        let whole = dir.join("all.json");
        let (code, out, err) = headless(&format!("--config {} --export-all --out {}", cfg.display(), whole.display()));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("Wrote 1 program and 1 pipeline"), "{out}");

        let cases: [(&str, usize, usize, &str); 3] = [
            ("rename", 2, 2, "already taken, registered as"),
            ("replace", 1, 1, "replaced the one already registered"),
            ("skip", 1, 1, "skipped: already registered"),
        ];
        assert_table!(cases, |idx, (word, tools, plans, says)| {
            // a fresh copy of the registry each time, so the cases do not build on each other
            let into = dir.join(format!("into-{word}"));
            let _ = std::fs::remove_dir_all(&into);
            std::fs::create_dir_all(&into).expect("a place to work");
            std::fs::copy(cfg.join(crate::settings::SETTINGS_FILE), into.join(crate::settings::SETTINGS_FILE))
                .expect("the settings");
            let (code, out, err) = headless(&format!(
                "--config {} --import {} --on-conflict {word}",
                into.display(),
                whole.display()
            ));
            assert_eq!(code, Some(EXIT_OK), "case #{idx} ({word}): out: {out}\nerr: {err}");
            assert!(out.contains(says), "case #{idx} ({word}): {out}");
            let after = crate::settings::UserSettings::load(&into).expect("readable");
            assert_eq!(after.external_tools.len(), tools, "case #{idx} ({word}): programs");
            assert_eq!(after.automation_plans.len(), plans, "case #{idx} ({word}): pipelines");
            // whatever happened, every step still runs a program that is there
            for plan in &after.automation_plans {
                for step in &plan.steps {
                    assert!(
                        step.resolve(&after.external_tools).is_some(),
                        "case #{idx} ({word}): {:?} runs nothing",
                        step.display_target()
                    );
                }
            }
        });

        // --export needs somewhere to write, and says so
        let e = headless(&format!("--config {} --export-all", cfg.display())).2;
        assert!(e.contains("needs --out"), "{e}");
        // and a name that is neither a pipeline nor a program says both
        let e = headless(&format!("--config {} --export Nothing --out {}", cfg.display(), whole.display())).2;
        assert!(e.contains("No pipeline is called") && e.contains("No program is called"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--tool` runs one registered program, given the request and the response from files and
    /// a value for a template variable.
    #[cfg(unix)]
    #[test]
    fn a_single_program_runs_with_the_files_and_values_it_was_given() {
        let dir = work_dir("single-tool");
        let cfg = dir.join("config");
        // it reads the request file it was handed, and echoes the value it was given
        let mut survey = shell_tool(
            &dir,
            "survey",
            "echo \"token=$1\"\nhead -n 1 \"$2\"\nhead -n 1 \"$3\"\n",
            "{var:TOKEN} {req_file} {res_file}",
        );
        survey.stdin_mode = crate::tooling::ToolStdinMode::RawRequest;
        // and one entry too unfinished to run: a name, but no program named
        let unfinished = ExternalTool { name: "unfinished".into(), ..Default::default() };
        saved_settings(&cfg, vec![survey, unfinished], Vec::new());
        let req = dir.join("request.txt");
        let res = dir.join("response.txt");
        std::fs::write(&req, "GET /account HTTP/1.1\r\nHost: shop.test\r\n\r\n").expect("a request");
        std::fs::write(&res, "HTTP/1.1 200 OK\r\n\r\nok").expect("a response");

        let (code, out, err) = headless(&format!(
            "--config {} --tool survey --target http://shop.test/account --req {} --res {} --var TOKEN=a-b-c",
            cfg.display(),
            req.display(),
            res.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("survey on http://shop.test/account."), "{out}");
        assert!(out.contains("Values given for {var:TOKEN}."), "it says what it was given: {out}");
        assert!(out.contains("token=a-b-c"), "the value reached the template: {out}");
        assert!(out.contains("GET /account HTTP/1.1"), "{{req_file}} held the request: {out}");
        assert!(out.contains("HTTP/1.1 200 OK"), "{{res_file}} held the response: {out}");
        assert!(out.contains("0 reported, 0 new."), "{out}");

        // a program not registered, one that cannot run, and a file that is not there
        let cases: [(String, &str); 3] = [
            (format!("--config {} --tool nothing --target http://shop.test/", cfg.display()), "No program is called"),
            (
                format!("--config {} --tool unfinished --target http://shop.test/", cfg.display()),
                "cannot be run",
            ),
            (
                format!(
                    "--config {} --tool survey --target http://shop.test/ --req {}",
                    cfg.display(),
                    dir.join("not-there.txt").display()
                ),
                "Couldn't read the request",
            ),
        ];
        assert_table!(cases, |idx, (text, says)| {
            let (code, out, err) = headless(&text);
            assert_eq!(code, Some(EXIT_FAILED), "case #{idx}: out: {out}\nerr: {err}");
            assert!(err.contains(says), "case #{idx}: wanted {says:?}, said {err:?}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bundle holding more than one pipeline is not picked between, and `--run-plan` beside
    /// `--run-file` names which one is meant.
    #[cfg(unix)]
    #[test]
    fn a_bundle_of_several_pipelines_is_run_by_name() {
        let dir = work_dir("several-pipelines");
        let cfg = dir.join("config");
        let first = shell_tool(&dir, "first", "echo 'the first one'\n", "");
        let second = shell_tool(&dir, "second", "echo 'the second one'\n", "");
        let bundle = crate::tooling::AutomationBundle {
            format_version: crate::tooling::BUNDLE_FORMAT_VERSION,
            name: "Two of them".into(),
            tools: vec![first, second],
            plans: vec![
                AutomationPlan {
                    name: "One".into(),
                    steps: vec![PipelineStep { tool_name: "first".into(), ..Default::default() }],
                    ..Default::default()
                },
                AutomationPlan {
                    name: "Two".into(),
                    steps: vec![PipelineStep { tool_name: "second".into(), ..Default::default() }],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let path = dir.join("two.json");
        crate::tooling::write_bundle(&bundle, &path).expect("the bundle");

        // without a name it will not choose for you, and says what there is
        let (code, _, err) = headless(&format!(
            "--config {} --run-file {} --target http://shop.test/",
            cfg.display(),
            path.display()
        ));
        assert_eq!(code, Some(EXIT_FAILED));
        assert!(err.contains("more than one pipeline") && err.contains("One") && err.contains("Two"), "{err}");

        // with one, that is the one that runs
        let (code, out, err) = headless(&format!(
            "--config {} --run-file {} --run-plan two --target http://shop.test/",
            cfg.display(),
            path.display()
        ));
        assert_eq!(code, Some(EXIT_OK), "out: {out}\nerr: {err}");
        assert!(out.contains("the second one") && !out.contains("the first one"), "{out}");

        // a name that is in no pipeline of the bundle's
        let (code, _, err) = headless(&format!(
            "--config {} --run-file {} --run-plan three --target http://shop.test/",
            cfg.display(),
            path.display()
        ));
        assert_eq!(code, Some(EXIT_FAILED));
        assert!(err.contains("holds no such pipeline"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--list-plans` prints each saved pipeline with how many steps it has, and says so
    /// plainly when there are none.
    #[cfg(unix)]
    #[test]
    fn list_plans_prints_each_pipeline_with_its_steps() {
        let dir = work_dir("list-plans");
        let cfg = dir.join("config");
        // nothing saved yet
        let (code, out, _) = headless(&format!("--config {} --list-plans", cfg.display()));
        assert_eq!(code, Some(EXIT_OK));
        assert!(out.contains("No pipelines are saved in"), "{out}");
        assert!(out.contains("settings.json"), "and says where it looked: {out}");

        saved_settings(&cfg, Vec::new(), vec![plan("Nightly sweep", 2), plan("Header survey", 1)]);
        let (code, out, err) = headless(&format!("--config {} --list-plans", cfg.display()));
        assert_eq!(code, Some(EXIT_OK), "err: {err}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines, ["Nightly sweep\t2 steps", "Header survey\t1 step"], "{out}");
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
        let subs: [(&str, fn(&[String], &mut dyn Write, &mut dyn Write) -> i32); 7] = [
            ("scan", sub_scan),
            ("intruder", sub_intruder),
            ("repeat", sub_repeat),
            ("proxy", sub_proxy),
            ("sequence", sub_sequence),
            ("decode", sub_decode),
            ("discover", sub_discover),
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

    /// The flat flags still parse exactly as before, subcommands or no subcommands.
    #[test]
    fn the_flat_flags_are_untouched() {
        // a positional project path is still that, and is not mistaken for a subcommand
        let o = parse(vec!["triage.forge".into()]).expect("reads");
        assert_eq!(o.project.as_deref(), Some("triage.forge"));
        // every top-level flag the earlier work added still reads
        let o = parse(vec!["--run-plan".into(), "Nightly".into(), "--target".into(), "http://h/".into()]).expect("reads");
        assert_eq!(o.run_plan.as_deref(), Some("Nightly"));
        assert_eq!(o.target.as_deref(), Some("http://h/"));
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
            let argv: Vec<String> = ["--port", &proxy_port.to_string(), "--project", &project_arg, "--duration", "2"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            // a flag of its own, so the test process's Ctrl+C is left alone
            sub_proxy_until(&argv, &mut out, &mut err, Some(Arc::new(AtomicBool::new(false))))
        });

        // give the listener a moment, then send an absolute-form request as a browser's proxy would
        std::thread::sleep(std::time::Duration::from_millis(400));
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", proxy_port)) {
            let req = format!("GET http://{host_port}/proxied HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(req.as_bytes());
            let mut sink = Vec::new();
            let _ = stream.read_to_end(&mut sink);
        }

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
    fn docs_unknown_page_exits_2_and_lists_pages() {
        let args: Vec<String> = vec!["nonexistent-page".into(), "--no-open".into()];
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = sub_docs(&args, &mut out, &mut err);
        let err_s = String::from_utf8_lossy(&err);
        assert_eq!(code, 2, "expected exit code 2, got {code}; stderr={err_s}");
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
        }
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
}
