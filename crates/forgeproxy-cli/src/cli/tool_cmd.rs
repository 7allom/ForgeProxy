use super::*;
use crate::tooling::{HeadlessOutcome, RunStatus, ToolContext};

// ---- tool ----------------------------------------------------------------

const TOOL_USAGE: &str = "\
forgeproxy tool <action> [options]

List, run, import, or export registered external tools.

Actions:
  list                                 List registered external tools.
  run <name> --target <url> [options]  Run one registered external tool headlessly.
  import <file.json>                   Register external tools from a JSON file.
  export [<name>] --out <file.json>    Export one tool (or all tools) as JSON.

Options for `tool list`:
  --config <dir>         Read settings.json from this directory.

Options for `tool run`:
  --target <url>         Target URL to run against (required).
  --req <file>           Raw HTTP request file for {req_file} and request stdin modes.
  --res <file>           Raw HTTP response file for {res_file} and response stdin modes.
  --args <override>      One-off argument template override (use --args=\"...\" if it starts with --).
  --proxy <url>          Proxy URL for {proxy} and route_via_proxy env vars.
  --project <path.forge> Save consolidated findings and the completed run to this project.
  --report <path>        Write findings to this report (.html, .md, .sarif, .json, .xml).
  --fail-on-findings     Exit 2 when the run finishes having reported one or more non-FP findings.
  --fail-on <severity>   Exit 2 only for non-FP findings of this severity or worse:
                         info, low, medium, high or critical.
  --config <dir>         Read settings.json from this directory.

Options for `tool import`:
  --config <dir>         Read and write settings.json in this directory.

Options for `tool export`:
  --out <file.json>      Output JSON file path (required).
  --config <dir>         Read settings.json from this directory.

Common:
  -h, --help             Print this help text and exit.
";

pub(super) fn sub_tool(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some((action, rest)) = args.split_first() else {
        let _ = write!(err, "{TOOL_USAGE}");
        return EXIT_FAILED;
    };
    if action == "-h" || action == "--help" {
        let _ = write!(out, "{TOOL_USAGE}");
        return EXIT_OK;
    }
    match action.as_str() {
        "list" => sub_tool_list(rest, out, err),
        "run" => sub_tool_run(rest, out, err),
        "import" => sub_tool_import(rest, out, err),
        "export" => sub_tool_export(rest, out, err),
        other => refuse(
            err,
            &format!("Unknown `tool` action {other:?}. Expected one of: list, run, import, export."),
        ),
    }
}

fn sub_tool_list(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(args, &["--config"], &[], &[]) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{TOOL_USAGE}");
        return EXIT_OK;
    }
    if !parsed.positionals.is_empty() {
        return refuse(err, "`tool list` takes no positional arguments.");
    }
    let settings = settings_of_config(&parsed, err);
    if settings.external_tools.is_empty() {
        let _ = writeln!(out, "No external tools registered.");
        return EXIT_OK;
    }
    for tool in &settings.external_tools {
        let cmd = tool.command.trim();
        let tool_args = tool.args.trim();
        if tool_args.is_empty() {
            let _ = writeln!(out, "{}\t{}", tool.display_name(), cmd);
        } else {
            let _ = writeln!(out, "{}\t{} {}", tool.display_name(), cmd, tool_args);
        }
    }
    EXIT_OK
}

fn sub_tool_import(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(args, &["--config"], &[], &[]) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{TOOL_USAGE}");
        return EXIT_OK;
    }
    if parsed.positionals.len() != 1 {
        return refuse(err, "`tool import` needs exactly one <file.json> argument.");
    }
    let path = Path::new(&parsed.positionals[0]);
    let incoming = match crate::tooling::read_tools_json(path) {
        Ok(tools) => tools,
        Err(e) => return refuse(err, &e),
    };
    let mut settings = settings_of_config(&parsed, err);
    let registered = crate::tooling::import_tools(&mut settings.external_tools, &incoming);
    let dir = config_dir_of(&parsed);
    if let Err(e) = settings.save(&dir) {
        return refuse(
            err,
            &format!("Couldn't save the settings in {}: {e}", dir.display()),
        );
    }
    for name in &registered {
        let _ = writeln!(out, "Program {name:?}: registered");
    }
    let _ = writeln!(
        out,
        "{} {} registered in {}.",
        registered.len(),
        if registered.len() == 1 {
            "program"
        } else {
            "programs"
        },
        dir.join(crate::settings::SETTINGS_FILE).display()
    );
    EXIT_OK
}

fn sub_tool_export(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(args, &["--out", "--config"], &[], &[]) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{TOOL_USAGE}");
        return EXIT_OK;
    }
    if parsed.positionals.len() > 1 {
        return refuse(
            err,
            "`tool export` takes at most one <name> argument (omit it to export all tools).",
        );
    }
    let Some(out_path) = parsed.value("--out") else {
        return refuse(
            err,
            "`tool export` needs --out <file.json>: there is nowhere to write it otherwise.",
        );
    };
    let settings = settings_of_config(&parsed, err);
    let tools: Vec<ExternalTool> = match parsed.positionals.first() {
        None => settings.external_tools.clone(),
        Some(name) => match find_tool(&settings.external_tools, name) {
            Ok(tool) => vec![tool.clone()],
            Err(e) => return refuse(err, &e),
        },
    };
    let path = Path::new(out_path);
    if let Err(e) = crate::tooling::write_tools_json(&tools, path) {
        return refuse(err, &e);
    }
    let _ = writeln!(
        out,
        "Wrote {} {} to {}.",
        tools.len(),
        if tools.len() == 1 {
            "program"
        } else {
            "programs"
        },
        path.display()
    );
    EXIT_OK
}

pub(super) struct ToolRunSetup {
    pub(super) target: String,
    pub(super) ctx: ToolContext,
    pub(super) project: Option<(String, crate::project::ProjectFile)>,
    pub(super) prior: Vec<crate::scan::Finding>,
}

fn sub_tool_run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_tool_run_until(args, out, err, None)
}

pub(super) fn sub_tool_run_until(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        args,
        &[
            "--target",
            "--req",
            "--res",
            "--args",
            "--proxy",
            "--project",
            "--report",
            "--fail-on",
            "--config",
        ],
        &["--fail-on-findings"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{TOOL_USAGE}");
        return EXIT_OK;
    }
    if parsed.positionals.len() != 1 {
        return refuse(err, "`tool run` needs exactly one <name> argument.");
    }
    let wanted = &parsed.positionals[0];
    let settings = settings_of_config(&parsed, err);
    let mut tool = match find_tool(&settings.external_tools, wanted) {
        Ok(t) if t.is_runnable() => t.clone(),
        Ok(t) => {
            return refuse(
                err,
                &format!(
                    "{:?} is registered but cannot be run: it names {}.",
                    t.display_name(),
                    if t.command.trim().is_empty() {
                        "no program"
                    } else {
                        "no menu label"
                    }
                ),
            );
        }
        Err(e) => return refuse(err, &e),
    };
    if let Some(args_override) = parsed.value("--args") {
        tool.args = args_override.to_string();
    }

    let target = parsed
        .value("--target")
        .unwrap_or_default()
        .trim()
        .to_string();
    if target.is_empty() {
        return refuse(
            err,
            "`tool run` needs --target <url>: something is run against an address.",
        );
    }

    let request = match parsed.value("--req") {
        Some(path) => match read_text_file(path, "request") {
            Ok(text) => text,
            Err(e) => return refuse(err, &e),
        },
        None => String::new(),
    };
    let response = match parsed.value("--res") {
        Some(path) => match read_text_file(path, "response") {
            Ok(text) => text,
            Err(e) => return refuse(err, &e),
        },
        None => String::new(),
    };

    let mut ctx = crate::tooling::tool_context(&target, &request, &response);
    if let Some(proxy) = parsed.value("--proxy").map(str::trim).filter(|p| !p.is_empty()) {
        ctx.proxy_url = proxy.to_string();
    }
    let ca_cert = config_dir_of(&parsed).join("ca.crt");
    if ca_cert.exists() {
        ctx.ca_cert_path = ca_cert.display().to_string();
    }

    let mut project: Option<(String, crate::project::ProjectFile)> = None;
    if let Some(path) = parsed.value("--project") {
        if Path::new(path).exists() {
            match crate::project::read(path) {
                Ok(f) => project = Some((path.to_string(), f)),
                Err(e) => return refuse(err, &e),
            }
        } else {
            let _ = writeln!(
                err,
                "{path} is not there yet; it will be written when the run ends."
            );
            project = Some((path.to_string(), crate::project::ProjectFile::fresh(&target)));
        }
    }
    let prior = project
        .as_ref()
        .map(|(_, f)| f.imported_findings.clone())
        .unwrap_or_default();
    let setup = ToolRunSetup {
        target,
        ctx,
        project,
        prior,
    };

    let stop = match shutdown {
        Some(flag) => flag,
        None => interrupt_flag(err),
    };
    let fail_on = match parsed.value("--fail-on") {
        None => None,
        Some(v) => match crate::scan::Severity::parse(v) {
            Some(sev) => Some(sev),
            None => {
                return refuse(
                    err,
                    &format!("--fail-on wants info, low, medium, high or critical, not {v:?}."),
                );
            }
        },
    };
    let _ = writeln!(err, "{} on {}.", tool.display_name(), setup.target);
    let outcome = crate::tooling::run_tool_streaming_cancellable(&tool, &setup.ctx, &stop, out);
    settle_tool_run(
        parsed.value("--report").map(Path::new),
        parsed.has("--fail-on-findings"),
        fail_on,
        err,
        outcome,
        setup,
    )
}

fn finding_line(f: &crate::scan::Finding) -> String {
    format!("[{}] {} — {}{}", f.severity.label(), f.name, f.host, f.path)
}

pub(super) fn settle_tool_run(
    report_path: Option<&Path>,
    fail_on_findings: bool,
    fail_on: Option<crate::scan::Severity>,
    err: &mut dyn Write,
    outcome: HeadlessOutcome,
    mut setup: ToolRunSetup,
) -> i32 {
    let ended = match (outcome.status, outcome.exit_code) {
        (RunStatus::Succeeded, _) => RunStatus::Succeeded.label().to_string(),
        (status, Some(code)) => format!("{} (exit status {code})", status.label()),
        (status, None) => status.label().to_string(),
    };
    let _ = writeln!(err, "\n{ended} after {} ms.", outcome.elapsed_ms);

    let reported = outcome.findings.len();
    let before = setup.prior.len();
    let kept = crate::scan::merge_findings(&setup.prior, outcome.findings.clone());
    let added = kept.len().saturating_sub(before);
    for f in &outcome.findings {
        let _ = writeln!(err, "{}", finding_line(f));
    }
    let _ = writeln!(err, "{reported} reported, {added} new.");

    if let Some((ref path, ref mut file)) = setup.project {
        file.imported_findings = kept.clone();
        if let Some(mut stored) = outcome.stored_run {
            stored.imported_count = added;
            file.tool_runs.push(stored);
        }
        match crate::project::write(file, path) {
            Ok(()) => {
                let _ = writeln!(err, "Saved {path}.");
            }
            Err(e) => {
                let _ = writeln!(err, "Couldn't save {path}: {e}");
                return EXIT_FAILED;
            }
        }
    }
    if let Some(path) = report_path {
        let report_res = match setup.project.as_ref() {
            Some((_, file)) => crate::export::write_report_with_entries(
                &kept,
                &file.history,
                path,
                &crate::export::ReportFilter::all(),
                &crate::export::ReportMeta::default(),
            )
            .map(|(fmt, _)| fmt),
            None => crate::export::write_report(&kept, path),
        };
        match report_res {
            Ok(fmt) => {
                let _ = writeln!(
                    err,
                    "Wrote the {} report to {}.",
                    fmt.extension().to_ascii_uppercase(),
                    path.display()
                );
            }
            Err(e) => {
                let _ = writeln!(err, "Couldn't write {}: {e}", path.display());
                return EXIT_FAILED;
            }
        }
    }

    let has_finding_at = |threshold: crate::scan::Severity| -> bool {
        outcome
            .findings
            .iter()
            .any(|f| !f.is_false_positive() && f.severity >= threshold)
    };
    match outcome.status {
        RunStatus::Failed | RunStatus::TimedOut | RunStatus::Cancelled => EXIT_FAILED,
        _ if fail_on_findings && has_finding_at(crate::scan::Severity::Info) => EXIT_FINDINGS,
        _ if fail_on.is_some_and(has_finding_at) => EXIT_FINDINGS,
        _ => EXIT_OK,
    }
}
