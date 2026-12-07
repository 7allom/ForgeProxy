//! The command line: the flags, the usage text, and everything the app can be asked to do
//! without opening a window.
//!
//! Two of those things need no display server at all -- listing the saved pipelines, and
//! running one unattended -- so a container or a build agent can run a pipeline over a target
//! and act on what it reports. The engine that runs it is the same one the Automation tab
//! drives, and the report it writes is the same document the Dashboard's buttons write; only
//! the way in is different.

use crate::tooling::{
    AutomationBundle, AutomationPlan, ConflictPolicy, ExternalTool, HeadlessOutcome, RunStatus, ToolContext,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Everything asked for went as it should.
pub const EXIT_OK: i32 = 0;
/// The command line was wrong, or the run did not finish: a missing pipeline, a step that
/// failed or ran out of time, a file that could not be read or written.
pub const EXIT_FAILED: i32 = 1;
/// The run finished and reported issues, with `--fail-on-findings` asked for.
pub const EXIT_FINDINGS: i32 = 2;

/// What `--help` prints. Written out in full rather than generated, so the wording is the
/// wording and not a side effect of the parser's shape.
pub const USAGE: &str = "\
ForgeProxy -- a web-testing workbench.

Usage:
  forgeproxy [<subcommand>] [options] [<project.forge>]

Subcommands (each takes --help of its own):
  scan       Crawl and audit a URL for issues.
  intruder   Replay a request with a wordlist in its marked positions.
  repeat     Send one raw request and show the response.
  proxy      Run the intercepting proxy with no window, into a project.
  sequence   Measure the randomness of a set of tokens.
  decode     Run text through a chain of decoder transforms.
  discover   Enumerate routes under a base URL with soft-404 filtering.
  docs       Open the bundled offline user manual in the default browser.

With no subcommand, the flags below open the app or run an automation, as before:

Opening:
  <project.forge>        Open this project (the same as --project).
  --project <path>       Open this project. With --run-plan it is written back when the run
                         ends, and created if it is not there yet.
  --config <dir>         Read and write settings.json in this folder instead of the usual
                         one. For an isolated run on a build agent or in a container.
  --bind <host>          Listen for proxy traffic on this address instead of the saved one.
  --port <1-65535>       Listen on this port instead of the saved one.
  --target <url>         The address a run is made against. Without a run it is filled into
                         the Automation tab's target bar.

Running without a window:
  --list-plans           Print each saved pipeline with its number of steps, and exit.
  --run-plan <name>      Run this saved pipeline and exit. No display server is needed. The
                         name is matched exactly first, then ignoring capitals.
  --run-file <path>      Run the pipeline in this bundle file, using the programs the bundle
                         carries and falling back to the registered ones for any it does not.
                         Nothing has to be imported first. With --run-plan, that names which
                         of the bundle's pipelines to run.
  --tool <name>          Run one registered program and exit.
  --req <path>           A file holding the raw request the run is about, for {req_file} and
                         for a program given the request on its input.
  --res <path>           The same for the raw response, and for {res_file}.
  --var KEY=VALUE        A value the templates reach as {var:KEY}. May be given more than
                         once, and applies to --run-plan, --run-file and --tool alike.
  --report <path>        Write the issues the run ends with to this file (.xml, .json,
                         .sarif, .md, or HTML by default).
  --fail-on-findings     Exit 2 when the run finishes having reported one issue or more.

Sharing programs and pipelines:
  --import <path>        Register what a bundle file holds, and exit.
  --on-conflict <word>   What to do with a name already registered, when importing: rename
                         (the default), replace, or skip.
  --export <name>        Write the pipeline or program of this name out as a bundle, and exit.
                         A pipeline takes every program its steps run with it, so the file
                         stands on its own.
  --export-all           Write every program and pipeline out as one bundle, and exit.
  --out <path>           Where --export and --export-all write to.

Other:
  --tab <name>           Open on this tab.
  --light                Open in the light theme.
  --screenshot <path>    Draw a few frames, save a picture of the window, and exit.
  -h, --help             Print this and exit.
  -V, --version          Print the version and exit.

Flags take their value either way round: --port 8080 and --port=8080 are the same.

Exit codes:
  0  Everything asked for went as it should.
  1  The command line was wrong, or the run did not finish.
  2  --fail-on-findings was given and the run reported at least one issue.
";

/// The command line, parsed. Every field is what was asked for, not what will be done with
/// it: [`run`] decides that.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub help: bool,
    pub version: bool,
    pub config: Option<PathBuf>,
    pub project: Option<String>,
    pub bind: Option<String>,
    pub port: Option<u16>,
    pub list_plans: bool,
    pub run_plan: Option<String>,
    /// A bundle file to run the pipeline out of, without registering anything.
    pub run_file: Option<PathBuf>,
    /// One registered program to run on its own.
    pub tool: Option<String>,
    /// Files holding the raw request and response a run is about.
    pub req: Option<PathBuf>,
    pub res: Option<PathBuf>,
    pub target: Option<String>,
    pub report: Option<PathBuf>,
    pub fail_on_findings: bool,
    /// Values the templates reach as `{var:KEY}`.
    pub vars: BTreeMap<String, String>,
    /// A bundle file to register what is in.
    pub import: Option<PathBuf>,
    /// How a name already registered is settled on import. `None` leaves it to the default.
    pub on_conflict: Option<ConflictPolicy>,
    /// The pipeline or program to write out as a bundle.
    pub export: Option<String>,
    pub export_all: bool,
    /// Where a bundle is written.
    pub out: Option<PathBuf>,
    pub screenshot: Option<String>,
    pub tab: Option<String>,
    pub light: bool,
}

pub use crate::settings::Startup;

impl Options {
    /// Where settings.json is read from and written to for this run.
    pub fn config_dir(&self) -> PathBuf {
        self.config.clone().unwrap_or_else(crate::ca::config_dir)
    }

    /// How a name already registered is settled on import: what was asked for, else a
    /// rename, which is the one answer that loses nothing.
    pub fn conflict_policy(&self) -> ConflictPolicy {
        self.on_conflict.unwrap_or(ConflictPolicy::KeepBoth)
    }

    /// What the app itself needs from the command line at startup.
    pub fn startup(&self) -> Startup {
        Startup {
            bind: self.bind.clone(),
            port: self.port,
            target: self.target.clone(),
            project: self.project.clone(),
        }
    }
}

/// Does this argument read as a flag rather than as a value? Only a double dash counts, so a
/// value may still begin with a single one.
fn is_flag(arg: &str) -> bool {
    arg.starts_with("--")
}

fn needs_value(name: &str, what: &str) -> String {
    format!("{name} needs {what} after it.")
}

fn only_one_project(first: &str) -> String {
    format!("Only one project can be opened; {first:?} was already given.")
}

/// Read the command line. `args` is what follows the program's own name.
///
/// A flag's value may follow it (`--port 8080`) or be joined to it (`--port=8080`). One
/// argument that is not a flag is the project to open, the same as `--project`. Anything else
/// is an error, with a line saying what was wrong; nothing is guessed at.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let argv: Vec<String> = args.into_iter().collect();
    let mut o = Options::default();
    let mut i = 0;
    while i < argv.len() {
        let arg = argv[i].clone();
        // `--flag=value` carries its own value; `--flag value` takes the argument after it
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if is_flag(n) => (n.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // the value for a flag that takes one, from whichever form it came in
        let next = argv.get(i + 1).filter(|v| !is_flag(v)).cloned();
        let value = |what: &str| -> Result<String, String> {
            match &inline {
                Some(v) if !v.is_empty() => Ok(v.clone()),
                Some(_) => Err(needs_value(&name, what)),
                None => next.clone().ok_or_else(|| needs_value(&name, what)),
            }
        };
        // a flag whose value followed it rather than being joined to it used two arguments
        let with_value = if inline.is_some() { 1 } else { 2 };
        // and one that takes no value must not be given one
        let no_value = || -> Result<(), String> {
            match inline.is_some() {
                true => Err(format!("{name} takes no value.")),
                false => Ok(()),
            }
        };
        let mut step = 1;
        match name.as_str() {
            "-h" | "--help" => {
                no_value()?;
                o.help = true;
            }
            "-V" | "--version" => {
                no_value()?;
                o.version = true;
            }
            "--config" => {
                o.config = Some(PathBuf::from(value("a directory")?));
                step = with_value;
            }
            "--project" => {
                let path = value("a project path")?;
                if let Some(first) = &o.project {
                    return Err(only_one_project(first));
                }
                o.project = Some(path);
                step = with_value;
            }
            "--bind" => {
                o.bind = Some(value("an address")?);
                step = with_value;
            }
            "--port" => {
                let raw = value("a port number")?;
                let port: u16 = raw
                    .trim()
                    .parse()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| format!("{raw:?} is not a port number; give one from 1 to 65535."))?;
                o.port = Some(port);
                step = with_value;
            }
            "--list-plans" => {
                no_value()?;
                o.list_plans = true;
            }
            "--run-plan" => {
                o.run_plan = Some(value("a pipeline name")?);
                step = with_value;
            }
            "--run-file" => {
                o.run_file = Some(PathBuf::from(value("a bundle path")?));
                step = with_value;
            }
            "--tool" => {
                o.tool = Some(value("a program name")?);
                step = with_value;
            }
            "--req" => {
                o.req = Some(PathBuf::from(value("a file path")?));
                step = with_value;
            }
            "--res" => {
                o.res = Some(PathBuf::from(value("a file path")?));
                step = with_value;
            }
            "--var" => {
                let pair = value("KEY=VALUE")?;
                let (key, val) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("--var takes KEY=VALUE; {pair:?} has no equals sign in it."))?;
                if key.trim().is_empty() {
                    return Err(format!("--var takes KEY=VALUE; {pair:?} names no key."));
                }
                o.vars.insert(key.trim().to_string(), val.to_string());
                step = with_value;
            }
            "--import" => {
                o.import = Some(PathBuf::from(value("a bundle path")?));
                step = with_value;
            }
            "--on-conflict" => {
                let word = value("rename, replace or skip")?;
                o.on_conflict = Some(ConflictPolicy::from_word(&word).ok_or_else(|| {
                    format!("{word:?} is not one of rename, replace or skip.")
                })?);
                step = with_value;
            }
            "--export" => {
                o.export = Some(value("a pipeline or program name")?);
                step = with_value;
            }
            "--export-all" => {
                no_value()?;
                o.export_all = true;
            }
            "--out" => {
                o.out = Some(PathBuf::from(value("a file path")?));
                step = with_value;
            }
            "--target" => {
                o.target = Some(value("an address")?);
                step = with_value;
            }
            "--report" => {
                o.report = Some(PathBuf::from(value("a file path")?));
                step = with_value;
            }
            "--fail-on-findings" => {
                no_value()?;
                o.fail_on_findings = true;
            }
            "--screenshot" => {
                o.screenshot = Some(value("a file path")?);
                step = with_value;
            }
            "--tab" => {
                o.tab = Some(value("a tab name")?);
                step = with_value;
            }
            "--light" => {
                no_value()?;
                o.light = true;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("{other} is not a flag this build knows."));
            }
            _ => match &o.project {
                Some(first) => return Err(only_one_project(first)),
                None => o.project = Some(arg),
            },
        }
        i += step;
    }
    Ok(o)
}

/// The pipeline `name` asks for: the one of that exact name, or, failing that, the one whose
/// name differs only in its capitals. A name that matches several that way is refused rather
/// than picked between.
pub fn find_plan<'a>(plans: &'a [AutomationPlan], name: &str) -> Result<&'a AutomationPlan, String> {
    let wanted = name.trim();
    if let Some(p) = plans.iter().find(|p| p.name.trim() == wanted) {
        return Ok(p);
    }
    let mut folded = plans.iter().filter(|p| p.name.trim().eq_ignore_ascii_case(wanted));
    match (folded.next(), folded.next()) {
        (Some(p), None) => Ok(p),
        (Some(_), Some(_)) => Err(format!(
            "More than one pipeline is called {wanted:?} but for its capitals. Ask for one of them exactly.{}",
            plan_list(plans)
        )),
        _ => Err(format!("No pipeline is called {wanted:?}.{}", plan_list(plans))),
    }
}

/// The saved pipelines, for an error that has to say what there is instead.
fn plan_list(plans: &[AutomationPlan]) -> String {
    if plans.is_empty() {
        return " No pipelines are saved; the Automation tab builds them.".to_string();
    }
    let names: Vec<String> = plans.iter().map(|p| format!("  {}", p.display_name())).collect();
    format!("\nThe pipelines saved are:\n{}", names.join("\n"))
}

/// The registered program `name` asks for: exactly, else but for its capitals, and never
/// guessed at between two that both answer to it.
pub fn find_tool<'a>(tools: &'a [ExternalTool], name: &str) -> Result<&'a ExternalTool, String> {
    let wanted = name.trim();
    if let Some(t) = tools.iter().find(|t| t.name.trim() == wanted) {
        return Ok(t);
    }
    let mut folded = tools.iter().filter(|t| t.name.trim().eq_ignore_ascii_case(wanted));
    match (folded.next(), folded.next()) {
        (Some(t), None) => Ok(t),
        (Some(_), Some(_)) => Err(format!(
            "More than one program is called {wanted:?} but for its capitals. Ask for one of them exactly.{}",
            tool_list(tools)
        )),
        _ => Err(format!("No program is called {wanted:?}.{}", tool_list(tools))),
    }
}

/// The registered programs, for an error that has to say what there is instead.
fn tool_list(tools: &[ExternalTool]) -> String {
    if tools.is_empty() {
        return " No programs are registered; the Automation tab registers them.".to_string();
    }
    let names: Vec<String> = tools.iter().map(|t| format!("  {}", t.display_name())).collect();
    format!("\nThe programs registered are:\n{}", names.join("\n"))
}

/// The settings for this run, saying on `err` when the file could not be read (the defaults
/// stand in that case, exactly as they do for the app).
fn settings_of(opts: &Options, err: &mut dyn Write) -> crate::settings::UserSettings {
    match crate::settings::UserSettings::load(&opts.config_dir()) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            crate::settings::UserSettings::default()
        }
    }
}

/// Carry out whatever the command line asked for that opens no window, and give back the exit
/// code for it. `None` means there is nothing to do out here and the app should open as usual.
pub fn run(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> Option<i32> {
    if opts.help {
        let _ = write!(out, "{USAGE}");
        return Some(EXIT_OK);
    }
    if opts.version {
        let _ = writeln!(out, "{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return Some(EXIT_OK);
    }
    if opts.list_plans {
        return Some(list_plans(opts, out, err));
    }
    if opts.import.is_some() {
        return Some(import_bundle(opts, out, err));
    }
    if opts.export.is_some() || opts.export_all {
        return Some(export_bundle(opts, out, err));
    }
    // a bundle file is run from where it is; --run-plan beside it names which of its pipelines
    if opts.run_file.is_some() {
        return Some(run_file(opts, out, err));
    }
    if opts.tool.is_some() {
        return Some(run_one_tool(opts, out, err));
    }
    if opts.run_plan.is_some() {
        return Some(run_plan(opts, out, err));
    }
    None
}

/// `--import`: register what a bundle holds, settling any name already taken.
fn import_bundle(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(path) = &opts.import else { return EXIT_FAILED };
    let bundle = match crate::tooling::read_bundle(path) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return EXIT_FAILED;
        }
    };
    let mut settings = settings_of(opts, err);
    let policy = opts.conflict_policy();
    let report = bundle.merge_into(&mut settings.external_tools, &mut settings.automation_plans, policy);
    let dir = opts.config_dir();
    if let Err(e) = settings.save(&dir) {
        let _ = writeln!(err, "Couldn't save the settings in {}: {e}", dir.display());
        return EXIT_FAILED;
    }
    let name = match bundle.name.trim() {
        "" => path.display().to_string(),
        named => named.to_string(),
    };
    let _ = writeln!(out, "{name}: a name already registered was set to {}.", policy.word());
    for line in report.lines() {
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(
        out,
        "{} of {} registered in {}.",
        report.taken(),
        report.tools.len() + report.plans.len(),
        dir.join(crate::settings::SETTINGS_FILE).display()
    );
    EXIT_OK
}

/// `--export` and `--export-all`: write a bundle out to `--out`.
fn export_bundle(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(path) = &opts.out else {
        let _ = writeln!(err, "--export needs --out <path.json>: there is nowhere to write it otherwise.");
        return EXIT_FAILED;
    };
    let settings = settings_of(opts, err);
    // the author is left for whoever shares the file to fill in; nothing here signs it for them
    let bundle = match &opts.export {
        None => AutomationBundle::from_all(&settings.external_tools, &settings.automation_plans, ""),
        Some(name) => match find_plan(&settings.automation_plans, name) {
            Ok(plan) => AutomationBundle::from_plan(plan, &settings.external_tools, ""),
            // a name that is no pipeline may still be a program
            Err(no_plan) => match find_tool(&settings.external_tools, name) {
                Ok(tool) => AutomationBundle::from_tool(tool, ""),
                Err(no_tool) => {
                    let _ = writeln!(err, "{no_plan}\n{no_tool}");
                    return EXIT_FAILED;
                }
            },
        },
    };
    if let Err(e) = crate::tooling::write_bundle(&bundle, path) {
        let _ = writeln!(err, "{e}");
        return EXIT_FAILED;
    }
    let _ = writeln!(
        out,
        "Wrote {} {} and {} {} to {}.",
        bundle.tools.len(),
        if bundle.tools.len() == 1 { "program" } else { "programs" },
        bundle.plans.len(),
        if bundle.plans.len() == 1 { "pipeline" } else { "pipelines" },
        path.display()
    );
    EXIT_OK
}

/// `--list-plans`: every saved pipeline with how many steps it has.
fn list_plans(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let settings = settings_of(opts, err);
    if settings.automation_plans.is_empty() {
        let _ = writeln!(
            out,
            "No pipelines are saved in {}.",
            opts.config_dir().join(crate::settings::SETTINGS_FILE).display()
        );
        return EXIT_OK;
    }
    for plan in &settings.automation_plans {
        let n = plan.steps.len();
        let _ = writeln!(out, "{}\t{n} {}", plan.display_name(), if n == 1 { "step" } else { "steps" });
    }
    EXIT_OK
}

/// One finding as a line of the run's account of itself.
fn finding_line(f: &crate::scan::Finding) -> String {
    format!("[{}] {} — {}{}", f.severity.label(), f.name, f.host, f.path)
}

/// What the three ways of running something unattended all need: where it is pointed, the
/// message it is about, and the project that is to carry what it finds.
struct RunSetup {
    target: String,
    ctx: ToolContext,
    /// The project to write back, when one was named, and what it already held.
    project: Option<(String, crate::project::ProjectFile)>,
    prior: Vec<crate::scan::Finding>,
}

/// Work out what a run is pointed at, from `--target`, `--var`, `--req`, `--res` and
/// `--project`. `Err` is the exit code to end with, the reason having been said on `err`.
fn setup(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> Result<RunSetup, i32> {
    let target = opts.target.as_deref().unwrap_or_default().trim().to_string();
    if target.is_empty() {
        let _ = writeln!(err, "A run needs --target <url>: something is run against an address.");
        return Err(EXIT_FAILED);
    }
    // the raw request and response, when files for them were given: a program is handed these
    // on its input and through {req_file} and {res_file}
    let mut read = |what: &str, path: Option<&PathBuf>| -> Result<String, i32> {
        let Some(path) = path else { return Ok(String::new()) };
        std::fs::read_to_string(path).map_err(|e| {
            let _ = writeln!(err, "Couldn't read the {what} from {}: {e}", path.display());
            EXIT_FAILED
        })
    };
    let request = read("request", opts.req.as_ref())?;
    let response = read("response", opts.res.as_ref())?;
    let mut ctx = crate::tooling::tool_context(&target, &request, &response);
    ctx.vars = opts.vars.clone();

    let mut project: Option<(String, crate::project::ProjectFile)> = None;
    if let Some(path) = &opts.project {
        if Path::new(path).exists() {
            match crate::project::read(path) {
                Ok(f) => project = Some((path.clone(), f)),
                Err(e) => {
                    let _ = writeln!(err, "{e}");
                    return Err(EXIT_FAILED);
                }
            }
        } else {
            let _ = writeln!(out, "{path} is not there yet; it will be written when the run ends.");
            project = Some((path.clone(), crate::project::ProjectFile::fresh(&target)));
        }
    }
    let prior = project.as_ref().map(|(_, f)| f.imported_findings.clone()).unwrap_or_default();
    Ok(RunSetup { target, ctx, project, prior })
}

/// Say how a run ended, keep what it found, and give back the exit code for it.
///
/// The findings go through the same consolidation the app uses, against what the project
/// already held, so a run repeated on the same project does not list everything twice.
fn settle(opts: &Options, out: &mut dyn Write, err: &mut dyn Write, outcome: HeadlessOutcome, setup: RunSetup) -> i32 {
    // with the exit status when the run did not succeed, which is worth knowing without
    // reading back through the output; a run that did succeed says only that, as the run
    // history in the app does
    let ended = match (outcome.status, outcome.exit_code) {
        (RunStatus::Succeeded, _) => RunStatus::Succeeded.label().to_string(),
        (status, Some(code)) => format!("{} (exit status {code})", status.label()),
        (status, None) => status.label().to_string(),
    };
    let _ = writeln!(out, "\n{ended} after {} ms.", outcome.elapsed_ms);

    let reported = outcome.findings.len();
    let before = setup.prior.len();
    let mut all = setup.prior;
    all.extend(outcome.findings.iter().cloned());
    let kept = crate::scan::consolidate(all);
    let added = kept.len().saturating_sub(before);
    for f in &outcome.findings {
        let _ = writeln!(out, "{}", finding_line(f));
    }
    let _ = writeln!(out, "{reported} reported, {added} new.");

    if let Some((path, mut file)) = setup.project {
        file.imported_findings = kept.clone();
        match crate::project::write(&file, &path) {
            Ok(()) => {
                let _ = writeln!(out, "Saved {path}.");
            }
            Err(e) => {
                let _ = writeln!(err, "Couldn't save {path}: {e}");
                return EXIT_FAILED;
            }
        }
    }
    if let Some(path) = &opts.report {
        match crate::export::write_report(&kept, path) {
            Ok(fmt) => {
                let _ = writeln!(
                    out,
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

    match outcome.status {
        RunStatus::Failed | RunStatus::TimedOut => EXIT_FAILED,
        _ if opts.fail_on_findings && reported >= 1 => EXIT_FINDINGS,
        _ => EXIT_OK,
    }
}

/// The line a run opens with, saying what is about to be run on what.
fn announce(out: &mut dyn Write, what: &str, target: &str, steps: Option<usize>, vars: &BTreeMap<String, String>) {
    match steps {
        Some(1) => {
            let _ = writeln!(out, "{what} on {target}: 1 step.");
        }
        Some(n) => {
            let _ = writeln!(out, "{what} on {target}: {n} steps.");
        }
        None => {
            let _ = writeln!(out, "{what} on {target}.");
        }
    }
    if !vars.is_empty() {
        let given: Vec<String> = vars.keys().map(|k| format!("{{var:{k}}}")).collect();
        let _ = writeln!(out, "Values given for {}.", given.join(", "));
    }
}

/// `--run-plan`: run one saved pipeline unattended, from the settings in `--config`.
fn run_plan(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let wanted = opts.run_plan.clone().unwrap_or_default();
    let settings = settings_of(opts, err);
    let plan = match find_plan(&settings.automation_plans, &wanted) {
        Ok(p) => p.clone(),
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return EXIT_FAILED;
        }
    };
    let setup = match setup(opts, out, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    announce(out, &plan.display_name(), &setup.target, Some(plan.steps.len()), &opts.vars);
    let outcome = crate::tooling::run_plan_streaming(&plan, &settings.external_tools, &setup.ctx, out);
    settle(opts, out, err, outcome, setup)
}

/// `--run-file`: run a pipeline straight out of a bundle, with the programs the bundle carries.
///
/// Nothing is registered: the file is read, the pipeline in it is run, and the settings are
/// left exactly as they were. Programs the bundle does not carry are looked for among the
/// registered ones, so a bundle holding only a pipeline still works for whoever has the
/// programs it names.
fn run_file(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(path) = &opts.run_file else { return EXIT_FAILED };
    let bundle = match crate::tooling::read_bundle(path) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return EXIT_FAILED;
        }
    };
    let plan = match (&opts.run_plan, bundle.plans.len()) {
        // --run-plan beside --run-file names which of the bundle's pipelines is meant
        (Some(name), _) => match find_plan(&bundle.plans, name) {
            Ok(p) => p.clone(),
            Err(e) => {
                let _ = writeln!(err, "{} holds no such pipeline. {e}", path.display());
                return EXIT_FAILED;
            }
        },
        (None, 1) => bundle.plans[0].clone(),
        (None, 0) => {
            let _ = writeln!(err, "{} holds no pipeline to run; --tool runs a single program.", path.display());
            return EXIT_FAILED;
        }
        (None, _) => {
            let names: Vec<String> = bundle.plans.iter().map(|p| format!("  {}", p.display_name())).collect();
            let _ = writeln!(
                err,
                "{} holds more than one pipeline; name the one to run with --run-plan.\nThe pipelines in it are:\n{}",
                path.display(),
                names.join("\n")
            );
            return EXIT_FAILED;
        }
    };
    let settings = settings_of(opts, err);
    // the bundle's own programs first; anything it did not carry falls back to the registry
    let mut tools = bundle.tools.clone();
    for registered in &settings.external_tools {
        if !tools.iter().any(|t| t.name.trim() == registered.name.trim()) {
            tools.push(registered.clone());
        }
    }
    let mut plan = plan;
    crate::tooling::bind_steps(&tools, std::slice::from_mut(&mut plan));
    let setup = match setup(opts, out, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let _ = writeln!(
        out,
        "From {}: {} {} carried, {} registered.",
        path.display(),
        bundle.tools.len(),
        if bundle.tools.len() == 1 { "program" } else { "programs" },
        settings.external_tools.len()
    );
    announce(out, &plan.display_name(), &setup.target, Some(plan.steps.len()), &opts.vars);
    let outcome = crate::tooling::run_plan_streaming(&plan, &tools, &setup.ctx, out);
    settle(opts, out, err, outcome, setup)
}

/// `--tool`: run one registered program on its own.
fn run_one_tool(opts: &Options, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let wanted = opts.tool.clone().unwrap_or_default();
    let settings = settings_of(opts, err);
    let tool = match find_tool(&settings.external_tools, &wanted) {
        Ok(t) if t.is_runnable() => t.clone(),
        Ok(t) => {
            let _ = writeln!(
                err,
                "{:?} is registered but cannot be run: it names {}.",
                t.display_name(),
                if t.command.trim().is_empty() { "no program" } else { "no menu label" }
            );
            return EXIT_FAILED;
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            return EXIT_FAILED;
        }
    };
    let setup = match setup(opts, out, err) {
        Ok(s) => s,
        Err(code) => return code,
    };
    announce(out, &tool.display_name(), &setup.target, None, &opts.vars);
    let outcome = crate::tooling::run_tool_streaming(&tool, &setup.ctx, out);
    settle(opts, out, err, outcome, setup)
}

// ======================================================================
// Subcommands: the core engines, each runnable with no window.
//
// A subcommand is the first argument when it names one of the engines below; everything after
// it is that engine's own flags. With no subcommand the flat flags above still do exactly what
// they did, so nothing that worked before this stops working.
// ======================================================================

/// The subcommand names this build knows.
pub const SUBCOMMANDS: [&str; 8] = ["scan", "intruder", "repeat", "proxy", "sequence", "decode", "discover", "docs"];

/// The subcommand `args` names, if its first argument is one. The caller runs it with
/// [`run_subcommand`]; a first argument that is a flag or a bare path is not a subcommand, so
/// the flat flags take it instead.
pub fn subcommand_of(args: &[String]) -> Option<&str> {
    args.first().and_then(|a| SUBCOMMANDS.into_iter().find(|s| s == a))
}

/// Run the subcommand `args` names, or return `None` when it names none (so the flat flags
/// run instead). The config directory, when one is given, is set before the engine reads any
/// settings, exactly as it is for the flat flags.
pub fn run_subcommand(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Option<i32> {
    let name = subcommand_of(args)?;
    let rest = &args[1..];
    // --config on a subcommand points settings.json the same way --config does at the top
    if let Some(dir) = sub_config_dir(rest) {
        std::env::set_var("FORGEPROXY_CONFIG_DIR", dir);
    }
    let code = match name {
        "scan" => sub_scan(rest, out, err),
        "intruder" => sub_intruder(rest, out, err),
        "repeat" => sub_repeat(rest, out, err),
        "proxy" => sub_proxy(rest, out, err),
        "sequence" => sub_sequence(rest, out, err),
        "decode" => sub_decode(rest, out, err),
        "discover" => sub_discover(rest, out, err),
        "docs" => sub_docs(rest, out, err),
        _ => unreachable!("subcommand_of only returns a known name"),
    };
    Some(code)
}

/// The `--config` value among a subcommand's arguments, read on its own so it can be set
/// before the engine starts. Keeps the last occurrence to match `SubArgs::parse`.
fn sub_config_dir(argv: &[String]) -> Option<PathBuf> {
    let mut found = None;
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            break;
        }
        if let Some(v) = a.strip_prefix("--config=") {
            if !v.is_empty() {
                found = Some(PathBuf::from(v));
            }
        } else if a == "--config" {
            if let Some(v) = argv.get(i + 1).filter(|v| !v.starts_with("--")) {
                found = Some(PathBuf::from(v));
                i += 1;
            }
        }
        i += 1;
    }
    found
}

/// A subcommand's arguments, read once: valued flags, boolean flags, repeatable valued flags,
/// and the bare arguments. An unknown flag or a missing value is refused, with a line saying
/// which. Flag names are given with their `--` so error messages read as the user typed them.
#[derive(Default)]
struct SubArgs {
    values: std::collections::HashMap<String, String>,
    multi: std::collections::HashMap<String, Vec<String>>,
    flags: std::collections::HashSet<String>,
    positionals: Vec<String>,
    help: bool,
}

impl SubArgs {
    fn parse(argv: &[String], valued: &[&str], boolean: &[&str], repeatable: &[&str]) -> Result<Self, String> {
        let mut me = SubArgs::default();
        let mut i = 0;
        let mut end_of_opts = false;
        while i < argv.len() {
            let arg = &argv[i];
            if end_of_opts {
                me.positionals.push(arg.clone());
                i += 1;
                continue;
            }
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if arg == "-h" || arg == "--help" {
                me.help = true;
                i += 1;
                continue;
            }
            if !arg.starts_with("--") {
                if arg.starts_with('-') && arg.len() > 1 {
                    return Err(format!("{arg} is not a flag this subcommand knows."));
                }
                me.positionals.push(arg.clone());
                i += 1;
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (arg.clone(), None),
            };
            let takes_value = valued.contains(&name.as_str()) || repeatable.contains(&name.as_str());
            if takes_value {
                let val = match inline {
                    Some(v) if !v.is_empty() => v,
                    Some(_) => return Err(needs_value(&name, "a value")),
                    None => match argv.get(i + 1).filter(|v| !v.starts_with("--")) {
                        Some(v) => {
                            i += 1;
                            v.clone()
                        }
                        None => return Err(needs_value(&name, "a value")),
                    },
                };
                if repeatable.contains(&name.as_str()) {
                    me.multi.entry(name).or_default().push(val);
                } else {
                    me.values.insert(name, val);
                }
            } else if boolean.contains(&name.as_str()) {
                if inline.is_some() {
                    return Err(format!("{name} takes no value."));
                }
                me.flags.insert(name);
            } else {
                return Err(format!("{name} is not a flag this subcommand knows."));
            }
            i += 1;
        }
        Ok(me)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
    /// A `usize` flag, or the fallback when it was not given; `Err` when it was given as
    /// something that is not a number.
    fn number(&self, name: &str, fallback: usize) -> Result<usize, String> {
        match self.value(name) {
            None => Ok(fallback),
            Some(v) => v.trim().parse().map_err(|_| format!("{name} wants a whole number, not {v:?}.")),
        }
    }
}

/// Read a raw request file, saying plainly when it cannot be read.
fn read_text_file(path: &str, what: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("Couldn't read the {what} from {path}: {e}"))
}

/// Read a raw request from a file, with its line endings brought to `\n`.
///
/// The request parser and the section-sign markers both read `\n`, as the editor holds a
/// request; a file saved with `\r\n` would otherwise leave the head and body joined (the
/// blank line between them is not seen) and the body lost.
fn read_request_file(path: &str) -> Result<String, String> {
    read_text_file(path, "request").map(|t| t.replace("\r\n", "\n"))
}

/// The origin (`scheme://host[:port]`) a raw request is sent to: the one `--target` names, or
/// the one the request's own Host header implies over plain HTTP.
fn request_origin(raw: &str, target: Option<&str>) -> Result<String, String> {
    if let Some(t) = target.map(str::trim).filter(|t| !t.is_empty()) {
        return Ok(crate::http::origin_of(t));
    }
    match crate::http::host_header(raw) {
        Some(host) => Ok(format!("http://{}", host.trim())),
        None => Err("No --target was given and the request has no Host header to take one from.".to_string()),
    }
}

/// The full URL a raw request is sent to: its origin and the path on its request line.
fn request_url(raw: &str, target: Option<&str>) -> Result<String, String> {
    let origin = request_origin(raw, target)?;
    let (_, path, _, _) = crate::http::parse_raw_request(raw);
    let path = if path.starts_with('/') { path } else { format!("/{path}") };
    Ok(format!("{origin}{path}"))
}

/// A project to keep a run's traffic in: the one at `path` when it is there, else a new one.
fn open_or_new_project(path: &str, name: &str) -> Result<crate::project::ProjectFile, String> {
    if Path::new(path).exists() {
        crate::project::read(path)
    } else {
        Ok(crate::project::ProjectFile::fresh(name))
    }
}

/// Add captured exchanges to a project, numbering them after the ones already in it (those in
/// the file, which `read` does not load, and any carried in `file` itself).
fn append_history(file: &mut crate::project::ProjectFile, entries: Vec<crate::http::HttpEntry>) {
    let mut next = file.history.iter().map(|e| e.id).max().unwrap_or(0).max(file.next_entry_id);
    for mut e in entries {
        next += 1;
        e.id = next;
        file.history.push(std::sync::Arc::new(e));
    }
    file.next_entry_id = next;
}

/// One exchange as a history entry, for keeping in a project.
fn entry_of(tool: &str, method: &str, url: &str, request: String, r: &crate::http::SendResult, elapsed_ms: u64) -> crate::http::HttpEntry {
    let (host, path) = crate::http::split_url(url);
    let graphql = crate::graphql::operation_label(&request);
    crate::http::HttpEntry {
        row: crate::http::EntryRow {
            id: 0,
            tool: tool.into(),
            method: method.into(),
            host,
            path,
            status: r.status.clone(),
            length: r.length,
            mime: r.mime.clone(),
            url: url.to_string(),
            truncated: false,
            time: crate::http::now_ms(),
            elapsed_ms,
            graphql,
            protocol: if r.version.is_empty() { "HTTP/1.1".into() } else { r.version.clone() },
            ..Default::default()
        },
        request: request.into(),
        response: r.recorded_response(),
    }
}


mod decode_cmd;
mod docs_cmd;
mod intruder_cmd;
mod proxy_cmd;
mod repeat_cmd;
mod scan_cmd;
mod sequence_cmd;

use decode_cmd::sub_decode;
#[cfg(test)]
use decode_cmd::{parse_transforms, run_chain};
pub use docs_cmd::sub_docs;
#[cfg(test)]
use docs_cmd::sub_docs_with;
use intruder_cmd::{sub_discover, sub_intruder};
use proxy_cmd::sub_proxy;
#[cfg(test)]
use proxy_cmd::sub_proxy_until;
use repeat_cmd::sub_repeat;
use scan_cmd::{pool_options, sub_scan};
#[cfg(test)]
use scan_cmd::parse_cli_proxy;
use sequence_cmd::sub_sequence;

/// Settings for a subcommand, from `--config` (already set into the environment) or the usual
/// place, warning on `err` if the file could not be read.
fn settings_of_config(parsed: &SubArgs, err: &mut dyn Write) -> crate::settings::UserSettings {
    match crate::settings::UserSettings::load(&config_dir_of(parsed)) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            crate::settings::UserSettings::default()
        }
    }
}

/// The configuration directory a subcommand uses: the one `--config` names, else the usual
/// one. Read from the parsed flags rather than the environment, so a run acts on exactly the
/// directory it was told to whatever else shares the process.
fn config_dir_of(parsed: &SubArgs) -> PathBuf {
    parsed.value("--config").map(PathBuf::from).unwrap_or_else(crate::ca::config_dir)
}

/// Say why a subcommand could not do what was asked, and give back the failure code.
fn refuse(err: &mut dyn Write, message: &str) -> i32 {
    let _ = writeln!(err, "{message}");
    EXIT_FAILED
}



/// Standard output with the one courtesy a terminal expects: a final newline.
///
/// Subcommands write exactly the bytes they mean -- `decode` hands back the decoded data and
/// nothing else, which is what makes `decode gzip-decode > out.bin` work. At a terminal that
/// left the shell prompt glued to the last byte, so the newline is added here, at the one place
/// that knows where the output is going, rather than by every subcommand guessing.
pub struct TerminalOut<'a> {
    inner: &'a mut dyn Write,
    tty: bool,
    last: Option<u8>,
}

impl<'a> TerminalOut<'a> {
    pub fn new(inner: &'a mut dyn Write, tty: bool) -> Self {
        TerminalOut { inner, tty, last: None }
    }

    /// Standard output, told whether it is a terminal.
    pub fn stdout(inner: &'a mut dyn Write) -> Self {
        Self::new(inner, std::io::IsTerminal::is_terminal(&std::io::stdout()))
    }

    /// Close off the run: at a terminal, end the output on a line of its own. Nothing is added
    /// when nothing was written, so a subcommand that printed only to stderr stays silent.
    pub fn finish(&mut self) {
        if self.tty && self.last.is_some_and(|b| b != b'\n') {
            let _ = self.inner.write_all(b"\n");
        }
        let _ = self.inner.flush();
    }
}

impl Write for TerminalOut<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(&b) = buf[..n].last() {
            self.last = Some(b);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}


#[cfg(test)]
mod tests;
