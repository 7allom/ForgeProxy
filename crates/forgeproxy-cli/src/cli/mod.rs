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
pub const SUBCOMMANDS: [&str; 7] = ["scan", "intruder", "repeat", "proxy", "sequence", "decode", "discover"];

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

// ---- scan ----------------------------------------------------------------

const SCAN_USAGE: &str = "\
forgeproxy scan <url> [options]
forgeproxy scan --req <file> [<url>] [options]

Crawl and audit a URL, or audit one raw request as it is (a POST, a JSON API call, with its
cookies and headers), and report the issues found.

Options:
  --req <path>           Audit this raw request rather than a GET of the URL. It is sent to
                         the URL's origin when one is given, else to the request's own Host.
  --crawl                Follow same-site links, not just the one page.
  --profile <name>       Apply a named scan profile from --project or built-ins (Standard,
                         Quick Passive, Thorough Audit). Explicit flags override profile values.
  --intensity <level>    How hard to probe: passive, light, standard (default) or thorough.
  --login-user <name>    Submit these credentials to the first login form found, then crawl
  --login-password <pw>    authenticated (checks that the session id is rotated on login).
                         The password can come from FORGEPROXY_LOGIN_PASSWORD or
                         --login-password-file instead to keep it out of argv/shell history.
  --login-password-file <p> Read the login password from this file (trailing newline trimmed).
  --header \"Name: value\" Send this header with every request (repeatable), e.g. an API token.
  --cookie <cookies>     Start the scan with these cookies (\"a=1; b=2\"), e.g. a session.
  --include <prefix>     Add a scope include prefix rule (repeatable), e.g. https://api.test.
  --exclude <prefix>     Add a scope exclude prefix rule (repeatable), e.g. /logout.
  --proxy <url>          Route scan traffic through an upstream proxy (http:// or socks5://).
  --insecure             Skip upstream TLS certificate verification for this run.
  --timeout <secs>       Per-request timeout in seconds (default 15).
  --session-file <path>  Load a JSON SessionManager (cookie jar, login macros, session rules,
                         and user identities) for automatic session refresh and access checks.
  --compare-cookie <c>   Replay authenticated endpoints with this secondary Cookie header to
                         detect horizontal/vertical access-control flaws.
  --compare-auth <hdr>   Replay authenticated endpoints with this secondary Authorization value.
  --compare-anonymous    Replay authenticated endpoints with credentials stripped to detect
                         missing authorization.
  --depth <n>            How far to follow links when crawling (default 4).
  --max-pages <n>        Stop after this many pages (default 1500).
  --project <path>       Keep the findings and the traffic in this .forge file.
  --report <path>        Write issues to this file (.sarif, .md, .json, .xml, else HTML).
  --baseline <path>      Compare against a previous JSON or SARIF report and surface/gate only
                         new findings absent from the baseline.
  --fail-on-findings     Exit 2 when the scan reports one issue or more.
  --fail-on <severity>   Exit 2 only for issues of this severity or worse: low, medium or high.
  --min-confidence <c>   Minimum confidence for --report and --fail-on: tentative, firm, certain.
  --json                 Print the findings as JSON instead of a table.
  --interactor <server>  Interactor relay for out-of-band (blind) checks. Defaults to the one
                         set in settings.json.
  --interactor-token <t> Authorization token for a relay that requires one.
  --oast-settle-ms <n>   Wait this long after the out-of-band probes before polling the relay
                         (default 2000).
  --delay-ms <n>         Wait at least this long between requests (default from settings, 0).
  --retries <n>          Try a request that got no response this many more times (default 2).
  --no-backoff           Don't pause and retry when the target answers 429 or 503.
  --from-openapi <path>  Import OpenAPI/Swagger JSON endpoints to seed the scan.
  --from-postman <path>  Import Postman Collection JSON requests to seed the scan.
  --from-har <path>      Import HAR 1.2 archive requests to seed the scan.
  --from-graphql <path>  Import GraphQL introspection schema JSON to seed the scan.
  --jwt-keys <path>      Candidate HMAC keys (one per line) for offline JWT key verification.
  --browser-crawl        Drive headless Chromium over CDP to crawl JS-rendered SPAs, capture
                         XHR/fetch requests, sync cookies, and inspect runtime DOM sinks.
  --browser-binary <p>   Path to a Chromium/Chrome executable for --browser-crawl (auto-detected
                         from PATH / standard install locations when omitted).
  --browser-login <path> JSON file of recorded browser login steps (navigate/fill/click/wait)
                         replayed over CDP before crawling.
  --config <dir>         Read settings.json from here.
";

/// The resource pool a run uses: the settings file's, with `--delay-ms`, `--retries` and
/// `--no-backoff` over it.
fn pool_options(parsed: &SubArgs, settings: &crate::settings::UserSettings, concurrency: usize, delay_ms: u64) -> Result<crate::pool::PoolSettings, String> {
    let mut pool = settings.pool(concurrency, delay_ms);
    if parsed.value("--delay-ms").is_some() {
        pool.delay_ms = parsed.number("--delay-ms", 0)? as u64;
    }
    if parsed.value("--retries").is_some() {
        pool.retries = parsed.number("--retries", 0)? as u32;
    }
    if parsed.has("--no-backoff") {
        pool.back_off = false;
    }
    Ok(pool.clamped())
}

/// Parse a CLI upstream proxy URL (`http://[user:pass@]host:port` or `socks5://[user:pass@]host:port`).
fn parse_cli_proxy(raw: &str) -> Result<crate::upstream::UpstreamProxyConfig, String> {
    let trimmed = raw.trim();
    let (proxy_type, rest) = if let Some(r) = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://")) {
        (crate::upstream::UpstreamProxyType::HttpConnect, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5://").or_else(|| trimmed.strip_prefix("socks5h://")) {
        (crate::upstream::UpstreamProxyType::Socks5, r)
    } else {
        return Err(format!("--proxy expects http://host:port or socks5://host:port, not {raw:?}."));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let (host, port_opt) = crate::http::split_authority(hostport);
    if host.is_empty() {
        return Err(format!("--proxy has no host: {raw:?}."));
    }
    let port = port_opt.unwrap_or(match proxy_type {
        crate::upstream::UpstreamProxyType::Socks5 => 1080,
        _ => 8080,
    });
    let (username, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((user, pass)) => (user.to_string(), pass.to_string()),
            None => (u.to_string(), String::new()),
        },
        None => (String::new(), String::new()),
    };
    Ok(crate::upstream::UpstreamProxyConfig {
        enabled: true,
        proxy_type,
        host: host.to_string(),
        port,
        username,
        password,
        rules: Vec::new(),
    })
}

fn sub_scan(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &[
            "--depth", "--max-pages", "--project", "--report", "--config", "--interactor",
            "--interactor-token", "--oast-settle-ms", "--intensity", "--login-user",
            "--login-password", "--login-password-file", "--fail-on", "--min-confidence",
            "--profile", "--baseline", "--proxy", "--timeout", "--cookie", "--delay-ms",
            "--retries", "--req", "--session-file", "--compare-cookie", "--compare-auth",
            "--from-openapi", "--from-postman", "--from-har", "--from-graphql", "--jwt-keys",
            "--browser-binary", "--browser-login",
        ],
        &[
            "--crawl", "--fail-on-findings", "--json", "--no-backoff", "--compare-anonymous",
            "--browser-crawl", "--insecure",
        ],
        &["--header", "--include", "--exclude"],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{SCAN_USAGE}");
        return EXIT_OK;
    }
    // a raw request (--req) is audited as it is, sent to the URL's origin when one is given and
    // to its own Host otherwise; without one, the URL is fetched and audited
    let req_raw = match parsed.value("--req") {
        Some(path) => match read_request_file(path) {
            Ok(raw) => Some(raw),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    // Import any API/traffic seed files (--from-openapi, --from-postman, --from-har, --from-graphql)
    let mut seeds: Vec<crate::insertion::BaseRequest> = Vec::new();
    let base_hint = parsed.positionals.first().map(String::as_str);
    for (flag, fmt) in [
        ("--from-openapi", crate::api_import::ImportFormat::OpenApi),
        ("--from-postman", crate::api_import::ImportFormat::Postman),
        ("--from-har", crate::api_import::ImportFormat::Har),
        ("--from-graphql", crate::api_import::ImportFormat::GraphQlSchema),
    ] {
        if let Some(p) = parsed.value(flag) {
            match crate::api_import::import_file(Path::new(p), fmt, base_hint) {
                Ok(out_imp) => {
                    let _ = writeln!(err, "Imported {} seed request(s) from {p} ({}).", out_imp.requests.len(), out_imp.format.label());
                    seeds.extend(out_imp.requests.into_iter().map(|r| r.base));
                }
                Err(e) => return refuse(err, &format!("{flag} {p}: {e}")),
            }
        }
    }
    let jwt_keys: Vec<String> = match parsed.value("--jwt-keys") {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) => text.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect(),
            Err(e) => return refuse(err, &format!("Couldn't read --jwt-keys {p}: {e}")),
        },
        None => Vec::new(),
    };
    let browser_login: Vec<crate::cdp::BrowserLoginStep> = match parsed.value("--browser-login") {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(steps) => steps,
                Err(e) => return refuse(err, &format!("Couldn't parse --browser-login {p}: {e}")),
            },
            Err(e) => return refuse(err, &format!("Couldn't read --browser-login {p}: {e}")),
        },
        None => Vec::new(),
    };
    let browser_crawl = parsed.has("--browser-crawl") || !browser_login.is_empty();
    let url: String = match (&req_raw, parsed.positionals.first()) {
        (Some(raw), target) => match request_url(raw, target.map(String::as_str)) {
            Ok(u) => u,
            Err(e) => return refuse(err, &e),
        },
        (None, Some(u)) => u.clone(),
        (None, None) => match seeds.first() {
            Some(first) => first.url.clone(),
            None => {
                let _ = writeln!(err, "scan needs a URL: forgeproxy scan <url>, --req <file>, or --from-openapi/--from-postman/--from-har.");
                return EXIT_FAILED;
            }
        },
    };
    let url = &url;
    let min_confidence = match parsed.value("--min-confidence") {
        None => crate::scan::Confidence::Tentative,
        Some(v) => match crate::scan::Confidence::parse(v) {
            Some(c) => c,
            None => return refuse(err, &format!("--min-confidence wants tentative, firm or certain, not {v:?}.")),
        },
    };
    let baseline_keys = match parsed.value("--baseline") {
        Some(path) => match crate::export::load_baseline_keys(Path::new(path)) {
            Ok(keys) => Some(keys),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    // Open `--project` before running the scan so its scope and profiles are available and
    // unreadable project paths fail immediately rather than after the scan finishes.
    let mut project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, url) {
            Ok(f) => Some((path.to_string(), f)),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let selected_profile: Option<crate::scan::ScanProfile> = match parsed.value("--profile") {
        Some(wanted) => {
            let mut candidates = project
                .as_ref()
                .map(|(_, f)| f.scan_profiles.clone())
                .unwrap_or_default();
            for builtin in crate::scan::ScanProfile::builtins() {
                if !candidates.iter().any(|p| p.name.eq_ignore_ascii_case(&builtin.name)) {
                    candidates.push(builtin);
                }
            }
            let found = candidates
                .iter()
                .find(|p| p.name == wanted)
                .or_else(|| candidates.iter().find(|p| p.name.eq_ignore_ascii_case(wanted)))
                .cloned();
            match found {
                Some(p) => Some(p),
                None => {
                    let names: Vec<&str> = candidates.iter().map(|p| p.name.as_str()).collect();
                    return refuse(
                        err,
                        &format!("Unknown scan profile {wanted:?}. Available: {}.", names.join(", ")),
                    );
                }
            }
        }
        None => None,
    };
    let default_limits = crate::scan::ScanLimits::default();
    let intensity = match parsed.value("--intensity") {
        None => selected_profile
            .as_ref()
            .map(|p| p.intensity)
            .unwrap_or_else(crate::checks::Intensity::default),
        Some(v) => match crate::checks::Intensity::parse(v) {
            Some(level) => level,
            None => return refuse(err, &format!("--intensity wants passive, light, standard or thorough, not {v:?}.")),
        },
    };
    let default_depth = selected_profile.as_ref().map(|p| p.depth).unwrap_or(default_limits.depth);
    let default_max_pages = selected_profile.as_ref().map(|p| p.max_pages).unwrap_or(default_limits.max_pages);
    let disabled_checks: std::collections::HashSet<String> = selected_profile
        .as_ref()
        .map(|p| p.disabled_checks.iter().cloned().collect())
        .unwrap_or_default();
    let mut limits = crate::scan::ScanLimits {
        depth: match parsed.number("--depth", default_depth) {
            Ok(n) => n,
            Err(e) => return refuse(err, &e),
        },
        max_pages: match parsed.number("--max-pages", default_max_pages) {
            Ok(n) => n.max(1),
            Err(e) => return refuse(err, &e),
        },
        oast_settle: match parsed.number("--oast-settle-ms", default_limits.oast_settle.as_millis() as usize) {
            Ok(n) => std::time::Duration::from_millis(n as u64),
            Err(e) => return refuse(err, &e),
        },
        intensity,
        pool: Default::default(),
        disabled_checks,
        ..Default::default()
    };
    // Build effective scope from --project plus any CLI --include / --exclude rules.
    let cli_includes = parsed.multi.get("--include").cloned().unwrap_or_default();
    let cli_excludes = parsed.multi.get("--exclude").cloned().unwrap_or_default();
    let effective_scope: Option<crate::scope::TargetScope> =
        if project.is_some() || !cli_includes.is_empty() || !cli_excludes.is_empty() {
            let mut sc = project.as_ref().map(|(_, f)| f.scope()).unwrap_or_default();
            for inc in &cli_includes {
                sc.include.push(crate::scope::ScopeRule::new(inc.clone()));
            }
            for exc in &cli_excludes {
                sc.exclude.push(crate::scope::ScopeRule::new(exc.clone()));
            }
            Some(sc)
        } else {
            None
        };
    let settings = settings_of_config(&parsed, err);
    let base_delay = selected_profile
        .as_ref()
        .map(|p| p.delay_ms)
        .unwrap_or(settings.scan_delay_ms);
    limits.pool = match pool_options(&parsed, &settings, 1, base_delay) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    let mut opts = settings.send_options();
    if let Some(proxy_str) = parsed.value("--proxy") {
        match parse_cli_proxy(proxy_str) {
            Ok(cfg) => opts.net.upstream = cfg,
            Err(e) => return refuse(err, &e),
        }
    }
    if parsed.has("--insecure") {
        opts.net.verify_tls = false;
    }
    if parsed.value("--timeout").is_some() {
        let secs = match parsed.number("--timeout", 15) {
            Ok(n) => n.max(1) as u64,
            Err(e) => return refuse(err, &e),
        };
        opts.timeout = std::time::Duration::from_secs(secs);
    }
    let crawl = parsed.has("--crawl");
    // An Interactor relay from the flag, else the one settings name; absent means no out-of-band
    // probing at all.
    let relay = parsed.value("--interactor").map(str::to_string).unwrap_or_else(|| settings.interactor_default_server.clone());
    let token = parsed.value("--interactor-token").unwrap_or("");
    let oast = crate::scan::ScanInteractor::configure(&relay, token, &opts);
    if oast.is_some() {
        let _ = writeln!(err, "Out-of-band checks via {}...", crate::interactor::server_host(&relay));
    }
    let _ = writeln!(err, "{} {url} at {} intensity...", if crawl { "Crawling and auditing" } else { "Auditing" }, limits.intensity.label().to_ascii_lowercase());
    // A command-line scan runs to completion; the flag is here so the one engine has a stop to
    // read, and so a future signal handler can set it.
    let stop = std::sync::atomic::AtomicBool::new(false);
    let password = match parsed.value("--login-password") {
        Some(p) => p.to_string(),
        None => match parsed.value("--login-password-file") {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(s) => s.trim_end_matches(['\r', '\n']).to_string(),
                Err(e) => return refuse(err, &format!("Couldn't read --login-password-file {path}: {e}")),
            },
            None => std::env::var("FORGEPROXY_LOGIN_PASSWORD").unwrap_or_default(),
        },
    };
    let login = crate::scan::Login { username: parsed.value("--login-user").unwrap_or("").to_string(), password };
    let mut headers: Vec<(String, String)> = Vec::new();
    for h in parsed.multi.get("--header").into_iter().flatten() {
        match h.split_once(':') {
            Some((k, v)) if !k.trim().is_empty() && !k.contains(char::is_whitespace) && !v.contains(['\r', '\n']) => {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            _ => return refuse(err, &format!("--header wants \"Name: value\", not {h:?}.")),
        }
    }
    if let Some(c) = parsed.value("--cookie") {
        headers.push(("Cookie".to_string(), c.trim().to_string()));
    }
    let mut sess_mgr = project.as_ref().map(|(_, f)| f.session.clone()).unwrap_or_default();
    let mut use_session = project.is_some();
    if let Some(sf) = parsed.value("--session-file") {
        let raw = match std::fs::read_to_string(sf) {
            Ok(t) => t,
            Err(e) => return refuse(err, &format!("Couldn't read --session-file {sf}: {e}")),
        };
        let loaded: crate::session::SessionManager = match serde_json::from_str(&raw) {
            Ok(m) => m,
            Err(e) => return refuse(err, &format!("Couldn't parse --session-file {sf}: {e}")),
        };
        sess_mgr = loaded;
        use_session = true;
    }
    if parsed.value("--compare-cookie").is_some() || parsed.value("--compare-auth").is_some() {
        sess_mgr.identities.push(crate::session::UserIdentity {
            name: "Secondary".into(),
            enabled: true,
            role: "secondary".into(),
            cookie_header: parsed.value("--compare-cookie").unwrap_or("").trim().to_string(),
            auth_header: parsed.value("--compare-auth").unwrap_or("").trim().to_string(),
            macro_name: String::new(),
        });
        use_session = true;
    }
    if parsed.has("--compare-anonymous") {
        sess_mgr.identities.push(crate::session::UserIdentity {
            name: "Anonymous".into(),
            enabled: true,
            role: "anonymous".into(),
            ..Default::default()
        });
        use_session = true;
    }
    let shared_session = use_session.then(|| std::sync::Arc::new(std::sync::Mutex::new(sess_mgr)));
    let browser_binary = parsed
        .value("--browser-binary")
        .map(str::to_string)
        .unwrap_or_else(|| settings.browser_binary.clone());
    let ctx = crate::scan::ScanContext {
        scope: effective_scope.as_ref(),
        login: login.is_set().then_some(login),
        headers,
        base: req_raw.as_deref().map(|raw| crate::insertion::BaseRequest::from_raw(url, raw)),
        session: shared_session.clone(),
        seeds,
        jwt_keys,
        browser_crawl,
        browser_binary,
        browser_login,
        browser_max_pages: 0,
        scripts: settings.scripts.clone(),
    };
    if ctx.login.is_some() {
        let _ = writeln!(err, "Logging in at the first login form the crawl finds...");
    }
    let mut any_ok = false;
    let outcome = crate::scan::run_scan(url, crawl, limits, oast, &opts, &ctx, &stop, &mut |method, u, _request, _elapsed, r| {
        if r.error.is_none() {
            any_ok = true;
        }
        let _ = writeln!(err, "  {method} {u} — {}", r.status);
    });

    // Anything the run was told to do but could not: said before the findings, so it is not
    // lost at the end of a long report.
    for w in &outcome.warnings {
        let _ = writeln!(err, "Warning: {w}");
    }

    // Apply baseline comparison when --baseline was given so CI output/reports/gating focus on
    // newly introduced findings.
    let reported_findings: Vec<crate::scan::Finding> = match &baseline_keys {
        Some(keys) => {
            let new_only = crate::export::diff_baseline(&outcome.findings, keys);
            let suppressed = outcome.findings.len().saturating_sub(new_only.len());
            if suppressed > 0 {
                let _ = writeln!(err, "Baseline suppressed {suppressed} existing finding(s); {} new.", new_only.len());
            }
            new_only
        }
        None => outcome.findings.clone(),
    };
    let report_filter = crate::export::ReportFilter {
        min_severity: crate::scan::Severity::Info,
        min_confidence,
        include_false_positives: false,
        statuses: Vec::new(),
    };

    if parsed.has("--json") {
        let _ = writeln!(out, "{}", findings_json(&reported_findings));
    } else {
        print_findings(out, &reported_findings);
    }

    if let Some((path, file)) = project.as_mut() {
        if let Some(sess) = shared_session.as_ref() {
            file.session = sess.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        let mut all = file.imported_findings.clone();
        all.extend(outcome.findings.iter().cloned());
        file.imported_findings = crate::scan::consolidate(all);
        append_history(file, outcome.history);
        if let Err(e) = crate::project::write(file, path) {
            return refuse(err, &format!("Couldn't save {path}: {e}"));
        }
        let _ = writeln!(err, "Saved {path}.");
    }
    if let Some(path) = parsed.value("--report") {
        let scope_summary = effective_scope
            .as_ref()
            .filter(|s| !s.include.is_empty())
            .map(|s| {
                s.include
                    .iter()
                    .filter(|r| r.enabled)
                    .map(|r| r.prefix.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|| "Default (same-origin)".into());
        let meta = crate::export::ReportMeta {
            title: "Scan report".into(),
            target: url.clone(),
            intensity: intensity.label().into(),
            scope_summary,
            generated_at: String::new(),
        };
        match crate::export::write_report_with_options(&reported_findings, Path::new(path), &report_filter, &meta) {
            Ok((fmt, count)) => {
                let _ = writeln!(err, "Wrote {} issue(s) to the {} report at {path}.", count, fmt.label());
            }
            Err(e) => return refuse(err, &format!("Couldn't write {path}: {e}")),
        }
    }

    let gate_matches = |threshold: crate::scan::Severity| -> bool {
        reported_findings.iter().any(|f| {
            f.severity >= threshold
                && f.severity != crate::scan::Severity::FalsePositive
                && f.confidence.rank() >= min_confidence.rank()
        })
    };

    if !any_ok {
        EXIT_FAILED
    } else if parsed.has("--fail-on-findings") && gate_matches(crate::scan::Severity::Info) {
        EXIT_FINDINGS
    } else if let Some(level) = parsed.value("--fail-on") {
        // informational header findings turn up on nearly every site: a CI gate names the
        // severity that should fail the build
        let threshold = crate::scan::Severity::from_name(level);
        if gate_matches(threshold) { EXIT_FINDINGS } else { EXIT_OK }
    } else {
        EXIT_OK
    }
}

/// The findings, as a plain table on stdout.
fn print_findings(out: &mut dyn Write, findings: &[crate::scan::Finding]) {
    if findings.is_empty() {
        let _ = writeln!(out, "No issues found.");
        return;
    }
    for f in findings {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}{}",
            f.severity.label(),
            f.confidence.label(),
            f.name,
            f.host,
            f.path
        );
    }
    let _ = writeln!(out, "{} {} found.", findings.len(), if findings.len() == 1 { "issue" } else { "issues" });
}

/// The findings as a JSON array.
fn findings_json(findings: &[crate::scan::Finding]) -> String {
    let items: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "severity": f.severity.label(),
                "confidence": f.confidence.label(),
                "name": f.name,
                "host": f.host,
                "path": f.path,
                "cwe": f.cwe,
                "detail": f.detail,
            })
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({ "findings": items })).unwrap_or_else(|_| "{}".into())
}

// ---- repeat --------------------------------------------------------------

const REPEAT_USAGE: &str = "\
forgeproxy repeat --req <file> [options]

Send one raw HTTP request and show the response.

Options:
  --req <path>           The file holding the raw request to send. Required.
  --target <url>         Where to send it; its path comes from the request line. Without
                         this the request's Host header is used, over plain HTTP.
  --follow-redirects     Follow 3xx responses to where they point.
  --http2                Send the request over HTTP/2 (ALPN h2 over HTTPS).
  --project <path>       Apply the project's Match & Replace rules, and keep the exchange in it.
  --json                 Print a JSON envelope instead of the raw response.
  --config <dir>         Read settings.json from here.
";

fn sub_repeat(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--req", "--target", "--project", "--config"],
        &["--follow-redirects", "--http2", "--json"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{REPEAT_USAGE}");
        return EXIT_OK;
    }
    let Some(req_path) = parsed.value("--req") else {
        let _ = writeln!(err, "repeat needs --req <file>: the raw request to send.");
        return EXIT_FAILED;
    };
    let raw = match read_request_file(req_path) {
        Ok(t) => t,
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);

    // the project, when one is named, supplies the Match & Replace rules and keeps the exchange
    let mut project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, "Repeater run") {
            Ok(f) => Some((path.to_string(), f)),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    // External command rules run only programs registered in this machine's settings
    let rules = crate::rewrite::resolve(
        &project.as_ref().map(|(_, f)| f.match_replace.clone()).unwrap_or_default(),
        &settings.external_tools,
    );

    // the request as it is sent, after any rewrite rules act on it
    let sent = crate::rewrite::apply_first_line_of(&rules, &raw);
    let (method, _, headers, body) = crate::http::parse_raw_request(&sent);
    let htext = headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
    let (htext, body) = crate::rewrite::apply(&rules, true, &htext, &body);
    let mut hv: Vec<(String, String)> = htext
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let url = match request_url(&sent, parsed.value("--target")) {
        Ok(u) => u,
        Err(e) => return refuse(err, &e),
    };

    let send_opts = settings.send_options();
    let (session_active, sent_gen) = project.as_ref().map_or((false, 0u64), |(_, f)| {
        if f.session.has_active_rule(crate::session::SessionTool::Repeater, &url) {
            (true, f.session.prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv))
        } else {
            (false, 0)
        }
    });
    let _ = writeln!(err, "{method} {url}");
    let started = std::time::Instant::now();
    let use_h2 = parsed.has("--http2");
    let mut r = if use_h2 {
        crate::h2::send_http2_request(&method, &url, &hv, &body, true, false, &send_opts)
    } else {
        crate::http::send_raw(&method, &url, &hv, &body, parsed.has("--follow-redirects"), true, &send_opts)
    };
    if session_active {
        if let Some((_, f)) = project.as_mut() {
            match f.session.on_response(crate::session::SessionTool::Repeater, &url, &r, sent_gen, &send_opts) {
                Ok(true) => {
                    f.session.prepare_request(crate::session::SessionTool::Repeater, &url, &mut hv);
                    r = if use_h2 {
                        crate::h2::send_http2_request(&method, &url, &hv, &body, true, false, &send_opts)
                    } else {
                        crate::http::send_raw(&method, &url, &hv, &body, parsed.has("--follow-redirects"), true, &send_opts)
                    };
                }
                Ok(false) => {}
                Err(e) => {
                    let _ = writeln!(err, "Warning: {e}");
                }
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis();
    if !rules.is_empty() {
        let (rh, rb) = crate::rewrite::apply(&rules, false, &r.headers, &r.body);
        r.headers = rh;
        r.length = rb.len();
        r.body = rb;
    }

    if parsed.has("--json") {
        let env = serde_json::json!({
            "status": r.status,
            "status_code": crate::http::status_code(&r.status),
            "length": r.length,
            "mime": r.mime,
            "elapsed_ms": elapsed_ms,
            "error": r.error,
            "response": r.raw_response(),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = writeln!(out, "{}", r.raw_response());
    }

    if let Some((path, file)) = project.as_mut() {
        let first_line = sent.lines().next().unwrap_or("GET / HTTP/1.1").trim_end_matches('\r');
        let hlines: String = hv.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n");
        let recorded_req = if hlines.trim().is_empty() {
            format!("{first_line}\n\n{body}")
        } else {
            format!("{first_line}\n{hlines}\n\n{body}")
        };
        append_history(file, vec![entry_of("Repeater", &method, &url, recorded_req, &r, elapsed_ms as u64)]);
        if let Err(e) = crate::project::write(file, path) {
            return refuse(err, &format!("Couldn't save {path}: {e}"));
        }
        let _ = writeln!(err, "Saved {path}.");
    }
    if r.error.is_some() {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

// ---- intruder ------------------------------------------------------------

const INTRUDER_USAGE: &str = "\
forgeproxy intruder --req <file> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]

Replay a request with each value of an input iteration set in its marked positions. Mark a
position by wrapping it in section signs, like id=\u{00a7}1\u{00a7}.

Options:
  --req <path>           The raw request, with \u{00a7}\u{00a7} marks. Required.
  --wordlist <path>      One value per line, read from the file as the run goes (a large
                         list is never loaded whole).
  --numbers <range>      The numbers FROM:TO, or FROM:TO:STEP, or FROM:TO:STEP:PAD to
                         zero-pad each to PAD digits (e.g. 1:500, 0:1000:10:4).
  --charset <chars>      Every string made of these characters, of the lengths --length gives.
  --length <min[:max]>   With --charset: the lengths to make (default 1).
  --prefix <text>        With --numbers or --charset: put this before every value.
  --target <url>         Where to send the requests. Without this the request's Host is used.
  --battering-ram        Put the same word in every position at once, rather than one at a time.
  --threads <n>          How many requests to keep in flight (default 10).
  --delay-ms <n>         Wait at least this long between requests, across all threads.
  --retries <n>          Try a request that got no response this many more times (default 2).
  --no-backoff           Don't pause and retry when the target answers 429 or 503.
  --match-status <csv>   Keep only these status codes or classes (e.g. 200,3xx).
  --hide-length <csv>    Drop results whose length is one of these.
  --grep <pattern>       Flag responses matching this substring (or `re:<regex>`). Repeatable.
  --extract <name=re>    Extract capture group 1 from responses into a named column. Repeatable.
  --baseline             Compare each response against a baseline (default values) request.
  --only-diff            With --baseline: show only responses that differ from the baseline.
  --attack-config <path> Load a saved JSON attack config (target, template, sets, rules, grep).
  --raw-payloads         Substitute each word byte for byte. Without this, characters that
                         would otherwise end the value (a space, & or =) are percent-encoded.
  --project <path>       Keep the exchanges in this .forge file.
  --json                 Print the results as JSON instead of a table.
  --config <dir>         Read settings.json from here.
";

/// The input iteration set `intruder` was given: exactly one of `--wordlist`, `--numbers` and
/// `--charset`.
fn intruder_source(parsed: &SubArgs) -> Result<crate::intruder::InputSource, String> {
    use crate::intruder::InputSource;
    let given: Vec<&str> = ["--wordlist", "--numbers", "--charset"].into_iter().filter(|o| parsed.value(o).is_some()).collect();
    if given.len() != 1 {
        return Err(match given.len() {
            0 => "intruder needs one of --wordlist, --numbers or --charset.".to_string(),
            _ => format!("Give only one of {}.", given.join(", ")),
        });
    }
    let prefix = parsed.value("--prefix").unwrap_or("").to_string();
    if let Some(path) = parsed.value("--wordlist") {
        return Ok(InputSource::File { path: path.to_string() });
    }
    if let Some(range) = parsed.value("--numbers") {
        let bad = || format!("--numbers wants FROM:TO[:STEP[:PAD]], like 1:500 or 0:1000:10:4, not {range:?}.");
        let parts: Vec<&str> = range.split(':').map(str::trim).collect();
        if !(2..=4).contains(&parts.len()) {
            return Err(bad());
        }
        let num = |s: &str| s.parse::<i64>().map_err(|_| bad());
        let (from, to) = (num(parts[0])?, num(parts[1])?);
        let step = parts.get(2).map_or(Ok(if to >= from { 1 } else { -1 }), |s| num(s))?;
        let pad = parts.get(3).map_or(Ok(0), |s| s.parse::<usize>().map_err(|_| bad()))?;
        if step == 0 {
            return Err("--numbers can't step by 0.".to_string());
        }
        return Ok(InputSource::Numbers { from, to, step, pad, prefix });
    }
    let charset = parsed.value("--charset").unwrap_or("").to_string();
    let length = parsed.value("--length").unwrap_or("1");
    let bad = || format!("--length wants MIN or MIN:MAX (1 to 16), like 1:4, not {length:?}.");
    let (min, max) = match length.split_once(':') {
        Some((a, b)) => (a.trim().parse::<usize>().map_err(|_| bad())?, b.trim().parse::<usize>().map_err(|_| bad())?),
        None => {
            let n = length.trim().parse::<usize>().map_err(|_| bad())?;
            (n, n)
        }
    };
    if min == 0 || max < min || max > 16 {
        return Err(bad());
    }
    Ok(InputSource::Characters { charset, min_len: min, max_len: max, prefix })
}

fn sub_intruder(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--req", "--wordlist", "--numbers", "--charset", "--length", "--prefix", "--target", "--threads", "--match-status", "--hide-length", "--project", "--config", "--delay-ms", "--retries", "--attack-config"],
        &["--battering-ram", "--json", "--raw-payloads", "--no-backoff", "--baseline", "--only-diff"],
        &["--grep", "--extract"],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{INTRUDER_USAGE}");
        return EXIT_OK;
    }
    let loaded_cfg: Option<crate::intruder::AttackConfig> = match parsed.value("--attack-config") {
        Some(path) => match std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
            Ok(c) => Some(c),
            Err(e) => return refuse(err, &format!("Couldn't load --attack-config {path}: {e}")),
        },
        None => None,
    };

    let (template, plan, mut grep_match, mut grep_extract, mut compare_baseline, cfg_target, cfg_update_host) = if let Some(cfg) = loaded_cfg {
        let tmpl = match parsed.value("--req") {
            Some(p) => match read_request_file(p) {
                Ok(t) => t,
                Err(e) => return refuse(err, &e),
            },
            None => cfg.template.clone(),
        };
        if crate::intruder::count_positions(&tmpl) == 0 {
            let _ = writeln!(err, "The request has no \u{00a7}\u{00a7} marks, so there is nothing to vary.");
            return EXIT_FAILED;
        }
        let mut sets = Vec::with_capacity(cfg.sets.len());
        let mut rules = Vec::with_capacity(cfg.sets.len());
        for s in &cfg.sets {
            match s.source.build(&s.list) {
                Ok(built) => {
                    sets.push(built);
                    rules.push(s.rules.clone());
                }
                Err(e) => return refuse(err, &e),
            }
        }
        let encoding = if parsed.has("--raw-payloads") {
            crate::intruder::PayloadEncoding::Raw
        } else {
            cfg.payload_encoding
        };
        let plan = crate::intruder::AttackPlan::with_sets_and_rules(cfg.attack_type, &tmpl, sets, rules).with_encoding(encoding);
        (tmpl, plan, cfg.grep_match, cfg.grep_extract, cfg.compare_baseline, Some(cfg.target), Some(cfg.update_host))
    } else {
        let Some(req_path) = parsed.value("--req") else {
            let _ = writeln!(err, "intruder needs --req <file>, and one of --wordlist, --numbers or --charset.");
            return EXIT_FAILED;
        };
        let source = match intruder_source(&parsed) {
            Ok(s) => s,
            Err(e) => return refuse(err, &e),
        };
        let template = match read_request_file(req_path) {
            Ok(t) => t,
            Err(e) => return refuse(err, &e),
        };
        if crate::intruder::count_positions(&template) == 0 {
            let _ = writeln!(err, "The request has no \u{00a7}\u{00a7} marks, so there is nothing to vary.");
            return EXIT_FAILED;
        }
        let words = match source.build("") {
            Ok(set) => set,
            Err(e) => return refuse(err, &e),
        };
        if words.is_empty() {
            let _ = writeln!(err, "The input set is empty.");
            return EXIT_FAILED;
        }
        let kind = if parsed.has("--battering-ram") {
            crate::intruder::AttackType::BatteringRam
        } else {
            crate::intruder::AttackType::Sniper
        };
        let encoding = if parsed.has("--raw-payloads") {
            crate::intruder::PayloadEncoding::Raw
        } else {
            crate::intruder::PayloadEncoding::Auto
        };
        let plan = crate::intruder::AttackPlan::with_sets(kind, &template, vec![words]).with_encoding(encoding);
        (template, plan, Vec::new(), Vec::new(), false, None, None)
    };
    if parsed.has("--baseline") || parsed.has("--only-diff") {
        compare_baseline = true;
    }
    for raw_g in parsed.multi.get("--grep").map(Vec::as_slice).unwrap_or(&[]) {
        if let Some(re_pat) = raw_g.strip_prefix("re:") {
            grep_match.push(crate::intruder::GrepMatchRule {
                label: re_pat.to_string(),
                pattern: re_pat.to_string(),
                regex: true,
                case_sensitive: false,
            });
        } else {
            grep_match.push(crate::intruder::GrepMatchRule {
                label: raw_g.clone(),
                pattern: raw_g.clone(),
                regex: false,
                case_sensitive: false,
            });
        }
    }
    for raw_e in parsed.multi.get("--extract").map(Vec::as_slice).unwrap_or(&[]) {
        let (name, pat) = match raw_e.split_once('=') {
            Some((n, p)) if !n.trim().is_empty() && !p.is_empty() => (n.trim().to_string(), p.to_string()),
            _ => return refuse(err, &format!("--extract wants NAME=REGEX, not {raw_e:?}.")),
        };
        grep_extract.push(crate::intruder::GrepExtractRule { name, pattern: pat });
    }

    let threads = match parsed.number("--threads", 10) {
        Ok(n) => n.clamp(1, 50),
        Err(e) => return refuse(err, &e),
    };
    let keep = match parse_status_filter(parsed.value("--match-status")) {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };
    let hide_len = match parse_len_filter(parsed.value("--hide-length")) {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };

    // the origin every request connects to, taken once from the target or the first request
    let target_opt = parsed.value("--target").or_else(|| cfg_target.as_deref().filter(|s| !s.is_empty()));
    let origin = match request_origin(&template, target_opt) {
        Ok(o) => o,
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);
    let plan = std::sync::Arc::new(plan);
    let total = plan.len();
    if total == 0 {
        let _ = writeln!(err, "These payloads produce no requests for this attack type.");
        return EXIT_FAILED;
    }
    let _ = writeln!(err, "{} requests against {origin}...", total);

    // Open `--project` up front so its SessionManager applies to every Intruder worker.
    let mut project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, "Intruder run") {
            Ok(f) => Some((path.to_string(), f)),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let shared_session = project
        .as_ref()
        .map(|(_, f)| std::sync::Arc::new(std::sync::Mutex::new(f.session.clone())));
    // one row per request, gathered off the worker threads and then put back in order
    let rows = std::sync::Arc::new(std::sync::Mutex::new(Vec::<IntruderRow>::new()));
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opts = settings.send_options();
    let update_host = cfg_update_host.unwrap_or(settings.int_update_host);
    let keep_bodies = project.is_some();
    let workers = threads.min(total);
    let pool = match pool_options(&parsed, &settings, workers, settings.int_delay_ms) {
        Ok(p) => crate::pool::ResourcePool::new(p),
        Err(e) => return refuse(err, &e),
    };
    // a headless run is stopped by ending the process: the pool's waits never see a stop
    let never = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let baseline: std::sync::Arc<Option<crate::intruder::BaselineRef>> = if compare_baseline {
        let base_raw = plan.baseline_request();
        let (method, path, _, body) = crate::http::parse_raw_request(&base_raw);
        let mut headers = crate::intruder::dispatch_headers(&base_raw, update_host);
        let path = if path.starts_with('/') { path } else { format!("/{path}") };
        let full = format!("{origin}{path}");
        if let Some(s) = shared_session.as_ref() {
            let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
            if mgr.has_active_rule(crate::session::SessionTool::Intruder, &full) {
                mgr.prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers);
            }
        }
        let agent = crate::http::agent(false, &opts).ok();
        let r = pool.send(&never, || match &agent {
            Some(a) => crate::http::send_with_limit(a, &method, &full, &headers, &body, true, opts.max_body),
            None => crate::http::send(&method, &full, &headers, &body, false, true, &opts),
        });
        std::sync::Arc::new(r.error.is_none().then(|| crate::intruder::BaselineRef::from_response(&r.status, r.length, &r.body)))
    } else {
        std::sync::Arc::new(None)
    };
    let grep_match = std::sync::Arc::new(grep_match);
    let grep_extract = std::sync::Arc::new(grep_extract);
    let mut handles = Vec::new();
    for _ in 0..workers {
        let (plan, rows, next, origin, opts, pool, never, session, grep_match, grep_extract, baseline) = (
            plan.clone(),
            rows.clone(),
            next.clone(),
            origin.clone(),
            opts.clone(),
            pool.clone(),
            never.clone(),
            shared_session.clone(),
            grep_match.clone(),
            grep_extract.clone(),
            baseline.clone(),
        );
        handles.push(std::thread::spawn(move || {
            let agent = crate::http::agent(false, &opts).ok();
            loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= total {
                    break;
                }
                let (payload, raw) = plan.request(i);
                let (method, path, _, body) = crate::http::parse_raw_request(&raw);
                let mut headers = crate::intruder::dispatch_headers(&raw, update_host);
                let path = if path.starts_with('/') { path } else { format!("/{path}") };
                let full = format!("{origin}{path}");
                let (session_active, sent_gen) = session.as_ref().map_or((false, 0u64), |s| {
                    let mgr = s.lock().unwrap_or_else(|e| e.into_inner());
                    if mgr.has_active_rule(crate::session::SessionTool::Intruder, &full) {
                        (true, mgr.prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers))
                    } else {
                        (false, 0)
                    }
                });
                let mut r = pool.send(&never, || match &agent {
                    Some(a) => crate::http::send_with_limit(a, &method, &full, &headers, &body, true, opts.max_body),
                    None => crate::http::send(&method, &full, &headers, &body, false, true, &opts),
                });
                if session_active {
                    if let Some(sess) = session.as_ref() {
                        let should_retry = sess
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .on_response(crate::session::SessionTool::Intruder, &full, &r, sent_gen, &opts)
                            .unwrap_or(false);
                        if should_retry {
                            sess.lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .prepare_request(crate::session::SessionTool::Intruder, &full, &mut headers);
                            r = pool.send(&never, || match &agent {
                                Some(a) => crate::http::send_with_limit(a, &method, &full, &headers, &body, true, opts.max_body),
                                None => crate::http::send(&method, &full, &headers, &body, false, true, &opts),
                            });
                        }
                    }
                }
                let elapsed_ms = r.elapsed.as_millis();
                let resp_haystack = if grep_match.is_empty() && grep_extract.is_empty() {
                    String::new()
                } else {
                    r.raw_response()
                };
                let grep_matches: Vec<String> = grep_match
                    .iter()
                    .filter(|rule| rule.matches(&resp_haystack))
                    .map(|rule| rule.display_label().to_string())
                    .collect();
                let extracts: Vec<(String, String)> = grep_extract
                    .iter()
                    .map(|rule| (rule.display_name().to_string(), rule.extract(&resp_haystack)))
                    .collect();
                let differs_from_baseline = r.error.is_none()
                    && baseline.as_ref().as_ref().is_some_and(|b| b.differs_from(&r.status, r.length, &r.body));
                let req_kept = if keep_bodies {
                    if session_active {
                        crate::insertion::PreparedRequest { method: method.clone(), url: full.clone(), headers, body }.to_raw()
                    } else {
                        raw
                    }
                } else {
                    String::new()
                };
                if !keep_bodies {
                    r.body.clear();
                    r.headers.clear();
                }
                rows.lock().unwrap_or_else(|e| e.into_inner()).push(IntruderRow {
                    index: i + 1,
                    payload,
                    status: r.status.clone(),
                    status_code: crate::http::status_code(&r.status),
                    length: r.length,
                    elapsed_ms,
                    differs_from_baseline,
                    grep_matches,
                    extracts,
                    error: r.error.clone(),
                    method,
                    url: full,
                    request: req_kept,
                    result: r,
                });
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let mut rows = std::sync::Arc::try_unwrap(rows).map(|m| m.into_inner().unwrap_or_else(|e| e.into_inner())).unwrap_or_default();
    rows.sort_by_key(|r| r.index);

    let only_diff = parsed.has("--only-diff");
    let shown: Vec<&IntruderRow> = rows
        .iter()
        .filter(|r| keep.as_ref().map_or(true, |f| f.allows(r.status_code)))
        .filter(|r| !hide_len.contains(&r.length))
        .filter(|r| !only_diff || r.differs_from_baseline)
        .collect();

    if parsed.has("--json") {
        let items: Vec<serde_json::Value> = shown
            .iter()
            .map(|r| {
                let mut ex = serde_json::Map::new();
                for (k, v) in &r.extracts {
                    ex.insert(k.clone(), serde_json::Value::String(v.clone()));
                }
                serde_json::json!({
                    "index": r.index,
                    "payload": r.payload,
                    "status": r.status,
                    "status_code": r.status_code,
                    "length": r.length,
                    "elapsed_ms": r.elapsed_ms,
                    "differs_from_baseline": r.differs_from_baseline,
                    "grep_matches": r.grep_matches,
                    "extracts": ex,
                    "error": r.error,
                })
            })
            .collect();
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&serde_json::json!({ "results": items })).unwrap_or_else(|_| "{}".into()));
    } else {
        let has_extra = compare_baseline || !grep_match.is_empty() || !grep_extract.is_empty();
        for r in &shown {
            if has_extra {
                let diff = if r.differs_from_baseline { "DIFF" } else { "-" };
                let gm = r.grep_matches.join(",");
                let ex: Vec<String> = r.extracts.iter().map(|(k, v)| format!("{k}={v}")).collect();
                let _ = writeln!(out, "{}\t{}\t{}\t{}\t{} ms\t{}\t{}\t{}", r.index, r.payload, r.status, r.length, r.elapsed_ms, diff, gm, ex.join(" "));
            } else {
                let _ = writeln!(out, "{}\t{}\t{}\t{}\t{} ms", r.index, r.payload, r.status, r.length, r.elapsed_ms);
            }
        }
        let _ = writeln!(err, "{} of {} results shown.", shown.len(), rows.len());
    }

    if let Some((path, file)) = project.as_mut() {
        if let Some(sess) = shared_session.as_ref() {
            file.session = sess.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        let entries = rows
            .iter()
            .map(|r| entry_of("Intruder", &r.method, &r.url, r.request.clone(), &r.result, r.elapsed_ms as u64))
            .collect();
        append_history(file, entries);
        if let Err(e) = crate::project::write(file, path) {
            return refuse(err, &format!("Couldn't save {path}: {e}"));
        }
        let _ = writeln!(err, "Saved {path}.");
    }
    if !rows.is_empty() && rows.iter().all(|r| r.error.is_some()) {
        EXIT_FAILED
    } else {
        EXIT_OK
    }
}

const DISCOVER_USAGE: &str = "\
forgeproxy discover <base-url> (--wordlist <file> | --numbers <range> | --charset <chars>) [options]

Enumerate routes and directories under <base-url> with recursion and soft-404 baseline filtering.

Options:
  --wordlist <path>      One candidate segment per line, streamed from disk.
  --numbers <range>      Numeric range FROM:TO[:STEP[:PAD]].
  --charset <chars>      Character-set combinations of lengths --length.
  --length <min[:max]>   With --charset: lengths to generate (default 1).
  --prefix <text>        With --numbers or --charset: prefix every candidate.
  --ext <csv>            Comma-separated suffixes to try (default: none, e.g. \", .json, .txt\").
  --depth <n>            Maximum directory recursion depth (default 2).
  --max-requests <n>     Maximum requests to send (default 2000).
  --threads <n>          Concurrent worker threads (default 8).
  --delay-ms <n>         Minimum delay between requests across threads.
  --retries <n>          Retries after a network failure (default 2).
  --no-backoff           Disable automatic 429/503 pause backoff.
  --project <path>       Use site-map names and session rules from this .forge file.
  --json                 Print discovered routes as JSON.
  --config <dir>         Read settings.json from here.
";

fn sub_discover(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--wordlist", "--numbers", "--charset", "--length", "--prefix", "--ext", "--depth", "--max-requests", "--threads", "--delay-ms", "--retries", "--project", "--config"],
        &["--json", "--no-backoff", "--no-sitemap"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{DISCOVER_USAGE}");
        return EXIT_OK;
    }
    let Some(base_url) = parsed.positionals.first() else {
        let _ = writeln!(err, "discover needs a base URL (e.g. https://target.example/).");
        return EXIT_FAILED;
    };
    let source = match intruder_source(&parsed) {
        Ok(s) => s,
        Err(e) => return refuse(err, &e),
    };
    let extensions = parsed.value("--ext").map(crate::discovery::parse_extensions).unwrap_or_else(|| vec![String::new()]);
    let max_depth = match parsed.number("--depth", 2) {
        Ok(n) => n.min(6),
        Err(e) => return refuse(err, &e),
    };
    let max_requests = match parsed.number("--max-requests", 2_000) {
        Ok(n) => n.clamp(1, 50_000),
        Err(e) => return refuse(err, &e),
    };
    let threads = match parsed.number("--threads", 8) {
        Ok(n) => n.clamp(1, 32),
        Err(e) => return refuse(err, &e),
    };
    let settings = settings_of_config(&parsed, err);
    let pool_opts = match pool_options(&parsed, &settings, threads, settings.int_delay_ms) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    let project = match parsed.value("--project") {
        Some(path) => match open_or_new_project(path, "Discovery run") {
            Ok(f) => Some(f),
            Err(e) => return refuse(err, &e),
        },
        None => None,
    };
    let (scope, session, sitemap_names) = match &project {
        Some(f) => {
            let mut sm = crate::target::SiteMap::default();
            for e in &f.history {
                sm.insert_url(&e.url, e.id, &e.method, Some(&e.status));
            }
            let names = if parsed.has("--no-sitemap") { Vec::new() } else { crate::discovery::site_map_names(&sm) };
            (f.target_scope.clone(), Some(Arc::new(std::sync::Mutex::new(f.session.clone()))), names)
        }
        None => (crate::scope::TargetScope::default(), None, Vec::new()),
    };
    let cfg = crate::discovery::DiscoveryConfig {
        base_url: base_url.clone(),
        source,
        list: String::new(),
        include_site_map_names: !sitemap_names.is_empty(),
        extensions,
        max_depth,
        max_requests,
        concurrency: threads,
        delay_ms: pool_opts.delay_ms,
        respect_scope: false,
        scripts: settings.scripts.clone(),
    };
    let opts = settings.send_options();
    let hits = match crate::discovery::run_discovery(
        &cfg,
        sitemap_names,
        &scope,
        pool_opts,
        &opts,
        session,
        None,
        Arc::new(AtomicBool::new(false)),
        |_| {},
        |_, _, _| {},
    ) {
        Ok(h) => h,
        Err(e) => return refuse(err, &e),
    };
    if parsed.has("--json") {
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&serde_json::json!({ "hits": hits })).unwrap_or_else(|_| "{}".into()));
    } else {
        for h in &hits {
            let kind = if h.is_dir { "DIR" } else { "FILE" };
            let _ = writeln!(out, "{}\t{}\t{}\t{}", h.status, h.length, kind, h.url);
        }
        let _ = writeln!(err, "{} route(s) discovered.", hits.len());
    }
    EXIT_OK
}

/// One finished Intruder request, before filtering.
struct IntruderRow {
    index: usize,
    payload: String,
    status: String,
    status_code: Option<u16>,
    length: usize,
    elapsed_ms: u128,
    differs_from_baseline: bool,
    grep_matches: Vec<String>,
    extracts: Vec<(String, String)>,
    error: Option<String>,
    method: String,
    url: String,
    request: String,
    result: crate::http::SendResult,
}

/// Which status codes a `--match-status` list keeps: exact codes and `Nxx` classes.
struct StatusFilter {
    codes: std::collections::HashSet<u16>,
    classes: std::collections::HashSet<u16>,
}

impl StatusFilter {
    fn allows(&self, code: Option<u16>) -> bool {
        match code {
            Some(c) => self.codes.contains(&c) || self.classes.contains(&(c / 100)),
            // a request that never answered is kept only when nothing specific was asked for
            None => self.codes.is_empty() && self.classes.is_empty(),
        }
    }
}

fn parse_status_filter(csv: Option<&str>) -> Result<Option<StatusFilter>, String> {
    let Some(csv) = csv else { return Ok(None) };
    let mut codes = std::collections::HashSet::new();
    let mut classes = std::collections::HashSet::new();
    for token in csv.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let lower = token.to_ascii_lowercase();
        if let Some(digit) = lower.strip_suffix("xx") {
            match digit.parse::<u16>() {
                Ok(n) if (1..=5).contains(&n) => {
                    classes.insert(n);
                }
                _ => return Err(format!("--match-status: {token:?} is not a status class like 2xx.")),
            }
        } else {
            match token.parse::<u16>() {
                Ok(n) => {
                    codes.insert(n);
                }
                Err(_) => return Err(format!("--match-status: {token:?} is not a status code.")),
            }
        }
    }
    Ok(Some(StatusFilter { codes, classes }))
}

fn parse_len_filter(csv: Option<&str>) -> Result<std::collections::HashSet<usize>, String> {
    let mut set = std::collections::HashSet::new();
    if let Some(csv) = csv {
        for token in csv.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            match token.parse::<usize>() {
                Ok(n) => {
                    set.insert(n);
                }
                Err(_) => return Err(format!("--hide-length: {token:?} is not a length.")),
            }
        }
    }
    Ok(set)
}

// ---- proxy ---------------------------------------------------------------

const PROXY_USAGE: &str = "\
forgeproxy proxy --project <file> [options]

Run the intercepting proxy with no window, writing what it captures to a project.

Options:
  --project <path>       The .forge file the captured traffic is written to. Required.
  --bind <host>          The address to listen on (default from settings).
  --port <n>             The port to listen on (default from settings).
  --duration <secs>      Stop after this many seconds. Without it, runs until interrupted.

Ctrl+C or a termination request stops the listener, writes the project one last time and
exits 0. A snapshot is also written every couple of seconds in case the process is killed.
  --config <dir>         Read settings.json from here.
";

fn sub_proxy(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_proxy_until(argv, out, err, None)
}

/// A flag that turns true when the process is asked to stop (Ctrl+C, or a termination
/// request), set up once per process; later calls hand back the same flag. When the handler
/// cannot be set up, the flag still works for `--duration` and the process can be ended as before.
fn interrupt_flag(err: &mut dyn Write) -> Arc<AtomicBool> {
    static FLAG: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();
    let mut failure = None;
    let flag = FLAG.get_or_init(|| {
        let flag = Arc::new(AtomicBool::new(false));
        let raised = flag.clone();
        match ctrlc::set_handler(move || raised.store(true, Ordering::SeqCst)) {
            // something else in the process already listens for it; carry on without ours
            Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
            Err(e) => failure = Some(e.to_string()),
        }
        flag
    });
    if let Some(e) = failure {
        let _ = writeln!(err, "Couldn't listen for Ctrl+C ({e}); ending the process still keeps the last snapshot.");
    }
    flag.clone()
}

/// How long a stopping proxy waits for connections it already accepted to finish.
const PROXY_DRAIN: std::time::Duration = std::time::Duration::from_secs(3);
/// How often the headless proxy checks whether it should stop.
const PROXY_WAKE: std::time::Duration = std::time::Duration::from_millis(50);
/// How often the headless proxy writes a snapshot of the capture while it runs.
const PROXY_SNAPSHOT: std::time::Duration = std::time::Duration::from_secs(2);

/// The `proxy` subcommand, stopping when `shutdown` turns true or `--duration` runs out,
/// whichever comes first. Either way the listener is closed, open connections get a moment to
/// finish, and the project is written one last time. With `shutdown` left `None`, the
/// process-wide Ctrl+C flag is set up just before listening; tests pass a flag of their own.
fn sub_proxy_until(
    argv: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    shutdown: Option<Arc<AtomicBool>>,
) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--project", "--bind", "--port", "--duration", "--config"],
        &[],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{PROXY_USAGE}");
        return EXIT_OK;
    }
    let Some(project_path) = parsed.value("--project").map(str::to_string) else {
        let _ = writeln!(err, "proxy needs --project <file>: where the captured traffic is written.");
        return EXIT_FAILED;
    };
    let settings = settings_of_config(&parsed, err);
    let host = parsed.value("--bind").map(str::trim).filter(|h| !h.is_empty()).unwrap_or(settings.proxy_host.trim());
    let port = match parsed.value("--port") {
        None => settings.proxy_port.trim().to_string(),
        Some(v) => match v.trim().parse::<u16>().ok().filter(|p| *p > 0) {
            Some(p) => p.to_string(),
            None => return refuse(err, &format!("--port wants a number from 1 to 65535, not {v:?}.")),
        },
    };
    let duration = match parsed.value("--duration") {
        None => None,
        Some(v) => match v.trim().parse::<u64>() {
            Ok(s) => Some(std::time::Duration::from_secs(s)),
            Err(_) => return refuse(err, &format!("--duration wants a number of seconds, not {v:?}.")),
        },
    };

    // the project may already exist; preserve its existing traffic, rules, scope, TLS passthrough and overrides
    let mut file = match open_or_new_project(&project_path, "Proxy capture") {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };
    // the capture is recorded straight into the project file, so it is on disk as it arrives:
    // a project that is not there yet, or is still in the old JSON format, is written out as a
    // database first (with any traffic it held)
    if !crate::store::is_database(Path::new(&project_path)) {
        if let Err(e) = crate::project::write(&file, &project_path) {
            return refuse(err, &e);
        }
    }
    file.history.clear();
    let history = match crate::store::Store::at(Path::new(&project_path)) {
        Ok(s) => s,
        Err(e) => return refuse(err, &e),
    };
    let existing_history_len = history.len();
    let next_hist_id = file.next_entry_id.max(history.rows().iter().map(|e| e.id).max().unwrap_or(0));
    let next_ws_id = file.websocket_messages.iter().map(|m| m.id).max().unwrap_or(0);
    let next_id = std::sync::Arc::new(std::sync::Mutex::new(next_hist_id));
    let rules = if file.match_replace.is_empty() { crate::rewrite::defaults() } else { file.match_replace.clone() };
    // External command rules run only programs registered in this machine's settings
    let rules = crate::rewrite::resolve(&rules, &settings.external_tools);
    let tls = load_ca_cache(&config_dir_of(&parsed));
    // the captured WebSocket messages go into the project beside the requests
    let ws_messages: crate::websocket::MessageLog = std::sync::Arc::new(std::sync::Mutex::new(
        file.websocket_messages.clone(),
    ));
    let mut effective = settings.clone();
    if let Some(v) = file.overrides.http_timeout_secs { effective.http_timeout_secs = v.clamp(1, 120); }
    if let Some(v) = file.overrides.proxy_read_timeout_secs { effective.proxy_read_timeout_secs = v.clamp(5, 3600); }
    if let Some(v) = &file.overrides.upstream_proxy { effective.upstream_proxy = v.clone(); }
    if let Some(v) = &file.overrides.platform_auth { effective.platform_auth = v.clone(); }
    if let Some(v) = &file.overrides.client_certs { effective.client_certs = v.clone(); }
    if let Some(v) = file.overrides.verify_upstream_tls { effective.protocol.verify_upstream_tls = v; }
    let shared = crate::proxy::Shared::headless(history.clone(), next_id.clone(), rules, &effective.headless_proxy_config(), tls, ws_messages.clone());
    *shared.ws_next_id.lock().unwrap_or_else(|e| e.into_inner()) = next_ws_id;
    *shared.scope.lock().unwrap_or_else(|e| e.into_inner()) = file.scope();
    *shared.tls_passthrough.lock().unwrap_or_else(|e| e.into_inner()) = file.tls_passthrough.clone();
    if !crate::proxy::is_loopback_interface(host) {
        let _ = writeln!(err, "Warning: {}", crate::proxy::exposed_listener_warning(host));
    }
    let port_num: u16 = port.parse().unwrap_or(crate::rules::PROXY_PORT);
    let addr = crate::upstream::authority(host, port_num);
    let shutdown = match shutdown {
        Some(flag) => flag,
        None => interrupt_flag(err),
    };
    let listener = match crate::proxy::listen(shared, addr.clone()) {
        Ok(l) => l,
        Err(e) => return refuse(err, &e),
    };
    match &duration {
        Some(d) => {
            let _ = writeln!(err, "Listening on {addr} for {} s. Point a browser's proxy at it.", d.as_secs());
        }
        None => {
            let _ = writeln!(err, "Listening on {addr}. Press Ctrl+C to stop; progress is saved as it arrives.");
        }
    }

    // the requests are in the file already; this saves the WebSocket messages and the rest
    let flush = |file: &mut crate::project::ProjectFile| -> Result<usize, String> {
        let added = history.len().saturating_sub(existing_history_len);
        file.websocket_messages = ws_messages.lock().unwrap_or_else(|e| e.into_inner()).clone();
        file.next_entry_id = *next_id.lock().unwrap_or_else(|e| e.into_inner());
        crate::project::save_into(file, &history, &project_path).map(|()| added)
    };

    let started = std::time::Instant::now();
    let mut last_flush = started;
    let interrupted = loop {
        if shutdown.load(Ordering::SeqCst) {
            break true;
        }
        if duration.map_or(false, |d| started.elapsed() >= d) {
            break false;
        }
        // a snapshot every couple of seconds, so a process that is killed outright loses little
        if last_flush.elapsed() >= PROXY_SNAPSHOT {
            if let Err(e) = flush(&mut file) {
                let _ = writeln!(err, "Couldn't write a snapshot of {project_path}: {e}");
            }
            last_flush = std::time::Instant::now();
        }
        std::thread::sleep(PROXY_WAKE);
    };
    if interrupted {
        let _ = writeln!(err, "Stopping: closing the listener and saving the capture.");
    }
    // no new connections from here; the ones already open get a moment to record what they carry
    let still_open = listener.shutdown(PROXY_DRAIN);
    if still_open > 0 {
        let _ = writeln!(err, "{still_open} connection(s) still open after {} s; saving without them.", PROXY_DRAIN.as_secs());
    }
    match flush(&mut file) {
        Ok(n) => {
            let _ = writeln!(
                err,
                "Captured {n} {}{}; wrote {project_path} after {:.1} s.",
                if n == 1 { "request" } else { "requests" },
                match ws_messages.lock().unwrap_or_else(|e| e.into_inner()).len() {
                    0 => String::new(),
                    1 => " and 1 WebSocket message".to_string(),
                    m => format!(" and {m} WebSocket messages"),
                },
                started.elapsed().as_secs_f64()
            );
            EXIT_OK
        }
        Err(e) => refuse(err, &format!("Couldn't save {project_path}: {e}")),
    }
}

/// The root CA's per-host certificate cache, when a CA is set up, so the headless proxy can
/// open intercepted HTTPS. `None` when none is set up, which leaves HTTPS tunnelled unopened.
fn load_ca_cache(dir: &Path) -> Option<std::sync::Arc<crate::ca::TlsConfigCache>> {
    let ca = crate::ca::CertificateAuthority::load_saved(dir).ok()??;
    Some(std::sync::Arc::new(crate::ca::TlsConfigCache::new(std::sync::Arc::new(ca))))
}

// ---- sequence ------------------------------------------------------------

const SEQUENCE_USAGE: &str = "\
forgeproxy sequence (--file <tokens> | --url <url> --extract <what> --count <n>) [options]

Measure the randomness of a set of tokens.

Options:
  --file <path>          A file of tokens, one per line.
  --url <url>            Collect tokens by requesting this address repeatedly.
  --extract <what>       Where the token is in each response: a header name, or a regular
                         expression with one capture group.
  --count <n>            How many tokens to collect from --url.
  --json                 Print the analysis as JSON instead of a summary.
  --config <dir>         Read settings.json from here.
";

fn sub_sequence(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(
        argv,
        &["--file", "--url", "--extract", "--count", "--config"],
        &["--json"],
        &[],
    ) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{SEQUENCE_USAGE}");
        return EXIT_OK;
    }
    let tokens: Vec<String> = if let Some(path) = parsed.value("--file") {
        match read_text_file(path, "tokens") {
            Ok(t) => crate::sequencer::tokens_from_text(&t),
            Err(e) => return refuse(err, &e),
        }
    } else if let Some(url) = parsed.value("--url") {
        let Some(extract) = parsed.value("--extract") else {
            let _ = writeln!(err, "sequence --url needs --extract <header-or-regex> to find the token.");
            return EXIT_FAILED;
        };
        let count = match parsed.number("--count", 0) {
            Ok(0) => {
                let _ = writeln!(err, "sequence --url needs --count <n>: how many tokens to collect.");
                return EXIT_FAILED;
            }
            Ok(n) => n,
            Err(e) => return refuse(err, &e),
        };
        match collect_tokens(url, extract, count, &settings_of_config(&parsed, err), err) {
            Ok(t) => t,
            Err(e) => return refuse(err, &e),
        }
    } else {
        let _ = writeln!(err, "sequence needs either --file <tokens> or --url with --extract and --count.");
        return EXIT_FAILED;
    };

    let Some(analysis) = crate::sequencer::analyze_tokens(&tokens) else {
        let _ = writeln!(err, "No tokens to analyse ({} collected).", tokens.len());
        return EXIT_FAILED;
    };
    if parsed.has("--json") {
        let effective: f64 = analysis.per_char_entropy.iter().sum();
        let env = serde_json::json!({
            "sample_count": analysis.sample_count,
            "min_len": analysis.min_len,
            "max_len": analysis.max_len,
            "entropy_bits_per_char": analysis.overall_entropy,
            "max_possible_bits_per_char": analysis.max_possible_entropy,
            "effective_entropy_bits": effective,
            "fips_monobit_passed": analysis.fips_monobit_passed,
            "fips_applicable": analysis.fips_applicable,
            "detected_format": format!("{:?}", analysis.detected_format),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = write!(out, "{}", crate::sequencer::analyse(&tokens));
    }
    EXIT_OK
}

/// Collect `count` tokens from `url`, pulling one out of each response by `extract` -- a header
/// name, or a regular expression (anything with a capture group) read against the whole
/// response.
fn collect_tokens(
    url: &str,
    extract: &str,
    count: usize,
    settings: &crate::settings::UserSettings,
    err: &mut dyn Write,
) -> Result<Vec<String>, String> {
    let location = if extract.contains('(') {
        crate::sequencer::TokenLocation::Regex(extract.to_string())
    } else {
        crate::sequencer::TokenLocation::Header(extract.to_string())
    };
    let opts = settings.send_options();
    let mut tokens = Vec::new();
    for n in 0..count {
        let r = crate::http::send("GET", url, &[], "", false, true, &opts);
        if let Some(tok) = crate::sequencer::extract_token(&location, &r.raw_response()) {
            tokens.push(tok);
        }
        if (n + 1) % 25 == 0 || n + 1 == count {
            let _ = writeln!(err, "  collected {} of {count}...", tokens.len());
        }
    }
    if tokens.is_empty() {
        return Err(format!("No token matched {extract:?} in any of the {count} responses."));
    }
    Ok(tokens)
}

// ---- decode --------------------------------------------------------------

const DECODE_USAGE: &str = "\
forgeproxy decode <transforms> [options]

Run text through a comma-separated chain of transforms, left to right.

Transforms:
  Codecs (<name>-encode / <name>-decode):
    url, html, base64, base64url, base32, ascii-hex, hex, octal, binary,
    unicode, js, css, quoted-printable, gzip, deflate, zlib, brotli
  Hashes (<name>):
    md5, sha1, sha224, sha256, sha384, sha512,
    sha3-224, sha3-256, sha3-384, sha3-512
  HMAC (hmac-<hash>, requires --key or --key-hex):
    hmac-md5, hmac-sha1, hmac-sha256, hmac-sha3-256, ...
  JWT:
    jwt-decode

For example:
  url-decode,base64-decode,jwt-decode
  gzip-encode,base64-encode,url-encode
  base64-decode,hmac-sha256 --key secret

Options:
  --input <text>         The text to transform. Without --input or --file, reads stdin.
  --file <path>          Read the input from this file instead.
  --key <text>           Secret key for hmac-<hash> transforms.
  --key-hex <hex>        Secret key as hexadecimal bytes for hmac-<hash> transforms.
  --json                 Wrap the result in a JSON envelope.
";

fn sub_decode(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match SubArgs::parse(argv, &["--input", "--file", "--key", "--key-hex"], &["--json"], &[]) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{DECODE_USAGE}");
        return EXIT_OK;
    }
    let Some(chain) = parsed.positionals.first() else {
        let _ = writeln!(err, "decode needs a transform chain: forgeproxy decode url-decode,base64-decode.");
        return EXIT_FAILED;
    };
    let transforms = match parse_transforms(chain) {
        Ok(t) => t,
        Err(e) => return refuse(err, &e),
    };
    let key: Option<Vec<u8>> = match (parsed.value("--key"), parsed.value("--key-hex")) {
        (Some(_), Some(_)) => return refuse(err, "pass either --key or --key-hex, not both."),
        (Some(k), None) => Some(k.as_bytes().to_vec()),
        (None, Some(hex)) => match crate::decoder_ops::decode(crate::decoder_ops::Codec::AsciiHex, hex.as_bytes()) {
            Some(bytes) => Some(bytes),
            None => return refuse(err, "--key-hex must be even-length hexadecimal."),
        },
        (None, None) => None,
    };
    let input: Vec<u8> = if let Some(text) = parsed.value("--input") {
        text.as_bytes().to_vec()
    } else if let Some(path) = parsed.value("--file") {
        match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => return refuse(err, &format!("Couldn't read {path}: {e}")),
        }
    } else {
        let mut buf = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf) {
            return refuse(err, &format!("Couldn't read the input: {e}"));
        }
        buf
    };

    let data = match run_chain(&transforms, input, key.as_deref()) {
        Ok(d) => d,
        Err(e) => return refuse(err, &e),
    };

    if parsed.has("--json") {
        let env = serde_json::json!({
            "transforms": transforms.iter().map(|t| t.name()).collect::<Vec<_>>(),
            "output": String::from_utf8_lossy(&data),
            "output_base64": crate::codec::base64_encode(&data, false, true),
        });
        let _ = writeln!(out, "{}", serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into()));
    } else {
        let _ = out.write_all(&data);
    }
    EXIT_OK
}

/// One step of a decode chain.
#[derive(Clone, Copy)]
enum Transform {
    /// A codec, run forwards (encode) or backwards (decode).
    Codec(crate::decoder_ops::Codec, bool),
    /// A cryptographic digest formatted as lowercase hex.
    Hash(crate::decoder_ops::Hash),
    /// An RFC 2104 HMAC formatted as lowercase hex.
    Hmac(crate::decoder_ops::Hash),
    /// A JWT read into its header and payload JSON.
    JwtDecode,
}

impl Transform {
    fn name(self) -> String {
        match self {
            Transform::Codec(c, encode) => format!("{}-{}", codec_slug(c), if encode { "encode" } else { "decode" }),
            Transform::Hash(h) => hash_slug(h).to_string(),
            Transform::Hmac(h) => format!("hmac-{}", hash_slug(h)),
            Transform::JwtDecode => "jwt-decode".to_string(),
        }
    }
}

/// The command-line slug for a codec: its label, lowered, with the spaces gone.
fn codec_slug(c: crate::decoder_ops::Codec) -> &'static str {
    use crate::decoder_ops::Codec;
    match c {
        Codec::Url => "url",
        Codec::Html => "html",
        Codec::Base64 => "base64",
        Codec::Base64Url => "base64url",
        Codec::Base32 => "base32",
        Codec::AsciiHex => "ascii-hex",
        Codec::Hex => "hex",
        Codec::Octal => "octal",
        Codec::Binary => "binary",
        Codec::Unicode => "unicode",
        Codec::Js => "js",
        Codec::Css => "css",
        Codec::QuotedPrintable => "quoted-printable",
        Codec::Gzip => "gzip",
        Codec::Deflate => "deflate",
        Codec::Zlib => "zlib",
        Codec::Brotli => "brotli",
    }
}

fn codec_of_slug(slug: &str) -> Option<crate::decoder_ops::Codec> {
    use crate::decoder_ops::Codec;
    match slug {
        "javascript" => Some(Codec::Js),
        "qp" => Some(Codec::QuotedPrintable),
        "raw-deflate" => Some(Codec::Deflate),
        "br" => Some(Codec::Brotli),
        _ => Codec::ALL.into_iter().find(|c| codec_slug(*c) == slug),
    }
}

fn hash_slug(h: crate::decoder_ops::Hash) -> &'static str {
    use crate::decoder_ops::Hash;
    match h {
        Hash::Md5 => "md5",
        Hash::Sha1 => "sha1",
        Hash::Sha224 => "sha224",
        Hash::Sha256 => "sha256",
        Hash::Sha384 => "sha384",
        Hash::Sha512 => "sha512",
        Hash::Sha3_224 => "sha3-224",
        Hash::Sha3_256 => "sha3-256",
        Hash::Sha3_384 => "sha3-384",
        Hash::Sha3_512 => "sha3-512",
    }
}

fn hash_of_slug(slug: &str) -> Option<crate::decoder_ops::Hash> {
    crate::decoder_ops::Hash::ALL.into_iter().find(|h| hash_slug(*h) == slug)
}

/// Read a comma-separated chain into transforms, naming the first one that is not a transform.
fn parse_transforms(chain: &str) -> Result<Vec<Transform>, String> {
    let mut out = Vec::new();
    for raw in chain.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(transform_of(raw).ok_or_else(|| {
            format!(
                "{raw:?} is not a transform. Each is a <codec>-encode or <codec>-decode, a hash, hmac-<hash>, or jwt-decode."
            )
        })?);
    }
    if out.is_empty() {
        return Err("the transform chain is empty.".to_string());
    }
    Ok(out)
}

/// Run `input` through a chain of transforms, naming the step that could not be done.
fn run_chain(transforms: &[Transform], input: Vec<u8>, key: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut data = input;
    for (n, t) in transforms.iter().enumerate() {
        data = apply_transform(*t, &data, key).map_err(|e| format!("step {} ({}): {e}", n + 1, t.name()))?;
    }
    Ok(data)
}

fn transform_of(name: &str) -> Option<Transform> {
    let lowered = name.to_ascii_lowercase();
    let name = lowered.as_str();
    if name == "jwt-decode" {
        return Some(Transform::JwtDecode);
    }
    if let Some(rest) = name.strip_prefix("hmac-") {
        return hash_of_slug(rest).map(Transform::Hmac);
    }
    if let Some(h) = hash_of_slug(name.strip_suffix("-hash").unwrap_or(name)) {
        return Some(Transform::Hash(h));
    }
    let (slug, encode) = if let Some(s) = name.strip_suffix("-encode") {
        (s, true)
    } else {
        (name.strip_suffix("-decode")?, false)
    };
    let codec = codec_of_slug(slug)?;
    Some(Transform::Codec(codec, encode))
}

fn apply_transform(t: Transform, data: &[u8], key: Option<&[u8]>) -> Result<Vec<u8>, String> {
    match t {
        Transform::Codec(c, true) => Ok(crate::decoder_ops::encode(c, data)),
        Transform::Codec(c, false) => {
            crate::decoder_ops::decode(c, data).ok_or_else(|| format!("the input is not valid {}", c.label()))
        }
        Transform::Hash(h) => Ok(crate::decoder_ops::hash(h, data)),
        Transform::Hmac(h) => {
            let k = key.ok_or_else(|| "requires a key (pass --key <text> or --key-hex <hex>)".to_string())?;
            Ok(crate::decoder_ops::hmac(h, k, data))
        }
        Transform::JwtDecode => {
            let token = String::from_utf8_lossy(data);
            let parts = crate::codec::parse_jwt_detailed(&token)?;
            let value = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap_or(serde_json::Value::Null);
            let combined = serde_json::json!({ "header": value(&parts.header_json), "payload": value(&parts.payload_json) });
            Ok(serde_json::to_string_pretty(&combined).unwrap_or_default().into_bytes())
        }
    }
}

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
