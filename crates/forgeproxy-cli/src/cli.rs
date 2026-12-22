//! The command line: the flags, the usage text, and everything the app can be asked to do
//! without opening a window.

use crate::tooling::ExternalTool;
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
  tool       List, run, import, or export external tools.
  docs       Open the bundled offline user manual in the default browser.

With no subcommand, the flags below open the desktop app:

Opening:
  <project.forge>        Open this project (the same as --project).
  --project <path>       Open this project at startup.
  --config <dir>         Read and write settings.json in this folder instead of the usual
                         one. For an isolated run on a build agent or in a container.
  --bind <host>          Listen for proxy traffic on this address instead of the saved one.
  --port <1-65535>       Listen on this port instead of the saved one.
  --target <url>         Pre-fill the Automation tab's target bar on startup.

Other:
  --tab <name>           Open on this tab.
  --light                Open in the light theme.
  --query <expr>         Filter traffic in --project using the query language and exit.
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
    pub target: Option<String>,
    pub query: Option<String>,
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
            "--target" => {
                o.target = Some(value("an address")?);
                step = with_value;
            }
            "--query" => {
                o.query = Some(value("a query expression")?);
                step = with_value;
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
    if let Some(query_str) = opts.query.as_deref() {
        return Some(run_query(opts, query_str, out, err));
    }
    None
}

fn run_query(opts: &Options, query_str: &str, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(project_path) = opts.project.as_deref() else {
        return refuse(err, "--query needs --project <path.forge>.");
    };
    let path = Path::new(project_path);
    if !path.exists() {
        return refuse(err, &format!("Couldn't find project {project_path}."));
    }
    let settings = match crate::settings::UserSettings::load(&opts.config_dir()) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            crate::settings::UserSettings::default()
        }
    };
    let file = match crate::project::read(project_path) {
        Ok(f) => f,
        Err(e) => return refuse(err, &e),
    };
    let compiled = match forgeproxy_store::query::CompiledQuery::compile(
        query_str,
        &file.filter_presets,
        &settings.filter_presets,
    ) {
        Ok(q) => q,
        Err(e) => return refuse(err, &e.message),
    };
    let store = match crate::store::Store::at(path) {
        Ok(s) => s,
        Err(e) => return refuse(err, &e),
    };
    let ids: std::collections::HashSet<usize> = store.query_entries(&compiled).into_iter().collect();
    for row in store.rows().iter() {
        if ids.contains(&row.id) {
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                row.id,
                row.method,
                row.status,
                row.host,
                row.path,
                row.tool,
                row.length,
                row.elapsed_ms,
            );
        }
    }
    EXIT_OK
}

// ======================================================================
// Subcommands: the core engines, each runnable with no window.
//
// A subcommand is the first argument when it names one of the engines below; everything after
// it is that engine's own flags. With no subcommand the flat flags above open the desktop app.
// ======================================================================

/// The subcommand names this build knows.
pub const SUBCOMMANDS: [&str; 9] = [
    "scan", "intruder", "repeat", "proxy", "sequence", "decode", "discover", "tool", "docs",
];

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
        "tool" => sub_tool(rest, out, err),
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

/// Read a raw request file as exact bytes without altering binary bodies or `\r\n` framing.
fn read_request_bytes(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("Couldn't read the request from {path}: {e}"))
}

/// Read a raw request template as UTF-8, normalizing `\r\n` to `\n` ONLY in the request head
/// so multipart or structured bodies keep their exact line endings intact.
fn read_request_file(path: &str) -> Result<String, String> {
    let raw = read_text_file(path, "request")?;
    let Some((split_idx, sep)) = crate::http::find_head_body_sep(raw.as_bytes()) else {
        return Ok(raw.replace("\r\n", "\n"));
    };
    let head = raw[..split_idx].replace("\r\n", "\n");
    let body = &raw[split_idx + sep.len()..];
    Ok(format!("{head}\n\n{body}"))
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

/// Streaming SQLite-backed project session for headless CLI commands (`repeat`, `intruder`,
/// `discover`, `sequence`). Entries and Intruder results stream directly into SQLite on disk
/// instead of buffering full HTTP bodies in RAM.
struct ProjectSession {
    path: String,
    file: crate::project::ProjectFile,
    store: crate::store::Store,
    next_id: Arc<std::sync::Mutex<usize>>,
}

impl ProjectSession {
    fn open(path: &str, fresh_name: &str) -> Result<Self, String> {
        let mut file = open_or_new_project(path, fresh_name)?;
        if !crate::store::is_database(Path::new(path)) {
            crate::project::write(&file, path)?;
        }
        file.history.clear();
        let store = crate::store::Store::at(Path::new(path))?;
        let max_row_id = store.rows().iter().map(|e| e.id).max().unwrap_or(0);
        let next_hist_id = file.next_entry_id.max(max_row_id);
        let next_id = Arc::new(std::sync::Mutex::new(next_hist_id));
        Ok(Self {
            path: path.to_string(),
            file,
            store,
            next_id,
        })
    }

    fn recorder(&self, limit: usize) -> crate::store::Recorder {
        crate::store::Recorder::for_store(
            self.store.clone(),
            self.next_id.clone(),
            limit.clamp(*crate::rules::ENTRY_LIMIT_RANGE.start(), *crate::rules::ENTRY_LIMIT_RANGE.end()),
        )
    }

    fn site_map(&self) -> crate::target::SiteMap {
        let confirmed_ids = crate::target::confirmed_finding_entry_ids(
            self.file
                .imported_findings
                .iter()
                .chain(self.file.tasks.iter().flat_map(|t| t.findings.iter())),
        );
        crate::target::SiteMap::rebuild_from_store(&self.store, &confirmed_ids)
    }

    fn save(&mut self) -> Result<(), String> {
        self.store.flush();
        self.file.next_entry_id = *self.next_id.lock().unwrap_or_else(|e| e.into_inner());
        crate::project::save_into(&self.file, &self.store, &self.path)
    }
}

/// A project to keep a run's traffic in: the one at `path` when it is there, else a new one.
fn open_or_new_project(path: &str, name: &str) -> Result<crate::project::ProjectFile, String> {
    if Path::new(path).exists() {
        crate::project::read(path)
    } else {
        Ok(crate::project::ProjectFile::fresh(name))
    }
}

mod decode_cmd;
mod docs_cmd;
mod intruder_cmd;
mod proxy_cmd;
mod repeat_cmd;
mod scan_cmd;
mod sequence_cmd;
mod tool_cmd;

use decode_cmd::sub_decode;
#[cfg(test)]
use decode_cmd::{parse_transforms, run_chain};
pub use docs_cmd::sub_docs;
#[cfg(test)]
use docs_cmd::sub_docs_with;
use intruder_cmd::{sub_discover, sub_intruder};
#[cfg(test)]
use intruder_cmd::{sub_discover_until, sub_intruder_until};
use proxy_cmd::{interrupt_flag, sub_proxy};
#[cfg(test)]
use proxy_cmd::sub_proxy_until;
use repeat_cmd::sub_repeat;
#[cfg(test)]
use repeat_cmd::sub_repeat_until;
use scan_cmd::{pool_options, sub_scan};
#[cfg(test)]
use scan_cmd::parse_cli_proxy;
use sequence_cmd::sub_sequence;
#[cfg(test)]
use sequence_cmd::sub_sequence_until;
use tool_cmd::sub_tool;
#[cfg(test)]
use tool_cmd::sub_tool_run_until;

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
