//! External tools: the program registry, the record of what has been run,
//! and the findings a program reports.
//!
//! Nothing here goes through a shell. An argument template is split into separate arguments
//! first, and a placeholder is then replaced *inside* one of them, so a URL carrying `;`,
//! backticks or `$(...)` stays one argument and is handed to the program as text. There is no
//! interpreter between this and the program to interpret it.
//!
//! A program runs on a thread of its own. Its output is read as it arrives and appended to
//! the run record the Automation tab is drawing, so the console fills while the program is
//! still working; the record is bounded, and so is what is kept of each stream, because a
//! session must not grow without limit on the strength of one talkative program.

use crate::findings::{Confidence, Finding, Severity};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub use crate::tokenize::{ExternalTool, TIMEOUT_RANGE, TokenizeError, ToolStdinMode, tokenize, tokenize_strict};

/// Every placeholder an argument template may carry, with what each one stands for.
///
/// Shown in the Automation tab's reference, and held by a test to matching what [`fill`] replaces.
pub const PLACEHOLDERS: [(&str, &str); 5] = [
    ("{url}", "the whole address"),
    ("{host}", "host name, with the port when there is one"),
    ("{path}", "path and query"),
    ("{req_file}", "a temporary file holding the raw request"),
    ("{res_file}", "a temporary file holding the raw response"),
];

/// What one message is, for filling a template in.
#[derive(Clone, Debug, Default)]
pub struct ToolContext {
    pub url: String,
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub method: String,
    pub path: String,
    pub request: String,
    pub response: String,
}

/// What one message is, for filling a program's argument template in.
pub fn tool_context(url: &str, request: &str, response: &str) -> ToolContext {
    let (scheme, host, path) = crate::http::url_parts(url);
    let port = crate::http::HttpTarget::parse_or_infer(url, request.as_bytes(), None)
        .port
        .to_string();
    let path = if path.is_empty() { "/".to_string() } else { path };
    ToolContext {
        url: url.to_string(),
        scheme,
        host,
        port,
        method: crate::http::request_method(request).unwrap_or_else(|| "GET".to_string()),
        path,
        request: request.to_string(),
        response: response.to_string(),
    }
}

/// Fill all placeholders in a single left-to-right pass so substituted values (such as a URL
/// containing `{req_file}` or `{path}`) are never re-expanded by later passes.
fn fill_one(
    arg: &str,
    ctx: &ToolContext,
    req_file: Option<&str>,
    res_file: Option<&str>,
) -> String {
    if !arg.contains('{') {
        return arg.to_string();
    }
    let static_tokens = [
        ("{url}", ctx.url.as_str()),
        ("{host}", ctx.host.as_str()),
        ("{path}", ctx.path.as_str()),
        ("{req_file}", req_file.unwrap_or("")),
        ("{res_file}", res_file.unwrap_or("")),
    ];
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some((tok, val)) = static_tokens.iter().find(|(t, _)| rest.starts_with(*t)) {
            let after = &rest[tok.len()..];
            // Avoid double slashes like `https://example.com//FUZZ` when `{url}` ends with `/`
            // and the template immediately follows it with `/`.
            if *tok == "{url}" && after.starts_with('/') && val.ends_with('/') {
                out.push_str(val.strip_suffix('/').unwrap_or(val));
            } else {
                out.push_str(val);
            }
            rest = after;
            continue;
        }
        out.push('{');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

/// Fill the placeholders in each argument, leaving the arguments themselves as they were.
///
/// Substitution is per argument, never across them: whatever a placeholder stands for becomes
/// part of one argument however many spaces or metacharacters it contains.
pub fn fill(
    args: &[String],
    ctx: &ToolContext,
    req_file: Option<&str>,
    res_file: Option<&str>,
) -> Vec<String> {
    args.iter()
        .map(|arg| fill_one(arg, ctx, req_file, res_file))
        .collect()
}

/// Does this template ask for the request or the response as a file?
pub fn wants_files(args: &str) -> (bool, bool) {
    (args.contains("{req_file}"), args.contains("{res_file}"))
}

/// The head and body of a raw message, split at the earliest blank line between them.
fn split_message(raw: &str) -> (&str, &str) {
    crate::http::split_head_body(raw)
}

/// The header lines of a message, as name and value pairs. The first line is the request or
/// status line and is not a header, so it is left out.
fn headers_of(raw: &str) -> Vec<(String, String)> {
    let (head, _) = split_message(raw);
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// The JSON a tool is given on its standard input in [`ToolStdinMode::JsonEnvelope`].
///
/// A body that is text is given as text. One that is not is given as base64 with a flag
/// saying so, because a JSON string cannot hold arbitrary bytes.
pub fn json_envelope(ctx: &ToolContext) -> String {
    let part = |raw: &str| {
        let (_, body) = split_message(raw);
        let headers: Vec<serde_json::Value> = headers_of(raw)
            .into_iter()
            .map(|(k, v)| serde_json::json!([k, v]))
            .collect();
        // the body is already a Rust string, so it is text by construction; the flag is here
        // for a tool to rely on rather than having to guess
        serde_json::json!({ "headers": headers, "body": body, "body_base64": false })
    };
    let envelope = serde_json::json!({
        "method": ctx.method,
        "url": ctx.url,
        "scheme": ctx.scheme,
        "host": ctx.host,
        "port": ctx.port,
        "path": ctx.path,
        "request": part(&ctx.request),
        "response": part(&ctx.response),
    });
    serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".to_string())
}

/// What goes on the tool's standard input, if anything.
fn stdin_bytes(tool: &ExternalTool, ctx: &ToolContext) -> Option<Vec<u8>> {
    match tool.stdin_mode {
        ToolStdinMode::None => None,
        ToolStdinMode::RawRequest => Some(ctx.request.clone().into_bytes()),
        ToolStdinMode::RawResponse => Some(ctx.response.clone().into_bytes()),
        ToolStdinMode::JsonEnvelope => Some(json_envelope(ctx).into_bytes()),
    }
}

/// A file only its owner can read, inside ForgeProxy's per-user private data directory rather
/// than a shared `/tmp` path, holding `contents`.
fn temp_file(tag: &str, contents: &str) -> std::io::Result<std::path::PathBuf> {
    let dir = crate::paths::data_dir().join("tmp");
    crate::paths::create_private_dir(&dir)?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    let path = dir.join(format!("{tag}-{pid}-{stamp}-{}", unique_tag()));
    crate::paths::write_private(&path, contents.as_bytes())?;
    Ok(path)
}

/// Remove orphaned Automation temp files older than 24 hours left behind by an interrupted run.
pub fn sweep_stale_temp_files() -> usize {
    let dir = crate::paths::data_dir().join("tmp");
    sweep_stale_temp_files_in(&dir, std::time::Duration::from_secs(24 * 60 * 60))
}

/// Testable implementation of [`sweep_stale_temp_files`].
pub fn sweep_stale_temp_files_in(dir: &std::path::Path, max_age: std::time::Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Leave temporary SQLite project files (`tmp-*.forge*`) alone; sweep only automation handoffs.
        if !(name.starts_with("req-")
            || name.starts_with("res-")
            || name.starts_with("request-")
            || name.starts_with("response-")
            || name.starts_with("stdin-")
            || name.starts_with("term-")
            || name.starts_with("step")
            || name.starts_with("out-")
            || name.starts_with("prev-"))
        {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age >= max_age);
        if stale && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// A unique, monotonically increasing suffix, so two files made in the same nanosecond on two
/// threads cannot land on the same name.
fn unique_tag() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// How a run ended, or that it has not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RunStatus {
    #[default]
    Running,
    Succeeded,
    /// The program started and finished with something other than success, or could not be
    /// started at all.
    Failed,
    /// It was still going when its timeout ran out, and was stopped.
    TimedOut,
    /// The user stopped it.
    Cancelled,
}

impl RunStatus {
    pub fn label(self) -> &'static str {
        match self {
            RunStatus::Running => "Running",
            RunStatus::Succeeded => "Succeeded",
            RunStatus::Failed => "Failed",
            RunStatus::TimedOut => "Timed out",
            RunStatus::Cancelled => "Cancelled",
        }
    }

    pub fn finished(self) -> bool {
        self != RunStatus::Running
    }
}

/// What a run was started from, so it can be started again. Held by name rather than by
/// index: the registry can be reordered between a run and a re-run of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunOrigin {
    Program(String),
}

/// Origin of a segment in [`ToolRun::combined_segments`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleStream {
    Stdout,
    Stderr,
    /// ForgeProxy's own runner notes (pipeline step headers, warnings, truncation banners).
    Note,
}

/// One contiguous chunk in the chronological `Combined` console stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CombinedSegment {
    pub stream: ConsoleStream,
    pub text: String,
}

/// One execution, as the Automation tab's run history shows it.
#[derive(Clone, Debug)]
pub struct ToolRun {
    pub id: u64,
    /// The program or the pipeline this run is of.
    pub label: String,
    pub target_url: String,
    pub status: RunStatus,
    /// The program's exit status, when it had one. `None` for a program that could not be
    /// started, or that was stopped before it finished.
    pub exit_code: Option<i32>,
    pub elapsed_ms: u128,
    /// Resolved `$ <command> <args>` line of the most recently started process.
    pub command_line: String,
    /// All resolved `$ <command> <args>` lines recorded for this run (one per pipeline step).
    pub command_lines: Vec<String>,
    pub stdout: String,
    pub stderr: String,
    /// Chronological interleaved stdout + stderr + runner notes for the Combined console tab.
    pub combined: String,
    /// Stream-tagged segments backing the Combined console tab so stderr and notes render distinctly.
    pub combined_segments: Vec<CombinedSegment>,
    /// Total bytes dropped from the front of `combined` by tail truncation (for headless streaming).
    combined_dropped: usize,
    stdout_pending_cr: bool,
    stderr_pending_cr: bool,
    combined_pending_cr: bool,
    /// How many findings this run put into the issue store.
    pub imported_count: usize,
    /// One line per finding taken in, for the console's third tab.
    pub imported: Vec<String>,
    /// Findings parsed from the output and not yet taken into the issue store. The worker
    /// thread cannot reach the store, so it leaves them here and the drawing thread takes
    /// them ([`crate::actions::drain_tool_findings`]).
    pub pending_findings: Vec<Finding>,
    /// Set when the user asks for the run to stop. The worker sees it and stops the program.
    pub cancel: Arc<AtomicBool>,
    pub origin: RunOrigin,
    /// The message this run was started on, to start it again on the same one.
    pub context: ToolContext,
}

impl ToolRun {
    /// How long this run took, or has been going.
    pub fn elapsed_text(&self) -> String {
        let ms = self.elapsed_ms;
        if ms < 1000 {
            format!("{ms} ms")
        } else {
            format!("{:.1} s", ms as f64 / 1000.0)
        }
    }

    /// The run's own account of itself for the history row: the exit status, when it has one.
    pub fn status_text(&self) -> String {
        match (self.status, self.exit_code) {
            (RunStatus::Succeeded, _) => RunStatus::Succeeded.label().to_string(),
            (s, Some(code)) if s.finished() => format!("{} ({code})", s.label()),
            (s, _) => s.label().to_string(),
        }
    }
}

/// Runs this session keeps. The oldest give way once the buffer is full, so a long session
/// holds a bounded amount however many programs are run in it.
pub const MAX_RUNS: usize = 200;
/// How much of one stream a run record keeps for the console. What is read past this is still
/// given to the findings parser and to the next step of a pipeline; it is only the record
/// shown on screen that stops growing.
pub const MAX_STREAM_KEPT: usize = 32 * 1024;
/// How much of a program's output is read in full, for the findings parser and the handoff to
/// the next step. Past this the program is still waited for, but nothing more is kept.
pub const MAX_OUTPUT_READ: usize = 4 * 1024 * 1024;
/// How much of the triggering message a run keeps, so it can be started again.
const MAX_CONTEXT_KEPT: usize = 16 * 1024;
/// How often a worker looks at the program it is waiting for. Short, so a cancellation is
/// acted on while the pointer is still on the button.
const POLL: std::time::Duration = std::time::Duration::from_millis(25);
/// How often the figure in a running row's "Took" column is moved on. Far less often than
/// the program is looked at: a time that is a fifth of a second out of date reads the same
/// as one that is not, and each change asks the window to draw itself again.
const TICK: std::time::Duration = std::time::Duration::from_millis(200);
/// How long the output pipes are given to end after the program has, before the worker
/// finishes the run with whatever arrived.
///
/// They usually end the moment the program does. They do not when the program left a child
/// of its own behind holding the same pipe -- a script that ran something in the background,
/// or one that was stopped while a program it started carried on. Waiting for the pipe in
/// that case is waiting for the stranger, which may be minutes or hours; the run is finished
/// with what it has instead, and the reading is left to end in its own time.
const READER_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Append a chunk of terminal output to `buf`, collapsing `\r\n` to `\n` and handling
/// standalone `\r` carriage returns as in-place overwrites of the current line (for CLI
/// progress bars and spinners), including across read chunk boundaries via `pending_cr`.
pub fn append_terminal_text(buf: &mut String, pending_cr: &mut bool, chunk: &str) {
    for ch in chunk.chars() {
        if *pending_cr {
            *pending_cr = false;
            if ch == '\n' {
                buf.push('\n');
                continue;
            }
            if ch == '\r' {
                *pending_cr = true;
                continue;
            }
            let line_start = buf.rfind('\n').map_or(0, |i| i + 1);
            buf.truncate(line_start);
            buf.push(ch);
            continue;
        }
        if ch == '\r' {
            *pending_cr = true;
        } else {
            buf.push(ch);
        }
    }
}

/// Format a resolved executable and argument list for display in the console `$ ...` header.
pub fn format_command_line(program: &str, argv: &[String]) -> String {
    let mut parts = Vec::with_capacity(argv.len() + 1);
    parts.push(format_preview_arg(program));
    for arg in argv {
        parts.push(format_preview_arg(arg));
    }
    parts.join(" ")
}

/// Environment variable overrides to encourage ANSI color output over pipes when a tool is
/// not parsing structured JSON findings from `stdout`, while preserving explicit user overrides
/// and respecting `NO_COLOR`.
pub fn color_env_overrides(
    import_findings: bool,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Vec<(&'static str, &'static str)> {
    if import_findings {
        return Vec::new();
    }
    if env_lookup("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return Vec::new();
    }
    let mut vars = Vec::with_capacity(2);
    for key in ["FORCE_COLOR", "CLICOLOR_FORCE"] {
        if env_lookup(key).is_none() {
            vars.push((key, "1"));
        }
    }
    vars
}

/// Banner prepended once when a console stream exceeds its bounded display cap.
pub const TRUNCATED_BANNER: &str = "[earlier output truncated]\n";

/// Keep at most `max` bytes of `text` from the head, cut on a character boundary, saying so when
/// it was cut (used for stored request/response context snapshots).
fn keep_within(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    const NOTE: &str = "\n[output truncated]\n";
    let mut cut = max.saturating_sub(NOTE.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    text.push_str(NOTE);
}

/// Keep the tail (most recent `max` bytes) of a console stream, preserving valid UTF-8 boundaries
/// and prepending a single [`TRUNCATED_BANNER`] without repeating it on subsequent appends.
/// Returns the number of bytes removed from the front (excluding the banner).
pub fn keep_tail_within(text: &mut String, max: usize) -> usize {
    if text.len() <= max {
        return 0;
    }
    if max <= TRUNCATED_BANNER.len() {
        let mut cut = text.len().saturating_sub(max);
        while cut < text.len() && !text.is_char_boundary(cut) {
            cut += 1;
        }
        text.drain(..cut);
        return cut;
    }
    let already_bannered = text.starts_with(TRUNCATED_BANNER);
    let body_start = if already_bannered {
        TRUNCATED_BANNER.len()
    } else {
        0
    };
    let keep_budget = max - TRUNCATED_BANNER.len();
    if text.len() - body_start <= keep_budget {
        return 0;
    }
    let mut drop_to = text.len() - keep_budget;
    while drop_to < text.len() && !text.is_char_boundary(drop_to) {
        drop_to += 1;
    }
    if let Some(rel_nl) = text[drop_to..].find('\n') {
        let candidate = drop_to + rel_nl + 1;
        if candidate < text.len() {
            drop_to = candidate;
        }
    }
    if already_bannered {
        let dropped = drop_to.saturating_sub(TRUNCATED_BANNER.len());
        text.drain(TRUNCATED_BANNER.len()..drop_to);
        dropped
    } else {
        text.replace_range(..drop_to, TRUNCATED_BANNER);
        drop_to
    }
}

/// Truncate the current (trailing) line across `combined_segments` back to the last `\n`,
/// used when a `\r` overwrite arrives on a different stream than the previous segment.
fn truncate_combined_segments_current_line(segments: &mut Vec<CombinedSegment>) {
    while let Some(last) = segments.last_mut() {
        if let Some(nl) = last.text.rfind('\n') {
            last.text.truncate(nl + 1);
            return;
        }
        segments.pop();
    }
}

/// Append a terminal chunk to `combined_segments`, coalescing adjacent same-stream segments and
/// respecting `\r` overwrites.
fn append_combined_segments(
    segments: &mut Vec<CombinedSegment>,
    pending_cr: &mut bool,
    stream: ConsoleStream,
    chunk: &str,
) {
    if chunk.is_empty() {
        return;
    }
    let same_stream = segments.last().is_some_and(|s| s.stream == stream);
    if same_stream {
        if let Some(last) = segments.last_mut() {
            append_terminal_text(&mut last.text, pending_cr, chunk);
        }
        return;
    }
    // Different stream: handle a pending `\r` from the prior segment cleanly.
    let mut rest = chunk;
    if *pending_cr {
        *pending_cr = false;
        let mut chars = rest.chars();
        match chars.next() {
            Some('\n') => {
                if let Some(last) = segments.last_mut() {
                    last.text.push('\n');
                }
                rest = chars.as_str();
            }
            Some('\r') => {
                *pending_cr = true;
                rest = chars.as_str();
            }
            Some(_) => {
                truncate_combined_segments_current_line(segments);
            }
            None => {}
        }
    }
    if rest.is_empty() {
        return;
    }
    let mut text = String::new();
    append_terminal_text(&mut text, pending_cr, rest);
    if !text.is_empty() {
        segments.push(CombinedSegment { stream, text });
    }
}

/// Keep the tail of `segments` within `max` total bytes, prepending a single `Note` banner when
/// earlier segments are trimmed.
fn trim_combined_segments(segments: &mut Vec<CombinedSegment>, max: usize) {
    let total: usize = segments.iter().map(|s| s.text.len()).sum();
    if total <= max {
        return;
    }
    let has_banner = segments
        .first()
        .is_some_and(|s| s.stream == ConsoleStream::Note && s.text == TRUNCATED_BANNER);
    if has_banner {
        segments.remove(0);
    }
    let keep_budget = max.saturating_sub(TRUNCATED_BANNER.len());
    let mut remaining: usize = segments.iter().map(|s| s.text.len()).sum();
    let mut drop_count = 0usize;
    while drop_count < segments.len() && remaining > keep_budget {
        let len = segments[drop_count].text.len();
        if remaining - len >= keep_budget {
            remaining -= len;
            drop_count += 1;
        } else {
            let need_drop = remaining - keep_budget;
            let seg = &mut segments[drop_count].text;
            let mut cut = need_drop.min(seg.len());
            while cut < seg.len() && !seg.is_char_boundary(cut) {
                cut += 1;
            }
            if let Some(rel_nl) = seg[cut..].find('\n') {
                let candidate = cut + rel_nl + 1;
                if candidate < seg.len() {
                    cut = candidate;
                }
            }
            seg.drain(..cut);
            break;
        }
    }
    if drop_count > 0 {
        segments.drain(..drop_count);
    }
    segments.insert(
        0,
        CombinedSegment {
            stream: ConsoleStream::Note,
            text: TRUNCATED_BANNER.to_string(),
        },
    );
}

/// The runs of this session, shared between the drawing thread and every worker.
#[derive(Clone)]
pub struct RunLog {
    runs: Arc<Mutex<VecDeque<ToolRun>>>,
    next: Arc<AtomicU64>,
    /// Asked for a repaint whenever a run changes, so the console fills while a program is
    /// still working. `None` outside a drawn app (unit tests and headless CLI).
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl RunLog {
    pub fn new(repaint: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        RunLog {
            runs: Arc::new(Mutex::new(VecDeque::new())),
            next: Arc::new(AtomicU64::new(1)),
            repaint,
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, VecDeque<ToolRun>> {
        // a worker that panicked holding the store must not take the console down with it
        self.runs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn woken(&self) {
        if let Some(wake) = &self.repaint {
            wake();
        }
    }

    /// Open a record for a run about to start, and give back its id.
    pub fn begin(&self, label: &str, origin: RunOrigin, ctx: &ToolContext) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut context = ctx.clone();
        keep_within(&mut context.request, MAX_CONTEXT_KEPT);
        keep_within(&mut context.response, MAX_CONTEXT_KEPT);
        let run = ToolRun {
            id,
            label: label.to_string(),
            target_url: ctx.url.clone(),
            status: RunStatus::Running,
            exit_code: None,
            elapsed_ms: 0,
            command_line: String::new(),
            command_lines: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            combined: String::new(),
            combined_segments: Vec::new(),
            combined_dropped: 0,
            stdout_pending_cr: false,
            stderr_pending_cr: false,
            combined_pending_cr: false,
            imported_count: 0,
            imported: Vec::new(),
            pending_findings: Vec::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            origin,
            context,
        };
        {
            let mut runs = self.guard();
            while runs.len() >= MAX_RUNS {
                runs.pop_front();
            }
            runs.push_back(run);
        }
        self.woken();
        id
    }

    fn with(&self, id: u64, edit: impl FnOnce(&mut ToolRun)) {
        {
            let mut runs = self.guard();
            if let Some(run) = runs.iter_mut().find(|r| r.id == id) {
                edit(run);
            }
        }
        self.woken();
    }

    /// Every run, oldest first.
    pub fn snapshot(&self) -> Vec<ToolRun> {
        self.guard().iter().cloned().collect()
    }

    pub fn get(&self, id: u64) -> Option<ToolRun> {
        self.guard().iter().find(|r| r.id == id).cloned()
    }

    /// How many runs are still going.
    pub fn running(&self) -> usize {
        self.guard()
            .iter()
            .filter(|r| r.status == RunStatus::Running)
            .count()
    }

    pub fn set_command_line(&self, id: u64, line: &str) {
        self.with(id, |run| {
            run.command_line = line.to_string();
            run.command_lines.push(line.to_string());
        });
    }

    pub fn append_stdout(&self, id: u64, text: &str) {
        self.with(id, |run| {
            append_terminal_text(&mut run.stdout, &mut run.stdout_pending_cr, text);
            keep_tail_within(&mut run.stdout, MAX_STREAM_KEPT);
            let mut seg_cr = run.combined_pending_cr;
            append_combined_segments(
                &mut run.combined_segments,
                &mut seg_cr,
                ConsoleStream::Stdout,
                text,
            );
            trim_combined_segments(&mut run.combined_segments, MAX_STREAM_KEPT * 2);
            append_terminal_text(&mut run.combined, &mut run.combined_pending_cr, text);
            run.combined_dropped += keep_tail_within(&mut run.combined, MAX_STREAM_KEPT * 2);
        });
    }

    pub fn append_stderr(&self, id: u64, text: &str) {
        self.with(id, |run| {
            append_terminal_text(&mut run.stderr, &mut run.stderr_pending_cr, text);
            keep_tail_within(&mut run.stderr, MAX_STREAM_KEPT);
            let mut seg_cr = run.combined_pending_cr;
            append_combined_segments(
                &mut run.combined_segments,
                &mut seg_cr,
                ConsoleStream::Stderr,
                text,
            );
            trim_combined_segments(&mut run.combined_segments, MAX_STREAM_KEPT * 2);
            append_terminal_text(&mut run.combined, &mut run.combined_pending_cr, text);
            run.combined_dropped += keep_tail_within(&mut run.combined, MAX_STREAM_KEPT * 2);
        });
    }

    /// A line the run itself has to say -- a step starting or ending -- into the Combined
    /// console stream only, keeping raw `stdout` clean for copying and inspection.
    pub fn note(&self, id: u64, line: &str) {
        let text = format!("\n{line}\n");
        self.with(id, |run| {
            let mut seg_cr = run.combined_pending_cr;
            append_combined_segments(
                &mut run.combined_segments,
                &mut seg_cr,
                ConsoleStream::Note,
                &text,
            );
            trim_combined_segments(&mut run.combined_segments, MAX_STREAM_KEPT * 2);
            append_terminal_text(&mut run.combined, &mut run.combined_pending_cr, &text);
            run.combined_dropped += keep_tail_within(&mut run.combined, MAX_STREAM_KEPT * 2);
        });
    }

    /// Record how a run ended. A run already finished is left as it was: the first ending is
    /// the true one, and a reader thread arriving late must not undo it.
    pub fn finish(&self, id: u64, status: RunStatus, exit_code: Option<i32>, elapsed_ms: u128) {
        self.with(id, |run| {
            if run.status.finished() {
                return;
            }
            run.status = status;
            run.exit_code = exit_code;
            run.elapsed_ms = elapsed_ms;
        });
    }

    /// How long a run has been going, for the row that is still counting.
    pub fn tick(&self, id: u64, elapsed_ms: u128) {
        self.with(id, |run| {
            if !run.status.finished() {
                run.elapsed_ms = elapsed_ms;
            }
        });
    }

    /// Leave findings for the drawing thread to take into the issue store.
    pub fn offer_findings(&self, id: u64, findings: Vec<Finding>) {
        self.with(id, |run| run.pending_findings.extend(findings));
    }

    /// Take everything waiting, as (run id, findings). Called from the drawing thread.
    pub fn take_findings(&self) -> Vec<(u64, Vec<Finding>)> {
        let mut out = Vec::new();
        for run in self.guard().iter_mut() {
            if !run.pending_findings.is_empty() {
                out.push((run.id, std::mem::take(&mut run.pending_findings)));
            }
        }
        out
    }

    /// Note what reached the issue store, once the drawing thread has put it there.
    pub fn record_imported(&self, id: u64, added: usize, lines: Vec<String>) {
        self.with(id, |run| {
            run.imported_count += added;
            run.imported.extend(lines);
        });
    }

    /// Ask a run to stop. The worker notices within one poll and stops the program.
    pub fn request_cancel(&self, id: u64) {
        let flag = self
            .guard()
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.cancel.clone());
        if let Some(flag) = flag {
            flag.store(true, Ordering::SeqCst);
        }
        self.woken();
    }

    fn cancel_flag(&self, id: u64) -> Arc<AtomicBool> {
        self.guard()
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.cancel.clone())
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)))
    }

    /// Drop the runs that have finished, leaving anything still going.
    pub fn clear_finished(&self) {
        self.guard().retain(|r| !r.status.finished());
        self.woken();
    }
}

impl Default for RunLog {
    fn default() -> Self {
        Self::new(None)
    }
}

/// What became of one program.
struct StepOutcome {
    status: RunStatus,
    exit_code: Option<i32>,
    /// Everything the program wrote on its standard output, up to [`MAX_OUTPUT_READ`].
    stdout: String,
}

/// The temporary files one step asked for, removed when this goes out of scope.
struct StepFiles(Vec<std::path::PathBuf>);

impl Drop for StepFiles {
    fn drop(&mut self) {
        // the messages a step was given do not outlive it, however the step ended
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Read `pipe` to its end, appending what arrives to `kept` and to the run record as it
/// arrives, so the console fills while the program is still working.
fn drain_pipe(
    mut pipe: impl Read + Send + 'static,
    kept: Option<Arc<Mutex<String>>>,
    runs: Option<RunLog>,
    id: u64,
    is_stderr: bool,
    // held, never sent on: the channel closes when every reader has ended, which is how the
    // worker waits for them without being able to hang on one
    done: std::sync::mpsc::Sender<()>,
) {
    std::thread::spawn(move || {
        let _done = done;
        let mut buf = [0u8; 8192];
        // Carry over incomplete multi-byte UTF-8 sequences across read boundaries.
        let mut pending: Vec<u8> = Vec::new();
        let emit = |chunk: &str| {
            if chunk.is_empty() {
                return;
            }
            if let Some(kept) = &kept {
                let mut k = kept.lock().unwrap_or_else(|e| e.into_inner());
                if k.len() < MAX_OUTPUT_READ {
                    k.push_str(chunk);
                }
            }
            if let Some(runs) = &runs {
                if is_stderr {
                    runs.append_stderr(id, chunk);
                } else {
                    runs.append_stdout(id, chunk);
                }
            }
        };
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => {
                    if !pending.is_empty() {
                        emit(&String::from_utf8_lossy(&pending));
                    }
                    break;
                }
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    let mut out = String::new();
                    let mut consumed = 0usize;
                    while consumed < pending.len() {
                        match std::str::from_utf8(&pending[consumed..]) {
                            Ok(valid) => {
                                out.push_str(valid);
                                consumed = pending.len();
                            }
                            Err(e) => {
                                if e.valid_up_to() > 0 {
                                    if let Ok(valid) = std::str::from_utf8(
                                        &pending[consumed..consumed + e.valid_up_to()],
                                    ) {
                                        out.push_str(valid);
                                    }
                                    consumed += e.valid_up_to();
                                }
                                match e.error_len() {
                                    Some(bad) => {
                                        out.push('\u{FFFD}');
                                        consumed += bad;
                                    }
                                    None => break, // incomplete trailing UTF-8 char; wait for next read
                                }
                            }
                        }
                    }
                    pending.drain(..consumed);
                    emit(&out);
                }
            }
        }
    });
}

fn format_spawn_error(tool_name: &str, program: &str, err: &std::io::Error) -> String {
    if err.kind() == std::io::ErrorKind::NotFound {
        format!(
            "{tool_name}: '{program}' was not found in PATH — install it or pick the binary with Browse..."
        )
    } else {
        format!("{tool_name}: couldn't start '{program}': {err}")
    }
}

/// Run one program and wait for it, enforcing its timeout and honouring `cancel`.
///
/// The program is started directly with its arguments. Any temporary files the template asked
/// for are written for its owner only and removed once the program has finished, whether it
/// succeeded or not.
fn execute(
    tool: &ExternalTool,
    ctx: &ToolContext,
    runs: Option<&RunLog>,
    id: u64,
    cancel: &AtomicBool,
) -> StepOutcome {
    let failed = |message: String| {
        if let Some(runs) = runs {
            runs.append_stderr(id, &format!("{message}\n"));
        }
        StepOutcome {
            status: RunStatus::Failed,
            exit_code: None,
            stdout: String::new(),
        }
    };

    let raw_args = match tokenize_strict(&tool.args) {
        Ok(tokens) => tokens,
        Err(e) => return failed(format!("{}: {e}", tool.display_name())),
    };

    let (wants_req, wants_res) = wants_files(&tool.args);
    let mut temps = StepFiles(Vec::new());
    let mut path_of = |tag: &str, body: &str| -> Result<String, String> {
        let path = temp_file(tag, body).map_err(|e| e.to_string())?;
        let text = path.to_string_lossy().into_owned();
        temps.0.push(path);
        Ok(text)
    };
    let req_file = match wants_req.then(|| path_of("request", &ctx.request)) {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => {
            return failed(format!(
                "{}: couldn't write the request to a file: {e}",
                tool.name
            ))
        }
        None => None,
    };
    let res_file = match wants_res.then(|| path_of("response", &ctx.response)) {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => {
            return failed(format!(
                "{}: couldn't write the response to a file: {e}",
                tool.name
            ))
        }
        None => None,
    };

    let argv = fill(
        &raw_args,
        ctx,
        req_file.as_deref(),
        res_file.as_deref(),
    );
    let feed = stdin_bytes(tool, ctx);
    let program = tool.command.trim().to_string();
    if let Some(runs) = runs {
        runs.set_command_line(id, &format_command_line(&program, &argv));
    }
    let mut cmd = Command::new(&program);
    cmd.args(&argv)
        .stdin(if feed.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if tool.import_findings {
        cmd.env_remove("FORCE_COLOR")
            .env_remove("CLICOLOR_FORCE");
    } else {
        for (k, v) in color_env_overrides(false, |key| std::env::var(key).ok()) {
            cmd.env(k, v);
        }
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => return failed(format_spawn_error(&tool.display_name(), &program, &e)),
    };

    // written on a thread of its own: a program that does not read its input while filling
    // its output pipe would otherwise have both sides waiting on each other
    if let (Some(bytes), Some(mut pipe)) = (feed, child.stdin.take()) {
        std::thread::spawn(move || {
            // a tool that stops reading early is not an error: it has what it wanted. The
            // pipe is dropped here, which is what gives the program its end of input.
            let _ = pipe.write_all(&bytes);
        });
    }
    let out_kept = Arc::new(Mutex::new(String::new()));
    let (reading, read_done) = std::sync::mpsc::channel::<()>();
    if let Some(pipe) = child.stdout.take() {
        drain_pipe(
            pipe,
            Some(out_kept.clone()),
            runs.cloned(),
            id,
            false,
            reading.clone(),
        );
    }
    if let Some(pipe) = child.stderr.take() {
        drain_pipe(pipe, None, runs.cloned(), id, true, reading.clone());
    }
    // the worker's own end of the channel: only the readers' ends are left to close
    drop(reading);

    let started = std::time::Instant::now();
    let timeout = tool.timeout();
    let mut stopped: Option<RunStatus> = None;
    let mut ticked = started;
    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Err(_) => break None,
            Ok(None) => {}
        }
        if cancel.load(Ordering::SeqCst) {
            stopped = Some(RunStatus::Cancelled);
        } else if started.elapsed() >= timeout {
            stopped = Some(RunStatus::TimedOut);
        }
        if stopped.is_some() {
            let _ = child.kill();
            // reaped so the program does not stay about as a zombie
            let _ = child.wait();
            break None;
        }
        if let Some(runs) = runs {
            if ticked.elapsed() >= TICK {
                ticked = std::time::Instant::now();
                runs.tick(id, started.elapsed().as_millis());
            }
        }
        std::thread::sleep(POLL);
    };

    // the pipes end when the program does, which is where the output is complete -- unless
    // something it left behind is still holding them, which is what the grace period is for
    let _ = read_done.recv_timeout(READER_GRACE);
    let stdout = out_kept.lock().unwrap_or_else(|e| e.into_inner()).clone();

    if let Some(status) = stopped {
        // what is stopped is the program this started; anything it started itself is its
        // own business, and is left to finish or to be stopped by whatever started it
        let note = match status {
            RunStatus::Cancelled => format!("{}: stopped at your request.", tool.display_name()),
            _ => format!(
                "{}: stopped after {} second(s).",
                tool.display_name(),
                timeout.as_secs()
            ),
        };
        if let Some(runs) = runs {
            runs.append_stderr(id, &format!("{note}\n"));
        }
        return StepOutcome {
            status,
            exit_code: None,
            stdout,
        };
    }
    match exit {
        Some(status) if status.success() => StepOutcome {
            status: RunStatus::Succeeded,
            exit_code: status.code(),
            stdout,
        },
        Some(status) => {
            if let Some(runs) = runs {
                let how = match status.code() {
                    Some(code) => format!("{} exited with status {code}", tool.name),
                    None => format!("{} was stopped before it finished", tool.name),
                };
                runs.append_stderr(id, &format!("{how}\n"));
            }
            StepOutcome {
                status: RunStatus::Failed,
                exit_code: status.code(),
                stdout,
            }
        }
        None => StepOutcome {
            status: RunStatus::Failed,
            exit_code: None,
            stdout,
        },
    }
}

/// Read a step's output as a findings document and leave what it reports for the issue store.
fn import_step_findings(outcome: &StepOutcome, ctx: &ToolContext, runs: &RunLog, id: u64) {
    match parse_findings(&outcome.stdout, ctx) {
        Ok(findings) if findings.is_empty() => {
            runs.append_stderr(id, "Findings import: the output named no findings.\n");
        }
        Ok(findings) => runs.offer_findings(id, findings),
        Err(e) => runs.append_stderr(id, &format!("Findings import: {e}\n")),
    }
}

/// Run one registered program on `ctx`, off the drawing thread, tracked in `runs`.
pub fn run_tracked(
    tool: &ExternalTool,
    ctx: &ToolContext,
    runs: &RunLog,
    events: &crate::events::Events,
) -> u64 {
    let id = runs.begin(
        &tool.display_name(),
        RunOrigin::Program(tool.name.trim().to_string()),
        ctx,
    );
    let (tool, ctx, runs, events) = (tool.clone(), ctx.clone(), runs.clone(), events.clone());
    std::thread::spawn(move || {
        run_tool_blocking(&tool, &ctx, &runs, id, &events);
    });
    id
}

/// Ensures a tracked run always transitions out of `Running` even if its worker panics,
/// preventing GUI runs from sticking and headless `stream_until_done` from looping forever.
struct RunFinishGuard<'a> {
    runs: &'a RunLog,
    id: u64,
    started: std::time::Instant,
    done: bool,
}

impl<'a> RunFinishGuard<'a> {
    fn new(runs: &'a RunLog, id: u64, started: std::time::Instant) -> Self {
        Self {
            runs,
            id,
            started,
            done: false,
        }
    }
    fn disarm(&mut self) {
        self.done = true;
    }
}

impl Drop for RunFinishGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.runs.append_stderr(
                self.id,
                "Internal error: runner thread terminated unexpectedly.\n",
            );
            self.runs.finish(
                self.id,
                RunStatus::Failed,
                None,
                self.started.elapsed().as_millis(),
            );
        }
    }
}

/// The body of [`run_tracked`], on whichever thread calls it. Separated so a test can wait
/// for it.
pub fn run_tool_blocking(
    tool: &ExternalTool,
    ctx: &ToolContext,
    runs: &RunLog,
    id: u64,
    events: &crate::events::Events,
) {
    let started = std::time::Instant::now();
    let mut guard = RunFinishGuard::new(runs, id, started);
    let cancel = runs.cancel_flag(id);
    let outcome = execute(tool, ctx, Some(runs), id, &cancel);
    if tool.import_findings {
        import_step_findings(&outcome, ctx, runs, id);
    }
    guard.disarm();
    runs.finish(
        id,
        outcome.status,
        outcome.exit_code,
        started.elapsed().as_millis(),
    );
    report(
        events,
        &tool.display_name(),
        outcome.status,
        outcome.exit_code,
    );
}

// ---- tool JSON import / export -------------------------------------------

/// Parse one or more external tools from JSON (either a JSON array of [`ExternalTool`] or a
/// single [`ExternalTool`] object).
pub fn parse_tools_json(text: &str) -> Result<Vec<ExternalTool>, String> {
    let doc: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("Invalid JSON: {e}"))?;
    let looks_like_tool = |v: &serde_json::Value| {
        v.as_object()
            .is_some_and(|o| o.contains_key("command") || o.contains_key("name"))
    };
    match doc {
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                return Err("JSON array contains no external tools.".to_string());
            }
            if !items.iter().all(looks_like_tool) {
                return Err(
                    "Each entry in the JSON array must be an external tool object.".to_string(),
                );
            }
            serde_json::from_value(serde_json::Value::Array(items))
                .map_err(|e| format!("Invalid external tool list: {e}"))
        }
        serde_json::Value::Object(_) => {
            if !looks_like_tool(&doc) {
                return Err(
                    "JSON object does not look like an external tool (missing 'name' or 'command')."
                        .to_string(),
                );
            }
            let tool: ExternalTool = serde_json::from_value(doc)
                .map_err(|e| format!("Invalid external tool object: {e}"))?;
            Ok(vec![tool])
        }
        _ => Err(
            "Expected a JSON array of external tools or a single external tool object.".to_string(),
        ),
    }
}

/// Format external tools as pretty-printed JSON.
pub fn format_tools_json(tools: &[ExternalTool]) -> Result<String, String> {
    serde_json::to_string_pretty(tools)
        .map(|mut s| {
            s.push('\n');
            s
        })
        .map_err(|e| e.to_string())
}

/// Append `incoming` tools into `existing`, assigning unique numbered names on collision.
/// Returns the final registered names in order.
pub fn import_tools(existing: &mut Vec<ExternalTool>, incoming: &[ExternalTool]) -> Vec<String> {
    let mut registered = Vec::with_capacity(incoming.len());
    for tool in incoming {
        let taken: Vec<String> = existing.iter().map(|t| t.name.trim().to_string()).collect();
        let base = tool.display_name();
        let name = free_name(&base, &taken);
        existing.push(ExternalTool {
            name: name.clone(),
            ..tool.clone()
        });
        registered.push(name);
    }
    registered
}

/// A name like `base` that nothing in `taken` already answers to, by numbering it.
fn free_name(base: &str, taken: &[String]) -> String {
    let base = base.trim();
    let free = |candidate: &str| !taken.iter().any(|t| t.trim() == candidate);
    if free(base) {
        return base.to_string();
    }
    // `taken` is finite, so some number is free
    (2..)
        .map(|n| format!("{base} ({n})"))
        .find(|c| free(c))
        .unwrap_or_else(|| base.to_string())
}

/// Read external tools from a JSON file.
pub fn read_tools_json(path: &std::path::Path) -> Result<Vec<ExternalTool>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
    parse_tools_json(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write external tools to a JSON file, creating parent directories if needed.
pub fn write_tools_json(tools: &[ExternalTool], path: &std::path::Path) -> Result<(), String> {
    let json = format_tools_json(tools)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Couldn't make {}: {e}", parent.display()))?;
    }
    crate::paths::write_private(path, json.as_bytes())
        .map_err(|e| format!("Couldn't write {}: {e}", path.display()))
}

/// What a headless tool run came to.
#[derive(Clone, Debug)]
pub struct HeadlessOutcome {
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u128,
    /// Findings the tool reported, as parsed, before consolidation.
    pub findings: Vec<Finding>,
}

/// How often an unattended run looks for more output to pass on to the terminal. Short enough
/// that output reads as it arrives, long enough not to spin.
const STREAM_POLL: std::time::Duration = std::time::Duration::from_millis(40);

/// Run one registered program to completion with no drawn app behind it, writing the account
/// of it to `out` as it arrives.
pub fn run_tool_streaming(
    tool: &ExternalTool,
    ctx: &ToolContext,
    out: &mut dyn std::io::Write,
) -> HeadlessOutcome {
    let runs = RunLog::new(None);
    let events: crate::events::Events = Default::default();
    let id = runs.begin(
        &tool.display_name(),
        RunOrigin::Program(tool.name.trim().to_string()),
        ctx,
    );
    let worker = {
        let (tool, ctx, runs, events) = (tool.clone(), ctx.clone(), runs.clone(), events.clone());
        std::thread::spawn(move || run_tool_blocking(&tool, &ctx, &runs, id, &events))
    };
    stream_until_done(&runs, id, worker, out)
}

/// Pass run `id`'s output on to `out` until it has finished, then say what it came to.
fn stream_until_done(
    runs: &RunLog,
    id: u64,
    worker: std::thread::JoinHandle<()>,
    out: &mut dyn std::io::Write,
) -> HeadlessOutcome {
    // Logical byte position already passed on from `run.combined`, accounting for tail trimming.
    let mut sent_total = 0usize;
    let mut pass_on = |run: &ToolRun, out: &mut dyn std::io::Write| {
        let logical_end = run.combined_dropped.saturating_add(run.combined.len());
        if logical_end <= sent_total {
            return;
        }
        let mut start = sent_total.saturating_sub(run.combined_dropped);
        if start > run.combined.len() {
            start = run.combined.len();
        }
        while start > 0 && !run.combined.is_char_boundary(start) {
            start -= 1;
        }
        if run.combined.len() > start {
            let _ = out.write_all(run.combined[start..].as_bytes());
            let _ = out.flush();
        }
        sent_total = logical_end;
    };
    loop {
        let Some(run) = runs.get(id) else { break };
        pass_on(&run, out);
        if run.status.finished() {
            break;
        }
        std::thread::sleep(STREAM_POLL);
    }
    // the worker finishes the record before it returns, so joining it settles any last write
    let _ = worker.join();
    let run = runs.get(id);
    if let Some(run) = &run {
        pass_on(run, out);
    }
    let findings = runs
        .take_findings()
        .into_iter()
        .flat_map(|(_, f)| f)
        .collect();
    match run {
        Some(run) => HeadlessOutcome {
            status: run.status,
            exit_code: run.exit_code,
            elapsed_ms: run.elapsed_ms,
            findings,
        },
        // the record cannot go missing (nothing clears it here), but a lost run is a failed
        // one rather than a silent success
        None => HeadlessOutcome {
            status: RunStatus::Failed,
            exit_code: None,
            elapsed_ms: 0,
            findings,
        },
    }
}

/// Say in the event log how a run went, as the "Send to" menus always did.
fn report(events: &crate::events::Events, label: &str, status: RunStatus, exit_code: Option<i32>) {
    let note = match (status, exit_code) {
        (RunStatus::Succeeded, _) => format!("{label} finished"),
        (RunStatus::TimedOut, _) => format!("{label} was stopped: it ran out of time"),
        (RunStatus::Cancelled, _) => format!("{label} was stopped"),
        (_, Some(code)) => format!("{label} exited with status {code}"),
        (_, None) => format!("{label} did not run"),
    };
    match status {
        RunStatus::Succeeded => crate::events::log(events, note),
        RunStatus::Cancelled => crate::events::log_warning(events, note),
        _ => crate::events::log_error(events, note),
    }
}

/// A finding's CWE as a program writes it: a number (`79`) or a label (`"CWE-79"`, any case).
/// Anything else, or nothing, means the program named no weakness class.
fn cwe_of(v: &serde_json::Value) -> Option<u32> {
    match v {
        serde_json::Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        serde_json::Value::String(s) => {
            let s = s.trim();
            let digits = if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("cwe-")) {
                &s[4..]
            } else {
                s
            };
            digits.parse().ok()
        }
        _ => None,
    }
}

/// A findings document, as a sample for the Automation tab's "Copy sample schema" button.
pub const SAMPLE_FINDINGS_JSON: &str = r#"{
  "findings": [
    {
      "title": "Session cookie is not marked HttpOnly",
      "severity": "medium",
      "confidence": "certain",
      "url": "https://shop.test/account",
      "detail": "The session cookie can be read by page scripts.",
      "remediation": "Set the HttpOnly attribute when the cookie is issued.",
      "cwe": "CWE-1004",
      "request": "GET /account HTTP/1.1\r\nHost: shop.test\r\n\r\n",
      "response": "HTTP/1.1 200 OK\r\n\r\n"
    }
  ]
}
"#;

/// Read a program's output as a findings document.
///
/// Two shapes are accepted: an object with a `findings` list, and a bare list of the same
/// objects. Within one finding only the title is required; anything else missing is taken
/// from `ctx` or from the defaults an imported finding starts with. An entry with no title
/// is passed over rather than failing the whole document, because one bad entry in a long
/// report should cost that entry alone.
pub fn parse_findings(text: &str, ctx: &ToolContext) -> Result<Vec<Finding>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("the program wrote nothing on its standard output".to_string());
    }
    let doc: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("the output is not JSON ({e})"))?;
    let items: &Vec<serde_json::Value> = match &doc {
        serde_json::Value::Array(list) => list,
        serde_json::Value::Object(map) => match map.get("findings") {
            Some(serde_json::Value::Array(list)) => list,
            Some(_) => return Err("\"findings\" is there, but it is not a list".to_string()),
            None => return Err("the object has no \"findings\" list".to_string()),
        },
        _ => {
            return Err(
                "the JSON is neither a list of findings nor an object holding one".to_string(),
            )
        }
    };

    let fallback_url = ctx.url.trim();
    let mut out = Vec::new();
    for item in items {
        let Some(fields) = item.as_object() else {
            continue;
        };
        let text_of = |key: &str| {
            fields
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        let Some(title) = text_of("title").or_else(|| text_of("name")) else {
            continue;
        };
        let url = text_of("url").unwrap_or(fallback_url);
        let (host, path) = crate::http::split_url(url);
        out.push(Finding {
            // "type_index" is what documents written for ForgeProxy 1.0.x called it
            cwe: match fields.get("cwe") {
                Some(v) => cwe_of(v).unwrap_or(crate::findings::NO_CWE),
                None => fields
                    .get("type_index")
                    .and_then(cwe_of)
                    .map_or(crate::findings::NO_CWE, crate::findings::cwe_from_legacy),
            },
            name: title.to_string(),
            severity: text_of("severity").map_or(Severity::Info, Severity::from_name),
            confidence: text_of("confidence").map_or(Confidence::Firm, Confidence::from_name),
            host,
            path,
            detail: text_of("detail")
                .or_else(|| text_of("description"))
                .unwrap_or_default()
                .to_string(),
            remediation: text_of("remediation").unwrap_or_default().to_string(),
            // a finding that names no exchange of its own belongs to the one the run was
            // started on, which is the only one it can have been about
            request: text_of("request")
                .unwrap_or(ctx.request.as_str())
                .to_string(),
            response: text_of("response")
                .unwrap_or(ctx.response.as_str())
                .to_string(),
            point: text_of("point").unwrap_or_default().to_string(),
            payload: text_of("payload").unwrap_or_default().to_string(),
            ..Default::default()
        });
    }
    Ok(out)
}


/// A curated one-click starter preset for the Automation > External tools sub-tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub command: &'static str,
    pub args: &'static str,
    pub stdin_mode: ToolStdinMode,
    pub timeout_secs: u64,
    pub import_findings: bool,
}

impl ToolPreset {
    /// Materialize this preset as an editable [`ExternalTool`].
    pub fn to_tool(&self) -> ExternalTool {
        ExternalTool {
            name: self.name.to_string(),
            command: self.command.to_string(),
            args: self.args.to_string(),
            stdin_mode: self.stdin_mode,
            timeout_secs: self.timeout_secs,
            import_findings: self.import_findings,
            description: self.description.to_string(),
        }
    }
}

/// Curated starter presets so new users immediately see how Program, Arguments, and stdin work
/// together without starting from an empty form.
pub const STARTER_PRESETS: [ToolPreset; 5] = [
    ToolPreset {
        id: "jq",
        name: "jq: Pretty-print exchange",
        description: "Pretty-print the selected exchange's JSON envelope on standard input.",
        command: "jq",
        args: ".",
        stdin_mode: ToolStdinMode::JsonEnvelope,
        timeout_secs: 30,
        import_findings: false,
    },
    ToolPreset {
        id: "curl",
        name: "curl: Replay request",
        description: "Replay the target URL with response headers using curl.",
        command: "curl",
        args: "-i -s {url}",
        stdin_mode: ToolStdinMode::None,
        timeout_secs: 30,
        import_findings: false,
    },
    ToolPreset {
        id: "ffuf",
        name: "ffuf: Path discovery",
        description: "Run ffuf path discovery against the target URL with a wordlist file.",
        command: "ffuf",
        args: "-u {url}/FUZZ -w /path/to/wordlist.txt",
        stdin_mode: ToolStdinMode::None,
        timeout_secs: 120,
        import_findings: false,
    },
    ToolPreset {
        id: "nuclei",
        name: "nuclei: Template scan",
        description: "Run nuclei template checks against the target URL.",
        command: "nuclei",
        args: "-u {url} -silent",
        stdin_mode: ToolStdinMode::None,
        timeout_secs: 120,
        import_findings: false,
    },
    ToolPreset {
        id: "sqlmap",
        name: "sqlmap: Request check",
        description: "Run sqlmap in batch mode against the captured raw request file.",
        command: "sqlmap",
        args: "-r {req_file} --batch",
        stdin_mode: ToolStdinMode::None,
        timeout_secs: 180,
        import_findings: false,
    },
];

/// Return the curated starter presets.
pub fn starter_presets() -> Vec<ToolPreset> {
    STARTER_PRESETS.to_vec()
}

/// Add `preset` to `tools` without overwriting any existing user tool. If a tool with the same
/// name already exists, the new entry receives a unique numbered suffix. Returns the new index.
pub fn add_preset_tool(tools: &mut Vec<ExternalTool>, preset: &ToolPreset) -> usize {
    let taken: Vec<String> = tools.iter().map(|t| t.name.trim().to_string()).collect();
    let mut tool = preset.to_tool();
    tool.name = free_name(&tool.name, &taken);
    tools.push(tool);
    tools.len() - 1
}

/// Insert a placeholder token (such as `{url}` or `{prev_out_file}`) into an arguments template,
/// adding a separating space when appropriate and attaching directly after `=`.
pub fn insert_placeholder(args: &mut String, token: &str) {
    if !args.is_empty() && !args.ends_with(char::is_whitespace) && !args.ends_with('=') {
        args.push(' ');
    }
    args.push_str(token);
}

/// Convert a UTF-8 character index to a byte index in `s`, clamping to `s.len()`.
fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(byte_idx, _)| byte_idx)
        .unwrap_or(s.len())
}

/// Insert a placeholder token at the given character cursor/selection range `(start, end)` in
/// `args`, returning the new character cursor position immediately after the inserted token.
///
/// When `cursor_range` is `Some((a, b))`, the token is inserted verbatim at `min(a, b)..max(a, b)`
/// (replacing any selected text without adding unwanted extra spaces, so patterns like
/// `-H "Host: {host}"` or `FUZZ.{host}` work cleanly). When `cursor_range` is `None` (the text
/// box had no prior cursor position), this falls back to [`insert_placeholder`] at the end.
pub fn insert_placeholder_at_cursor(
    args: &mut String,
    token: &str,
    cursor_range: Option<(usize, usize)>,
) -> usize {
    match cursor_range {
        Some((a, b)) => {
            let char_len = args.chars().count();
            let start = a.min(b).min(char_len);
            let end = a.max(b).min(char_len);
            let byte_start = char_to_byte_idx(args, start);
            let byte_end = char_to_byte_idx(args, end);
            args.replace_range(byte_start..byte_end, token);
            start + token.chars().count()
        }
        None => {
            insert_placeholder(args, token);
            args.chars().count()
        }
    }
}

/// Severity of a live command preview check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewSeverity {
    Ok,
    Warning,
    Error,
}

/// Resolved command line, stdin source, and pre-run diagnostics shown above the Run button.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandPreview {
    pub command_line: String,
    pub stdin_summary: Option<String>,
    pub warning: Option<String>,
    pub severity: PreviewSeverity,
}

fn format_preview_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let needs_quote = arg.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '\\' | '&' | ';' | '|' | '$' | '`' | '(' | ')'
            )
    });
    if needs_quote {
        if !arg.contains('\'') {
            format!("'{arg}'")
        } else {
            let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\"")
        }
    } else {
        arg.to_string()
    }
}

fn source_suffix(source_id: Option<usize>) -> String {
    match source_id {
        Some(id) => format!(" from #{id}"),
        None => String::new(),
    }
}

fn preview_command_inner(
    tool: &ExternalTool,
    args_template: &str,
    ctx: &ToolContext,
    source_id: Option<usize>,
) -> CommandPreview {
    let cmd = tool.command.trim();
    if cmd.is_empty() {
        return CommandPreview {
            command_line: "(no program configured)".to_string(),
            stdin_summary: None,
            warning: Some("Set a program executable before running.".to_string()),
            severity: PreviewSeverity::Error,
        };
    }

    let raw_args = match tokenize_strict(args_template) {
        Ok(tokens) => tokens,
        Err(e) => {
            let trimmed_args = args_template.trim();
            let command_line = if trimmed_args.is_empty() {
                format_preview_arg(cmd)
            } else {
                format!("{} {trimmed_args}", format_preview_arg(cmd))
            };
            return CommandPreview {
                command_line,
                stdin_summary: None,
                warning: Some(e.to_string()),
                severity: PreviewSeverity::Error,
            };
        }
    };
    let resolved = fill(&raw_args, ctx, Some("<req_file>"), Some("<res_file>"));
    let mut parts = Vec::with_capacity(resolved.len() + 1);
    parts.push(format_preview_arg(cmd));
    for arg in &resolved {
        parts.push(format_preview_arg(arg));
    }
    let command_line = parts.join(" ");

    let mut warnings: Vec<String> = Vec::new();
    let has_target = !ctx.url.trim().is_empty();
    if !has_target {
        warnings.push("Enter a target URL or pick a recent exchange before running.".to_string());
    }

    let stdin_summary = match tool.stdin_mode {
        ToolStdinMode::None => None,
        ToolStdinMode::RawRequest => {
            if ctx.request.is_empty() {
                warnings.push(
                    "Target has no captured request; stdin will be empty. Pick a recent exchange to populate it."
                        .to_string(),
                );
                Some("Raw request (empty)".to_string())
            } else {
                Some(format!("Raw request{}", source_suffix(source_id)))
            }
        }
        ToolStdinMode::RawResponse => {
            if ctx.response.is_empty() {
                warnings.push(
                    "Target has no captured response; stdin will be empty. Pick a recent exchange to populate it."
                        .to_string(),
                );
                Some("Raw response (empty)".to_string())
            } else {
                Some(format!("Raw response{}", source_suffix(source_id)))
            }
        }
        ToolStdinMode::JsonEnvelope => {
            if !has_target {
                Some("JSON envelope (no target)".to_string())
            } else if ctx.request.is_empty() && ctx.response.is_empty() {
                warnings.push(
                    "No captured exchange selected; JSON envelope will have empty request and response bodies."
                        .to_string(),
                );
                Some("JSON envelope (URL only)".to_string())
            } else {
                Some(format!("JSON envelope{}", source_suffix(source_id)))
            }
        }
    };

    let (wants_req, wants_res) = wants_files(args_template);
    if wants_req && ctx.request.is_empty() {
        warnings.push(
            "{req_file} will be empty; pick a recent exchange to supply a captured request."
                .to_string(),
        );
    }
    if wants_res && ctx.response.is_empty() {
        warnings.push(
            "{res_file} will be empty; pick a recent exchange to supply a captured response."
                .to_string(),
        );
    }

    let severity = if warnings.is_empty() {
        PreviewSeverity::Ok
    } else {
        PreviewSeverity::Warning
    };
    let warning = if warnings.is_empty() {
        None
    } else {
        Some(warnings.join(" "))
    };
    CommandPreview {
        command_line,
        stdin_summary,
        warning,
        severity,
    }
}

/// Preview the exact resolved command and stdin source for a standalone program.
pub fn preview_tool_command(
    tool: &ExternalTool,
    ctx: &ToolContext,
    source_id: Option<usize>,
) -> CommandPreview {
    preview_command_inner(tool, &tool.args, ctx, source_id)
}

pub mod terminal;
pub use terminal::{
    build_terminal_invocation, cleanup_detached_temp_files, launch_in_system_terminal,
    prepare_detached_temp_files, register_detached_temp_files, TargetOs, TerminalInvocation,
    TerminalLaunchSpec,
};

#[cfg(test)]
mod tests;
