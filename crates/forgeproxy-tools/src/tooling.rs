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

pub use crate::tokenize::{
    ExternalTool, FindingsFormat, TIMEOUT_RANGE, TokenizeError, ToolLaunchMode, ToolStdinMode,
    tokenize, tokenize_strict,
};

/// Every placeholder an argument template may carry, with what each one stands for.
///
/// Shown in the Automation tab's reference, and held by a test to matching what [`fill_with_files`]
/// replaces.
pub const PLACEHOLDERS: [(&str, &str); 11] = [
    ("{url}", "full request URL"),
    ("{origin}", "scheme and host (+ non-default port)"),
    ("{host}", "host name (+ port if present)"),
    ("{path}", "path and query"),
    ("{req_file}", "temporary file holding the raw request"),
    ("{res_file}", "temporary file holding the raw response"),
    ("{selection}", "selected text in the message editor"),
    ("{proxy}", "active ForgeProxy listener URL"),
    ("{ca_cert}", "path to ForgeProxy's CA certificate PEM"),
    ("{urls_file}", "temporary file with deduplicated target URLs"),
    ("{hosts_file}", "temporary file with deduplicated target hosts"),
];

/// What one message (or batch selection) is, for filling a template in.
#[derive(Clone, Debug, Default)]
pub struct ToolContext {
    pub url: String,
    pub origin: String,
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub method: String,
    pub path: String,
    pub request: String,
    pub response: String,
    pub selection: String,
    pub proxy_url: String,
    pub ca_cert_path: String,
    pub urls: Vec<String>,
    pub hosts: Vec<String>,
}

fn normalized_origin(url: &str) -> String {
    if let Some((scheme, host, port)) = crate::http::origin_of_url(url) {
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => 0,
        };
        let host_disp = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host
        };
        if port == default_port {
            format!("{scheme}://{host_disp}")
        } else {
            format!("{scheme}://{host_disp}:{port}")
        }
    } else {
        crate::http::origin_of(url)
    }
}

/// What one message is, for filling a program's argument template in.
pub fn tool_context(url: &str, request: &str, response: &str) -> ToolContext {
    let (scheme, host, path) = crate::http::url_parts(url);
    let port = crate::http::HttpTarget::parse_or_infer(url, request.as_bytes(), None)
        .port
        .to_string();
    let path = if path.is_empty() { "/".to_string() } else { path };
    let origin = normalized_origin(url);
    ToolContext {
        url: url.to_string(),
        origin,
        scheme,
        host,
        port,
        method: crate::http::request_method(request).unwrap_or_else(|| "GET".to_string()),
        path,
        request: request.to_string(),
        response: response.to_string(),
        selection: String::new(),
        proxy_url: String::new(),
        ca_cert_path: String::new(),
        urls: Vec::new(),
        hosts: Vec::new(),
    }
}

/// Optional temporary handoff file paths substituted into file placeholders.
#[derive(Clone, Copy, Debug, Default)]
pub struct FillFiles<'a> {
    pub req_file: Option<&'a str>,
    pub res_file: Option<&'a str>,
    pub urls_file: Option<&'a str>,
    pub hosts_file: Option<&'a str>,
}

/// Fill all placeholders in a single left-to-right pass so substituted values (such as a URL
/// containing `{req_file}` or `{path}`) are never re-expanded by later passes.
fn fill_one(arg: &str, ctx: &ToolContext, files: FillFiles<'_>) -> String {
    if !arg.contains('{') {
        return arg.to_string();
    }
    let static_tokens = [
        ("{url}", ctx.url.as_str()),
        ("{origin}", ctx.origin.as_str()),
        ("{host}", ctx.host.as_str()),
        ("{path}", ctx.path.as_str()),
        ("{req_file}", files.req_file.unwrap_or("")),
        ("{res_file}", files.res_file.unwrap_or("")),
        ("{selection}", ctx.selection.as_str()),
        ("{proxy}", ctx.proxy_url.as_str()),
        ("{ca_cert}", ctx.ca_cert_path.as_str()),
        ("{urls_file}", files.urls_file.unwrap_or("")),
        ("{hosts_file}", files.hosts_file.unwrap_or("")),
    ];
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some((tok, val)) = static_tokens.iter().find(|(t, _)| rest.starts_with(*t)) {
            let after = &rest[tok.len()..];
            // Avoid double slashes like `https://example.com//FUZZ` when `{url}` or `{origin}`
            // ends with `/` and the template immediately follows it with `/`.
            if matches!(*tok, "{url}" | "{origin}") && after.starts_with('/') && val.ends_with('/')
            {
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

/// Fill all placeholders in each argument, including batch handoff file placeholders.
///
/// Substitution is per argument, never across them: whatever a placeholder stands for becomes
/// part of one argument however many spaces or metacharacters it contains.
pub fn fill_with_files(args: &[String], ctx: &ToolContext, files: FillFiles<'_>) -> Vec<String> {
    args.iter().map(|arg| fill_one(arg, ctx, files)).collect()
}

/// Fill the placeholders in each argument, leaving the arguments themselves as they were.
pub fn fill(
    args: &[String],
    ctx: &ToolContext,
    req_file: Option<&str>,
    res_file: Option<&str>,
) -> Vec<String> {
    fill_with_files(
        args,
        ctx,
        FillFiles {
            req_file,
            res_file,
            ..Default::default()
        },
    )
}

/// Which temporary handoff files an argument template references.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WantedFiles {
    pub req: bool,
    pub res: bool,
    pub urls: bool,
    pub hosts: bool,
}

/// Check which temporary handoff files this template references.
pub fn wanted_files(args: &str) -> WantedFiles {
    WantedFiles {
        req: args.contains("{req_file}"),
        res: args.contains("{res_file}"),
        urls: args.contains("{urls_file}"),
        hosts: args.contains("{hosts_file}"),
    }
}

/// Does this template ask for the request or the response as a file?
pub fn wants_files(args: &str) -> (bool, bool) {
    let w = wanted_files(args);
    (w.req, w.res)
}

fn dedup_lines<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut out = String::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed) {
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out
}

pub(crate) fn urls_file_contents(ctx: &ToolContext) -> String {
    if !ctx.urls.is_empty() {
        dedup_lines(ctx.urls.iter().map(String::as_str))
    } else {
        dedup_lines(std::iter::once(ctx.url.as_str()))
    }
}

pub(crate) fn hosts_file_contents(ctx: &ToolContext) -> String {
    if !ctx.hosts.is_empty() {
        dedup_lines(ctx.hosts.iter().map(String::as_str))
    } else if !ctx.origin.trim().is_empty() {
        dedup_lines(std::iter::once(ctx.origin.as_str()))
    } else {
        dedup_lines(std::iter::once(ctx.host.as_str()))
    }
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
            || name.starts_with("urls-")
            || name.starts_with("hosts-")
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
    /// Launched in an external system terminal emulator (exit code is not tracked).
    Detached,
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
            RunStatus::Detached => "Detached",
            RunStatus::Failed => "Failed",
            RunStatus::TimedOut => "Timed out",
            RunStatus::Cancelled => "Cancelled",
        }
    }

    pub fn finished(self) -> bool {
        self != RunStatus::Running
    }

    pub fn as_store_str(self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::Succeeded => "succeeded",
            RunStatus::Detached => "detached",
            RunStatus::Failed => "failed",
            RunStatus::TimedOut => "timed_out",
            RunStatus::Cancelled => "cancelled",
        }
    }

    pub fn from_store_str(s: &str) -> RunStatus {
        match s {
            "succeeded" => RunStatus::Succeeded,
            "detached" => RunStatus::Detached,
            "timed_out" => RunStatus::TimedOut,
            "cancelled" => RunStatus::Cancelled,
            _ => RunStatus::Failed,
        }
    }
}

/// What a run was started from, so it can be started again. Held by name rather than by
/// index: the registry can be reordered between a run and a re-run of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunOrigin {
    Program(String),
}

/// Origin of a segment in [`ToolRun::combined_segments`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConsoleStream {
    Stdout,
    Stderr,
    /// ForgeProxy's own runner notes (pipeline step headers, warnings, truncation banners).
    Note,
}

/// One contiguous chunk in the chronological `Combined` console stream.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CombinedSegment {
    pub stream: ConsoleStream,
    pub text: String,
}

/// One execution, as the Automation tab's run history shows it.
#[derive(Clone, Debug)]
pub struct ToolRun {
    pub id: u64,
    /// Unix epoch timestamp in milliseconds when this run started.
    pub started_at: u64,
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
    /// Stream-tagged segments backing the Combined console tab (single source of truth).
    pub combined_segments: Vec<CombinedSegment>,
    /// Monotonic counter incremented whenever this run's output, status, or findings change.
    pub revision: u64,
    /// Logical byte offset dropped from the front of `combined_segments` by tail truncation.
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
    /// Whether this finished run has already been written to the active `.forge` project store.
    persisted: bool,
}

impl ToolRun {
    /// Convert this run into a [`forgeproxy_store::store::StoredToolRun`] for SQLite persistence.
    pub fn to_stored(&self) -> forgeproxy_store::store::StoredToolRun {
        let RunOrigin::Program(tool_name) = &self.origin;
        let output_segments_json =
            serde_json::to_string(&self.combined_segments).unwrap_or_else(|_| "[]".to_string());
        forgeproxy_store::store::StoredToolRun {
            id: self.id,
            started_at: self.started_at,
            label: self.label.clone(),
            tool_name: tool_name.clone(),
            target_url: self.target_url.clone(),
            command_line: self.command_line.clone(),
            status: self.status.as_store_str().to_string(),
            exit_code: self.exit_code,
            elapsed_ms: self.elapsed_ms.min(u64::MAX as u128) as u64,
            imported_count: self.imported_count,
            output_segments_json,
        }
    }

    /// Reconstruct a finished [`ToolRun`] from a persisted [`forgeproxy_store::store::StoredToolRun`].
    pub fn from_stored(stored: forgeproxy_store::store::StoredToolRun) -> Self {
        let combined_segments: Vec<CombinedSegment> =
            serde_json::from_str(&stored.output_segments_json).unwrap_or_default();
        let mut stdout = String::new();
        let mut stderr = String::new();
        for seg in &combined_segments {
            match seg.stream {
                ConsoleStream::Stdout => stdout.push_str(&seg.text),
                ConsoleStream::Stderr => stderr.push_str(&seg.text),
                ConsoleStream::Note => {}
            }
        }
        let command_lines = if stored.command_line.is_empty() {
            Vec::new()
        } else {
            vec![stored.command_line.clone()]
        };
        let ctx = tool_context(&stored.target_url, "", "");
        ToolRun {
            id: stored.id,
            started_at: stored.started_at,
            label: stored.label,
            target_url: stored.target_url,
            status: RunStatus::from_store_str(&stored.status),
            exit_code: stored.exit_code,
            elapsed_ms: stored.elapsed_ms as u128,
            command_line: stored.command_line,
            command_lines,
            stdout,
            stderr,
            combined_segments,
            revision: 1,
            combined_dropped: 0,
            stdout_pending_cr: false,
            stderr_pending_cr: false,
            combined_pending_cr: false,
            imported_count: stored.imported_count,
            imported: Vec::new(),
            pending_findings: Vec::new(),
            cancel: Arc::new(AtomicBool::new(false)),
            origin: RunOrigin::Program(stored.tool_name),
            context: ctx,
            persisted: true,
        }
    }
    /// Derive plain combined output text on demand from [`Self::combined_segments`].
    pub fn combined_text(&self) -> String {
        let total_len: usize = self.combined_segments.iter().map(|s| s.text.len()).sum();
        let mut out = String::with_capacity(total_len);
        for seg in &self.combined_segments {
            out.push_str(&seg.text);
        }
        out
    }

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
        format_run_status(self.status, self.exit_code)
    }

    pub fn meta(&self) -> ToolRunMeta {
        ToolRunMeta {
            id: self.id,
            label: self.label.clone(),
            target_url: self.target_url.clone(),
            status: self.status,
            exit_code: self.exit_code,
            elapsed_ms: self.elapsed_ms,
            imported_count: self.imported_count,
        }
    }
}

/// Lightweight per-run metadata for UI history tables without cloning stdout/stderr buffers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolRunMeta {
    pub id: u64,
    pub label: String,
    pub target_url: String,
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u128,
    pub imported_count: usize,
}

impl ToolRunMeta {
    pub fn elapsed_text(&self) -> String {
        if self.elapsed_ms < 1000 {
            format!("{} ms", self.elapsed_ms)
        } else {
            format!("{:.1} s", self.elapsed_ms as f64 / 1000.0)
        }
    }

    pub fn status_text(&self) -> String {
        format_run_status(self.status, self.exit_code)
    }
}

fn format_run_status(status: RunStatus, exit_code: Option<i32>) -> String {
    match (status, exit_code) {
        (RunStatus::Succeeded, _) => RunStatus::Succeeded.label().to_string(),
        (RunStatus::Detached, _) => RunStatus::Detached.label().to_string(),
        (s, Some(code)) if s.finished() => format!("{} ({code})", s.label()),
        (s, _) => s.label().to_string(),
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

/// Environment variable overrides to route a tool through ForgeProxy's active listener and
/// trust its root CA certificate, without overriding explicit user environment variables.
pub fn proxy_env_overrides(
    route_via_proxy: bool,
    ctx: &ToolContext,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Vec<(&'static str, String)> {
    if !route_via_proxy {
        return Vec::new();
    }
    let mut vars = Vec::with_capacity(4);
    let proxy = ctx.proxy_url.trim();
    if !proxy.is_empty() {
        for key in ["HTTP_PROXY", "HTTPS_PROXY"] {
            if env_lookup(key).is_none() {
                vars.push((key, proxy.to_string()));
            }
        }
    }
    let ca_cert = ctx.ca_cert_path.trim();
    if !ca_cert.is_empty() {
        for key in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"] {
            if env_lookup(key).is_none() {
                vars.push((key, ca_cert.to_string()));
            }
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
/// earlier segments are trimmed. Returns the net logical byte offset shift so headless streaming
/// can track how many bytes were dropped from the front.
fn trim_combined_segments(segments: &mut Vec<CombinedSegment>, max: usize) -> usize {
    let total: usize = segments.iter().map(|s| s.text.len()).sum();
    if total <= max {
        return 0;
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
    let mut dropped_bytes = 0usize;
    while drop_count < segments.len() && remaining > keep_budget {
        let len = segments[drop_count].text.len();
        if remaining - len >= keep_budget {
            remaining -= len;
            dropped_bytes += len;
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
            dropped_bytes += cut;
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
    if has_banner {
        dropped_bytes
    } else {
        dropped_bytes.saturating_sub(TRUNCATED_BANNER.len())
    }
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
            started_at: crate::http::now_ms(),
            label: label.to_string(),
            target_url: ctx.url.clone(),
            status: RunStatus::Running,
            exit_code: None,
            elapsed_ms: 0,
            command_line: String::new(),
            command_lines: Vec::new(),
            stdout: String::new(),
            stderr: String::new(),
            combined_segments: Vec::new(),
            revision: 0,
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
            persisted: false,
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

    /// Lightweight metadata for every run, newest first (avoids cloning output buffers per frame).
    pub fn snapshot_meta_rev(&self) -> Vec<ToolRunMeta> {
        self.guard().iter().rev().map(ToolRun::meta).collect()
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
            run.revision = run.revision.wrapping_add(1);
        });
    }

    pub fn append_stdout(&self, id: u64, text: &str) {
        self.with(id, |run| {
            append_terminal_text(&mut run.stdout, &mut run.stdout_pending_cr, text);
            keep_tail_within(&mut run.stdout, MAX_STREAM_KEPT);
            append_combined_segments(
                &mut run.combined_segments,
                &mut run.combined_pending_cr,
                ConsoleStream::Stdout,
                text,
            );
            run.combined_dropped +=
                trim_combined_segments(&mut run.combined_segments, MAX_STREAM_KEPT * 2);
            run.revision = run.revision.wrapping_add(1);
        });
    }

    pub fn append_stderr(&self, id: u64, text: &str) {
        self.with(id, |run| {
            append_terminal_text(&mut run.stderr, &mut run.stderr_pending_cr, text);
            keep_tail_within(&mut run.stderr, MAX_STREAM_KEPT);
            append_combined_segments(
                &mut run.combined_segments,
                &mut run.combined_pending_cr,
                ConsoleStream::Stderr,
                text,
            );
            run.combined_dropped +=
                trim_combined_segments(&mut run.combined_segments, MAX_STREAM_KEPT * 2);
            run.revision = run.revision.wrapping_add(1);
        });
    }

    /// A line the run itself has to say -- a step starting or ending -- into the Combined
    /// console stream only, keeping raw `stdout` clean for copying and inspection.
    pub fn note(&self, id: u64, line: &str) {
        let text = format!("\n{line}\n");
        self.with(id, |run| {
            append_combined_segments(
                &mut run.combined_segments,
                &mut run.combined_pending_cr,
                ConsoleStream::Note,
                &text,
            );
            run.combined_dropped +=
                trim_combined_segments(&mut run.combined_segments, MAX_STREAM_KEPT * 2);
            run.revision = run.revision.wrapping_add(1);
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
            run.revision = run.revision.wrapping_add(1);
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
            run.revision = run.revision.wrapping_add(1);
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

    /// Ask every active run to stop.
    pub fn cancel_all(&self) {
        let flags: Vec<Arc<AtomicBool>> = self
            .guard()
            .iter()
            .filter(|r| !r.status.finished())
            .map(|r| r.cancel.clone())
            .collect();
        for flag in flags {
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

    /// Collect finished runs that have not yet been persisted to the active `.forge` store
    /// (and have no pending findings awaiting drain), marking them as persisted.
    pub fn take_finished_unpersisted(&self) -> Vec<forgeproxy_store::store::StoredToolRun> {
        let mut out = Vec::new();
        for run in self.guard().iter_mut() {
            if run.status.finished() && !run.persisted && run.pending_findings.is_empty() {
                run.persisted = true;
                out.push(run.to_stored());
            }
        }
        out
    }

    /// Replace the run history with runs hydrated from a `.forge` project store, advancing
    /// the next-id counter past any loaded run id so new runs never collide.
    pub fn replace_with_persisted(&self, stored: Vec<forgeproxy_store::store::StoredToolRun>) {
        let mut max_id = 0u64;
        let mut loaded = VecDeque::with_capacity(stored.len().min(MAX_RUNS));
        for item in stored {
            max_id = max_id.max(item.id);
            while loaded.len() >= MAX_RUNS {
                loaded.pop_front();
            }
            loaded.push_back(ToolRun::from_stored(item));
        }
        {
            let mut runs = self.guard();
            *runs = loaded;
        }
        self.next
            .fetch_max(max_id.saturating_add(1).max(1), Ordering::Relaxed);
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

    let wanted = wanted_files(&tool.args);
    let mut temps = StepFiles(Vec::new());
    let mut path_of = |tag: &str, body: &str| -> Result<String, String> {
        let path = temp_file(tag, body).map_err(|e| e.to_string())?;
        let text = path.to_string_lossy().into_owned();
        temps.0.push(path);
        Ok(text)
    };
    let req_file = match wanted.req.then(|| path_of("request", &ctx.request)) {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => {
            return failed(format!(
                "{}: couldn't write the request to a file: {e}",
                tool.name
            ))
        }
        None => None,
    };
    let res_file = match wanted.res.then(|| path_of("response", &ctx.response)) {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => {
            return failed(format!(
                "{}: couldn't write the response to a file: {e}",
                tool.name
            ))
        }
        None => None,
    };
    let urls_file = match wanted
        .urls
        .then(|| path_of("urls", &urls_file_contents(ctx)))
    {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => {
            return failed(format!(
                "{}: couldn't write the URLs list to a file: {e}",
                tool.name
            ))
        }
        None => None,
    };
    let hosts_file = match wanted
        .hosts
        .then(|| path_of("hosts", &hosts_file_contents(ctx)))
    {
        Some(Ok(path)) => Some(path),
        Some(Err(e)) => {
            return failed(format!(
                "{}: couldn't write the hosts list to a file: {e}",
                tool.name
            ))
        }
        None => None,
    };

    let argv = fill_with_files(
        &raw_args,
        ctx,
        FillFiles {
            req_file: req_file.as_deref(),
            res_file: res_file.as_deref(),
            urls_file: urls_file.as_deref(),
            hosts_file: hosts_file.as_deref(),
        },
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
    configure_process_group(&mut cmd);
    if tool.findings_format.is_enabled() {
        cmd.env_remove("FORCE_COLOR")
            .env_remove("CLICOLOR_FORCE");
    } else {
        for (k, v) in color_env_overrides(false, |key| std::env::var(key).ok()) {
            cmd.env(k, v);
        }
    }
    for (k, v) in proxy_env_overrides(tool.route_via_proxy, ctx, |key| std::env::var(key).ok()) {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => return failed(format_spawn_error(&tool.display_name(), &program, &e)),
    };
    #[cfg(windows)]
    let mut job_guard = win_job::JobGuard::attach(&child);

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
            #[cfg(windows)]
            if let Some(job) = job_guard.as_mut() {
                job.terminate();
            }
            #[cfg(unix)]
            kill_process_group(child.id());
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

fn configure_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    if pid > 0 && pid <= i32::MAX as u32 {
        // SAFETY: `pid` is the positive process-group leader created via `CommandExt::process_group(0)`,
        // so `-pid` targets only this spawned tool's process group.
        unsafe {
            let _ = kill(-(pid as i32), SIGKILL);
        }
    }
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    type Handle = *mut c_void;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(security_attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(object: Handle) -> i32;
    }

    pub(super) struct JobGuard(Handle);

    // SAFETY: Win32 job object handles are kernel handles safe to move across threads.
    unsafe impl Send for JobGuard {}

    impl JobGuard {
        pub(super) fn attach(child: &Child) -> Option<Self> {
            // SAFETY: Creating an unnamed job object with null security attributes is valid.
            let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if job.is_null() {
                return None;
            }
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `job` is a valid handle and `info` matches `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
            let ok_set = unsafe {
                SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok_set == 0 {
                // SAFETY: `job` is a valid handle returned by `CreateJobObjectW`.
                unsafe { CloseHandle(job) };
                return None;
            }
            let proc_handle = child.as_raw_handle();
            // SAFETY: Both `job` and `proc_handle` are valid kernel handles for the live child.
            let ok_assign = unsafe { AssignProcessToJobObject(job, proc_handle) };
            if ok_assign == 0 {
                // SAFETY: `job` is a valid handle returned by `CreateJobObjectW`.
                unsafe { CloseHandle(job) };
                return None;
            }
            Some(Self(job))
        }

        pub(super) fn terminate(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid job handle owned by this guard.
                unsafe {
                    TerminateJobObject(self.0, 1);
                    CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            self.terminate();
        }
    }
}

/// Read a step's output as a findings document and leave what it reports for the issue store.
fn import_step_findings(
    format: FindingsFormat,
    outcome: &StepOutcome,
    ctx: &ToolContext,
    runs: &RunLog,
    id: u64,
) {
    match parse_findings_with_format(format, &outcome.stdout, ctx) {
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
    if tool.findings_format.is_enabled() {
        import_step_findings(tool.findings_format, &outcome, ctx, runs, id);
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
    /// Completed run record ready for SQLite persistence when `--project` is supplied.
    pub stored_run: Option<forgeproxy_store::store::StoredToolRun>,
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
    let never = std::sync::atomic::AtomicBool::new(false);
    run_tool_streaming_cancellable(tool, ctx, &never, out)
}

/// Like [`run_tool_streaming`], forwarding `stop` (e.g. Ctrl+C) to [`RunLog::request_cancel`] so
/// child processes are terminated and temporary `StepFiles` are cleaned up promptly.
pub fn run_tool_streaming_cancellable(
    tool: &ExternalTool,
    ctx: &ToolContext,
    stop: &std::sync::atomic::AtomicBool,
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
    stream_until_done(&runs, id, worker, stop, out)
}

/// Pass run `id`'s output on to `out` until it has finished, then say what it came to.
fn stream_until_done(
    runs: &RunLog,
    id: u64,
    worker: std::thread::JoinHandle<()>,
    stop: &std::sync::atomic::AtomicBool,
    out: &mut dyn std::io::Write,
) -> HeadlessOutcome {
    // Logical byte position already passed on from `run.combined_text()`, accounting for tail trimming.
    let mut sent_total = 0usize;
    let mut cancel_sent = false;
    let mut pass_on = |run: &ToolRun, out: &mut dyn std::io::Write| {
        let combined = run.combined_text();
        let logical_end = run.combined_dropped.saturating_add(combined.len());
        if logical_end <= sent_total {
            return;
        }
        let mut start = sent_total.saturating_sub(run.combined_dropped);
        if start > combined.len() {
            start = combined.len();
        }
        while start > 0 && !combined.is_char_boundary(start) {
            start -= 1;
        }
        if combined.len() > start {
            let _ = out.write_all(&combined.as_bytes()[start..]);
            let _ = out.flush();
        }
        sent_total = logical_end;
    };
    loop {
        if !cancel_sent && stop.load(std::sync::atomic::Ordering::SeqCst) {
            runs.request_cancel(id);
            cancel_sent = true;
        }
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
    let findings: Vec<Finding> = runs
        .take_findings()
        .into_iter()
        .flat_map(|(_, f)| f)
        .collect();
    match run {
        Some(run) => {
            let mut stored = run.to_stored();
            stored.imported_count = findings.len();
            HeadlessOutcome {
                status: run.status,
                exit_code: run.exit_code,
                elapsed_ms: run.elapsed_ms,
                findings,
                stored_run: Some(stored),
            }
        }
        // the record cannot go missing (nothing clears it here), but a lost run is a failed
        // one rather than a silent success
        None => HeadlessOutcome {
            status: RunStatus::Failed,
            exit_code: None,
            elapsed_ms: 0,
            findings,
            stored_run: None,
        },
    }
}

/// Say in the event log how a run went, as the "Send to" menus always did.
fn report(events: &crate::events::Events, label: &str, status: RunStatus, exit_code: Option<i32>) {
    let note = match (status, exit_code) {
        (RunStatus::Succeeded, _) => format!("{label} finished"),
        (RunStatus::Detached, _) => format!("{label} launched in system terminal"),
        (RunStatus::TimedOut, _) => format!("{label} was stopped: it ran out of time"),
        (RunStatus::Cancelled, _) => format!("{label} was stopped"),
        (_, Some(code)) => format!("{label} exited with status {code}"),
        (_, None) => format!("{label} did not run"),
    };
    match status {
        RunStatus::Succeeded | RunStatus::Detached => crate::events::log(events, note),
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
fn parse_severity_including_fp(name: &str) -> Severity {
    match name.trim().to_ascii_lowercase().as_str() {
        "false positive" | "false_positive" | "falsepositive" => Severity::FalsePositive,
        _ => Severity::from_name(name),
    }
}

fn parse_highlights_array(val: Option<&serde_json::Value>) -> Vec<(usize, usize)> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|pair| {
                    let pair = pair.as_array()?;
                    if pair.len() != 2 {
                        return None;
                    }
                    let start = usize::try_from(pair[0].as_u64()?).ok()?;
                    let end = usize::try_from(pair[1].as_u64()?).ok()?;
                    Some((start, end))
                })
                .collect()
        })
        .unwrap_or_default()
}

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
    Ok(parse_json_finding_items(items, ctx))
}

fn parse_forge_report_json(text: &str, ctx: &ToolContext) -> Result<Vec<Finding>, String> {
    let doc: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("the output is not JSON ({e})"))?;
    let items = doc
        .as_object()
        .and_then(|map| map.get("issues"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| "the object has no \"issues\" list".to_string())?;
    Ok(parse_json_finding_items(items, ctx))
}

fn parse_json_finding_items(items: &[serde_json::Value], ctx: &ToolContext) -> Vec<Finding> {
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
        let (scheme, host, path) = if let Some(u) = text_of("url") {
            crate::http::url_parts(u)
        } else if fields.contains_key("host") || fields.contains_key("path") || fields.contains_key("scheme") {
            let s = fields
                .get("scheme")
                .and_then(|v| v.as_str())
                .map(|v| v.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let h = fields
                .get("host")
                .and_then(|v| v.as_str())
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            let p = fields
                .get("path")
                .and_then(|v| v.as_str())
                .map(|v| v.trim().to_string())
                .unwrap_or_default();
            if s.is_empty() && h.is_empty() && p.is_empty() && !fallback_url.is_empty() {
                crate::http::url_parts(fallback_url)
            } else {
                (s, h, p)
            }
        } else {
            crate::http::url_parts(fallback_url)
        };
        let severity = text_of("severity").map_or(Severity::Info, parse_severity_including_fp);
        let original_severity = text_of("original_severity")
            .map(parse_severity_including_fp)
            .or_else(|| (severity != Severity::FalsePositive).then_some(severity));
        let severity_override = text_of("severity_override").map(parse_severity_including_fp);
        let request = fields
            .get("request")
            .and_then(|v| v.as_str())
            .unwrap_or(ctx.request.as_str())
            .to_string();
        let response = fields
            .get("response")
            .and_then(|v| v.as_str())
            .unwrap_or(ctx.response.as_str())
            .to_string();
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
            severity,
            original_severity,
            severity_override,
            confidence: text_of("confidence").map_or(Confidence::Firm, Confidence::from_name),
            scheme,
            host,
            method: text_of("method")
                .map(|m| m.to_ascii_uppercase())
                .unwrap_or_default(),
            path,
            detail: text_of("detail")
                .or_else(|| text_of("description"))
                .unwrap_or_default()
                .to_string(),
            remediation: text_of("remediation").unwrap_or_default().to_string(),
            // a finding that names no exchange of its own belongs to the one the run was
            // started on, which is the only one it can have been about
            request,
            response,
            point: text_of("point").unwrap_or_default().to_string(),
            payload: text_of("payload").unwrap_or_default().to_string(),
            status: text_of("status").map_or(
                crate::findings::FindingStatus::New,
                crate::findings::FindingStatus::from_name,
            ),
            notes: fields
                .get("notes")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            req_highlights: parse_highlights_array(fields.get("req_highlights")),
            resp_highlights: parse_highlights_array(fields.get("resp_highlights")),
            entry_id: fields
                .get("entry_id")
                .and_then(|v| v.as_u64())
                .and_then(|id| usize::try_from(id).ok()),
        });
    }
    out
}


/// Dispatch findings parsing according to [`FindingsFormat`].
pub fn parse_findings_with_format(
    format: FindingsFormat,
    text: &str,
    ctx: &ToolContext,
) -> Result<Vec<Finding>, String> {
    match format {
        FindingsFormat::None => Ok(Vec::new()),
        FindingsFormat::ForgeJson => parse_findings(text, ctx),
        FindingsFormat::Sarif => parse_sarif_findings(text, ctx),
        FindingsFormat::NucleiJsonl => parse_nuclei_jsonl_findings(text, ctx),
    }
}

/// Auto-detect the findings format (SARIF 2.1.0, ForgeJSON, or Nuclei JSONL) and parse it
/// using the existing format-specific parsers.
pub fn parse_findings_auto(
    text: &str,
    ctx: &ToolContext,
) -> Result<(FindingsFormat, Vec<Finding>), String> {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err("the file is empty".to_string());
    }
    let looks_like_nuclei = |obj: &serde_json::Map<String, serde_json::Value>| -> bool {
        obj.contains_key("template-id")
            || obj.contains_key("matched-at")
            || obj.get("info").is_some_and(|v| v.is_object())
    };
    if let Ok(doc) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(obj) = doc.as_object() {
            if obj.get("runs").and_then(|v| v.as_array()).is_some() {
                return parse_sarif_findings(trimmed, ctx).map(|f| (FindingsFormat::Sarif, f));
            }
            if obj.get("findings").and_then(|v| v.as_array()).is_some() {
                return parse_findings(trimmed, ctx).map(|f| (FindingsFormat::ForgeJson, f));
            }
            if obj.get("issues").and_then(|v| v.as_array()).is_some() {
                return parse_forge_report_json(trimmed, ctx)
                    .map(|f| (FindingsFormat::ForgeJson, f));
            }
            if looks_like_nuclei(obj) {
                return parse_nuclei_jsonl_findings(trimmed, ctx)
                    .map(|f| (FindingsFormat::NucleiJsonl, f));
            }
            return Err(
                "unrecognized JSON findings format (expected SARIF 2.1.0, ForgeJSON, or Nuclei JSONL)"
                    .to_string(),
            );
        }
        if doc.is_array() {
            return parse_findings(trimmed, ctx).map(|f| (FindingsFormat::ForgeJson, f));
        }
        return Err(
            "unrecognized JSON findings format (expected SARIF 2.1.0, ForgeJSON, or Nuclei JSONL)"
                .to_string(),
        );
    }

    let has_nuclei_line = trimmed.lines().any(|line| {
        let line = line.trim();
        !line.is_empty()
            && serde_json::from_str::<serde_json::Value>(line)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .is_some_and(|obj| looks_like_nuclei(&obj))
    });
    if has_nuclei_line {
        return parse_nuclei_jsonl_findings(trimmed, ctx).map(|f| (FindingsFormat::NucleiJsonl, f));
    }

    Err(
        "unrecognized findings format (expected SARIF 2.1.0, ForgeJSON, or Nuclei JSONL)"
            .to_string(),
    )
}

/// Extract a CWE numeric ID from any string containing `CWE-<digits>` (case-insensitive),
/// such as `"CWE-79"`, `"external/cwe/cwe-89"`, or `"cwe-200"`.
fn cwe_from_text(s: &str) -> Option<u32> {
    let lower = s.to_ascii_lowercase();
    let idx = lower.find("cwe-")?;
    let rest = &lower[idx + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn cwe_from_value_or_array(v: &serde_json::Value) -> Option<u32> {
    match v {
        serde_json::Value::Number(_) => cwe_of(v),
        serde_json::Value::String(s) => cwe_of(v).or_else(|| cwe_from_text(s)),
        serde_json::Value::Array(items) => items.iter().find_map(cwe_from_value_or_array),
        _ => None,
    }
}

fn sarif_severity(
    result: &serde_json::Map<String, serde_json::Value>,
    rule: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Severity {
    let sec_score = result
        .get("properties")
        .and_then(|p| p.get("security-severity"))
        .or_else(|| {
            rule.and_then(|r| r.get("properties"))
                .and_then(|p| p.get("security-severity"))
        })
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
        });
    if let Some(score) = sec_score {
        return if score >= 9.0 {
            Severity::Critical
        } else if score >= 7.0 {
            Severity::High
        } else if score >= 4.0 {
            Severity::Medium
        } else if score > 0.0 {
            Severity::Low
        } else {
            Severity::Info
        };
    }
    let level = result
        .get("level")
        .and_then(|v| v.as_str())
        .or_else(|| {
            rule.and_then(|r| r.get("defaultConfiguration"))
                .and_then(|c| c.get("level"))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.trim().to_ascii_lowercase());
    match level.as_deref() {
        Some("error") => Severity::High,
        Some("warning") => Severity::Medium,
        Some("note") => Severity::Low,
        _ => Severity::Info,
    }
}

fn sarif_cwe(
    result: &serde_json::Map<String, serde_json::Value>,
    rule: Option<&serde_json::Map<String, serde_json::Value>>,
) -> u32 {
    let from_props = |obj: &serde_json::Map<String, serde_json::Value>| -> Option<u32> {
        let props = obj.get("properties")?.as_object()?;
        props
            .get("cwe")
            .and_then(cwe_from_value_or_array)
            .or_else(|| props.get("tags").and_then(cwe_from_value_or_array))
    };
    let from_taxa = |obj: &serde_json::Map<String, serde_json::Value>| -> Option<u32> {
        obj.get("taxa")?.as_array()?.iter().find_map(|t| {
            t.get("id")
                .and_then(cwe_from_value_or_array)
                .or_else(|| t.get("name").and_then(cwe_from_value_or_array))
        })
    };
    let from_relationships = |obj: &serde_json::Map<String, serde_json::Value>| -> Option<u32> {
        obj.get("relationships")?.as_array()?.iter().find_map(|rel| {
            rel.get("target")
                .and_then(|t| t.get("id"))
                .and_then(cwe_from_value_or_array)
        })
    };
    from_taxa(result)
        .or_else(|| from_props(result))
        .or_else(|| rule.and_then(from_relationships))
        .or_else(|| rule.and_then(from_props))
        .unwrap_or(crate::findings::NO_CWE)
}

/// Parse a SARIF 2.1.0 document (`runs[].results[]` + `tool.driver.rules[]`) into ForgeProxy findings.
pub fn parse_sarif_findings(text: &str, ctx: &ToolContext) -> Result<Vec<Finding>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("the program wrote nothing on its standard output".to_string());
    }
    let doc: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("the output is not valid SARIF JSON ({e})"))?;
    let runs = doc
        .get("runs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "the SARIF document has no \"runs\" array".to_string())?;

    let fallback_url = ctx.url.trim();
    let mut out = Vec::new();
    for run in runs {
        let mut rules: std::collections::HashMap<&str, &serde_json::Map<String, serde_json::Value>> =
            std::collections::HashMap::new();
        if let Some(driver_rules) = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("rules"))
            .and_then(|r| r.as_array())
        {
            for r in driver_rules {
                if let Some(obj) = r.as_object() {
                    if let Some(id) = obj.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                        rules.insert(id, obj);
                    }
                }
            }
        }
        let Some(results) = run.get("results").and_then(|v| v.as_array()) else {
            continue;
        };
        for item in results {
            let Some(res) = item.as_object() else {
                continue;
            };
            let rule_id = res
                .get("ruleId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let rule = rule_id.and_then(|id| rules.get(id).copied());

            let msg_text = res
                .get("message")
                .and_then(|m| {
                    m.get("text")
                        .or_else(|| m.get("markdown"))
                        .and_then(|v| v.as_str())
                })
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let rule_short = rule.and_then(|r| {
                r.get("shortDescription")
                    .and_then(|d| d.get("text"))
                    .and_then(|v| v.as_str())
                    .or_else(|| r.get("name").and_then(|v| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });

            let props = res.get("properties").and_then(|v| v.as_object());
            let prop_str = |key: &str| -> Option<&str> { props.and_then(|p| p.get(key)).and_then(|v| v.as_str()) };
            let prop_nonempty = |key: &str| -> Option<&str> {
                prop_str(key).map(str::trim).filter(|s| !s.is_empty())
            };

            let Some(title) = prop_nonempty("name").or(rule_short).or(msg_text).or(rule_id) else {
                continue;
            };

            let detail = prop_str("detail")
                .map(str::to_string)
                .unwrap_or_else(|| {
                    msg_text
                        .or_else(|| {
                            rule.and_then(|r| {
                                r.get("fullDescription")
                                    .and_then(|d| d.get("text"))
                                    .and_then(|v| v.as_str())
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                            })
                        })
                        .unwrap_or_default()
                        .to_string()
                });

            let remediation = prop_str("remediation")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| {
                    rule.and_then(|r| {
                        r.get("help")
                            .and_then(|h| h.get("text").or_else(|| h.get("markdown")))
                            .or_else(|| r.get("helpUri"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_default()
                    .to_string()
                });

            let loc_uri = res
                .get("locations")
                .and_then(|v| v.as_array())
                .and_then(|locs| locs.first())
                .and_then(|loc| loc.get("physicalLocation"))
                .and_then(|pl| pl.get("artifactLocation"))
                .and_then(|al| al.get("uri"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let (uri_scheme, uri_host, uri_path) = match loc_uri {
                Some(u) if u.starts_with("http://") || u.starts_with("https://") => {
                    crate::http::url_parts(u)
                }
                _ => crate::http::url_parts(fallback_url),
            };
            let has_prop_host = prop_nonempty("host").is_some();
            let host = prop_nonempty("host").map(str::to_string).unwrap_or(uri_host);
            let path = if has_prop_host {
                prop_str("path").map(|s| s.trim().to_string()).unwrap_or_default()
            } else {
                prop_nonempty("path").map(str::to_string).unwrap_or(uri_path)
            };
            let scheme = match prop_str("scheme") {
                Some(s) => s.trim().to_ascii_lowercase(),
                None => uri_scheme,
            };
            let point = match prop_str("point") {
                Some(s) => s.trim().to_string(),
                None => match loc_uri {
                    Some(u) if !u.starts_with("http://") && !u.starts_with("https://") => {
                        u.to_string()
                    }
                    _ => String::new(),
                },
            };
            let severity = prop_nonempty("severity")
                .map(parse_severity_including_fp)
                .unwrap_or_else(|| sarif_severity(res, rule));
            let original_severity = prop_nonempty("original_severity")
                .map(parse_severity_including_fp)
                .or_else(|| (severity != Severity::FalsePositive).then_some(severity));
            let severity_override = prop_nonempty("severity_override").map(parse_severity_including_fp);

            out.push(Finding {
                cwe: sarif_cwe(res, rule),
                name: title.to_string(),
                severity,
                original_severity,
                severity_override,
                confidence: prop_nonempty("confidence")
                    .map_or(Confidence::Firm, Confidence::from_name),
                scheme,
                host,
                method: prop_nonempty("method")
                    .map(|m| m.to_ascii_uppercase())
                    .unwrap_or_default(),
                path,
                detail,
                remediation,
                request: prop_str("request")
                    .map(str::to_string)
                    .unwrap_or_else(|| ctx.request.clone()),
                response: prop_str("response")
                    .map(str::to_string)
                    .unwrap_or_else(|| ctx.response.clone()),
                point,
                payload: prop_str("payload")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                status: prop_nonempty("status").map_or(
                    crate::findings::FindingStatus::New,
                    crate::findings::FindingStatus::from_name,
                ),
                notes: prop_str("notes").map(str::to_string).unwrap_or_default(),
                req_highlights: parse_highlights_array(props.and_then(|p| p.get("req_highlights"))),
                resp_highlights: parse_highlights_array(
                    props.and_then(|p| p.get("resp_highlights")),
                ),
                entry_id: props
                    .and_then(|p| p.get("entry_id"))
                    .and_then(|v| v.as_u64())
                    .and_then(|id| usize::try_from(id).ok()),
            });
        }
    }
    Ok(out)
}

/// Parse Nuclei line-delimited JSON (`-jsonl`) output into ForgeProxy findings.
///
/// Tolerates stray non-JSON banner/log lines as long as at least one valid JSON object line
/// is present; returns an error if the output is empty or contains no valid JSON lines.
pub fn parse_nuclei_jsonl_findings(text: &str, ctx: &ToolContext) -> Result<Vec<Finding>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("the program wrote nothing on its standard output".to_string());
    }
    let fallback_url = ctx.url.trim();
    let mut out = Vec::new();
    let mut parsed_any_json = false;

    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        parsed_any_json = true;

        let info = obj.get("info").and_then(|v| v.as_object());
        fn str_field<'a>(
            map: &'a serde_json::Map<String, serde_json::Value>,
            key: &str,
        ) -> Option<&'a str> {
            map.get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        }

        let Some(title) = info
            .and_then(|i| str_field(i, "name"))
            .or_else(|| str_field(obj, "template-id"))
            .or_else(|| str_field(obj, "name"))
        else {
            continue;
        };

        let severity = info
            .and_then(|i| str_field(i, "severity"))
            .map(Severity::from_name)
            .unwrap_or(Severity::Info);

        let raw_target = str_field(obj, "matched-at")
            .or_else(|| str_field(obj, "url"))
            .or_else(|| str_field(obj, "host"))
            .unwrap_or(fallback_url);
        let normalized_url: std::borrow::Cow<'_, str> = if raw_target.is_empty() {
            std::borrow::Cow::Borrowed(fallback_url)
        } else if raw_target.contains("://") {
            std::borrow::Cow::Borrowed(raw_target)
        } else if raw_target.starts_with('/') {
            if !ctx.origin.trim().is_empty() {
                std::borrow::Cow::Owned(format!(
                    "{}{}",
                    ctx.origin.trim_end_matches('/'),
                    raw_target
                ))
            } else {
                std::borrow::Cow::Borrowed(fallback_url)
            }
        } else {
            // Bare hostname (e.g. DNS/network Nuclei templates with `"matched-at": "example.com"`)
            std::borrow::Cow::Owned(format!("https://{raw_target}"))
        };
        let (scheme, host, path) = crate::http::url_parts(&normalized_url);

        let cwe = info
            .and_then(|i| i.get("classification"))
            .and_then(|c| c.get("cwe-id"))
            .and_then(cwe_from_value_or_array)
            .unwrap_or(crate::findings::NO_CWE);

        let mut detail_parts: Vec<String> = Vec::new();
        if let Some(desc) = info.and_then(|i| str_field(i, "description")) {
            detail_parts.push(desc.to_string());
        }
        if let Some(tid) = str_field(obj, "template-id") {
            detail_parts.push(format!("Template: {tid}"));
        }
        if let Some(matcher) = str_field(obj, "matcher-name") {
            detail_parts.push(format!("Matcher: {matcher}"));
        }
        let detail = detail_parts.join("\n");

        let remediation = info
            .and_then(|i| str_field(i, "remediation"))
            .unwrap_or_default()
            .to_string();

        let request = str_field(obj, "request")
            .unwrap_or(ctx.request.as_str())
            .to_string();
        let response = str_field(obj, "response")
            .unwrap_or(ctx.response.as_str())
            .to_string();
        let method = request
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().next())
            .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()))
            .map(|m| m.to_ascii_uppercase())
            .unwrap_or_default();

        out.push(Finding {
            cwe,
            name: title.to_string(),
            severity,
            original_severity: Some(severity),
            confidence: Confidence::Firm,
            scheme,
            host,
            method,
            path,
            detail,
            remediation,
            request,
            response,
            ..Default::default()
        });
    }

    if !parsed_any_json {
        return Err("the output contains no valid Nuclei JSONL objects".to_string());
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
    pub launch_mode: ToolLaunchMode,
    pub edit_before_run: bool,
    pub route_via_proxy: bool,
    pub findings_format: FindingsFormat,
    pub timeout_secs: u64,
}

impl ToolPreset {
    /// Materialize this preset as an editable [`ExternalTool`].
    pub fn to_tool(&self) -> ExternalTool {
        ExternalTool {
            name: self.name.to_string(),
            description: self.description.to_string(),
            command: self.command.to_string(),
            args: self.args.to_string(),
            stdin_mode: self.stdin_mode,
            launch_mode: self.launch_mode,
            edit_before_run: self.edit_before_run,
            route_via_proxy: self.route_via_proxy,
            findings_format: self.findings_format,
            timeout_secs: self.timeout_secs,
        }
    }
}

/// Curated starter presets so new users immediately see how Program, Arguments, proxy routing,
/// and findings ingestion work together without starting from an empty form.
pub const STARTER_PRESETS: [ToolPreset; 5] = [
    ToolPreset {
        id: "nuclei",
        name: "nuclei: Template scan",
        description: "Run nuclei template checks against the target URL and import JSONL findings.",
        command: "nuclei",
        args: "-u {url} -jsonl -silent",
        stdin_mode: ToolStdinMode::None,
        launch_mode: ToolLaunchMode::Console,
        edit_before_run: false,
        route_via_proxy: true,
        findings_format: FindingsFormat::NucleiJsonl,
        timeout_secs: 120,
    },
    ToolPreset {
        id: "ffuf",
        name: "ffuf: Path discovery",
        description: "Run ffuf path discovery against the target origin in a system terminal.",
        command: "ffuf",
        args: "-u {origin}/FUZZ -w ",
        stdin_mode: ToolStdinMode::None,
        launch_mode: ToolLaunchMode::Terminal,
        edit_before_run: true,
        route_via_proxy: true,
        findings_format: FindingsFormat::None,
        timeout_secs: 120,
    },
    ToolPreset {
        id: "sqlmap",
        name: "sqlmap: Request check",
        description: "Run sqlmap in batch mode against the captured raw request file via ForgeProxy.",
        command: "sqlmap",
        args: "-r {req_file} --batch --proxy {proxy}",
        stdin_mode: ToolStdinMode::None,
        launch_mode: ToolLaunchMode::Console,
        edit_before_run: true,
        route_via_proxy: false,
        findings_format: FindingsFormat::None,
        timeout_secs: 180,
    },
    ToolPreset {
        id: "jq",
        name: "jq: Pretty-print exchange",
        description: "Pretty-print the selected exchange's JSON envelope on standard input.",
        command: "jq",
        args: ".",
        stdin_mode: ToolStdinMode::JsonEnvelope,
        launch_mode: ToolLaunchMode::Console,
        edit_before_run: false,
        route_via_proxy: false,
        findings_format: FindingsFormat::None,
        timeout_secs: 30,
    },
    ToolPreset {
        id: "curl",
        name: "curl: Replay request",
        description: "Replay the target URL with response headers through ForgeProxy using curl.",
        command: "curl",
        args: "-i -s -x {proxy} {url}",
        stdin_mode: ToolStdinMode::None,
        launch_mode: ToolLaunchMode::Console,
        edit_before_run: false,
        route_via_proxy: false,
        findings_format: FindingsFormat::None,
        timeout_secs: 30,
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
    let resolved = fill_with_files(
        &raw_args,
        ctx,
        FillFiles {
            req_file: Some("<req_file>"),
            res_file: Some("<res_file>"),
            urls_file: Some("<urls_file>"),
            hosts_file: Some("<hosts_file>"),
        },
    );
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

    let wanted = wanted_files(args_template);
    if wanted.req && ctx.request.is_empty() {
        warnings.push(
            "{req_file} will be empty; pick a recent exchange to supply a captured request."
                .to_string(),
        );
    }
    if wanted.res && ctx.response.is_empty() {
        warnings.push(
            "{res_file} will be empty; pick a recent exchange to supply a captured response."
                .to_string(),
        );
    }
    if wanted.urls && ctx.urls.is_empty() && ctx.url.trim().is_empty() {
        warnings.push("{urls_file} will be empty; select a target or batch first.".to_string());
    }
    if wanted.hosts
        && ctx.hosts.is_empty()
        && ctx.origin.trim().is_empty()
        && ctx.host.trim().is_empty()
    {
        warnings.push("{hosts_file} will be empty; select a target or batch first.".to_string());
    }
    if args_template.contains("{proxy}") && ctx.proxy_url.trim().is_empty() {
        warnings.push(
            "{proxy} is empty because the ForgeProxy listener is currently stopped.".to_string(),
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
    build_interactive_terminal_invocation, build_terminal_invocation, cleanup_detached_temp_files,
    launch_in_system_terminal, open_interactive_terminal, prepare_detached_temp_files,
    register_detached_temp_files, DetachedTempFiles, InteractiveTerminalSpec, TargetOs,
    TerminalInvocation, TerminalLaunchSpec,
};

#[cfg(test)]
mod tests;
