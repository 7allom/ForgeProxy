//! Cross-platform native system terminal launcher ("Run in System Terminal" escape hatch)
//! and detached temporary file lifecycle management.

use super::{
    fill_with_files, format_command_line, hosts_file_contents, proxy_env_overrides, stdin_bytes,
    temp_file, unique_tag, urls_file_contents, wanted_files, ExternalTool, FillFiles, RunLog,
    RunOrigin, RunStatus, ToolContext,
};
use crate::tokenize::tokenize_strict;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

/// Operating system target for terminal invocation building (injectable for cross-platform tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    MacOs,
    Windows,
}

impl TargetOs {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

/// A resolved native terminal command ready to spawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub terminal_name: String,
    /// Optional launcher script `(path, content)` that must be written (executable on Unix)
    /// before spawning (used on macOS `open -a Terminal <script.command>`).
    pub launcher_script: Option<(PathBuf, String)>,
}

/// Ordered Linux terminal emulator fallbacks when `$TERMINAL` is unset or unavailable.
pub const LINUX_TERMINALS: &[&str] = &[
    "kitty",
    "alacritty",
    "wezterm",
    "konsole",
    "gnome-terminal",
    "xfce4-terminal",
    "xterm",
];

/// Quote an argument safely for POSIX `/bin/sh`.
pub fn posix_shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'+')
    }) {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// Quote an argument safely as a PowerShell single-quoted literal.
///
/// Doubles ASCII `'` as well as Unicode smart single quotes (`\u{2018}`..=`\u{201B}`), which
/// PowerShell also treats as single-quote string delimiters.
pub fn powershell_single_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(ch);
        }
        out.push(ch);
    }
    out.push('\'');
    out
}

/// Encode a PowerShell script as UTF-16LE base64 for `-EncodedCommand`, avoiding semicolon
/// splitting in `wt.exe` and command-line quoting issues on Windows.
pub fn encode_powershell_command(script: &str) -> String {
    let utf16_bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    forgeproxy_core::codec::base64_encode(&utf16_bytes, false, true)
}

/// Quote an argument safely for Windows `cmd.exe` (`/k` command line).
pub fn cmd_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if arg.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'\\' | b':')
    }) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                // Double preceding backslashes so trailing slashes do not escape the quote for
                // argv parsers, then emit `""` so `cmd.exe` closes and immediately reopens quotes
                // instead of toggling out of quote mode on embedded `"`.
                for _ in 0..backslashes * 2 {
                    out.push('\\');
                }
                backslashes = 0;
                out.push_str("\"\"");
            }
            '%' => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                // Break out of quotes around `%` so `cmd.exe` does not expand `%VAR%`.
                out.push_str("\"^%\"");
            }
            '\r' | '\n' => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(' ');
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    // Double trailing backslashes so they do not escape the closing quote.
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Build the POSIX `/bin/sh` wrapper script that prints the command, runs it, cleans up
/// temporary handoff files on exit (even on window close via `trap ... EXIT`), and waits
/// for Enter before closing the terminal.
pub fn build_posix_wrapper_script(
    program: &str,
    argv: &[String],
    stdin_file: Option<&Path>,
    cleanup_files: &[PathBuf],
    env_vars: &[(&str, String)],
) -> String {
    let mut script = String::new();
    if !cleanup_files.is_empty() {
        let rm_targets: Vec<String> = cleanup_files
            .iter()
            .map(|p| posix_shell_quote(&p.to_string_lossy()))
            .collect();
        script.push_str(&format!(
            "cleanup() {{ rm -f -- {}; }}\ntrap cleanup EXIT HUP INT TERM\n",
            rm_targets.join(" ")
        ));
    }
    for (k, v) in env_vars {
        script.push_str(&format!("export {k}={}\n", posix_shell_quote(v)));
    }
    let display_cmd = format_command_line(program, argv);
    script.push_str(&format!(
        "printf '$ %s\\n' {}\n",
        posix_shell_quote(&display_cmd)
    ));
    let mut cmd_parts = Vec::with_capacity(argv.len() + 1);
    cmd_parts.push(posix_shell_quote(program));
    for arg in argv {
        cmd_parts.push(posix_shell_quote(arg));
    }
    let mut run_line = cmd_parts.join(" ");
    if let Some(stdin) = stdin_file {
        run_line.push_str(" < ");
        run_line.push_str(&posix_shell_quote(&stdin.to_string_lossy()));
    }
    script.push_str(&format!(
        "{run_line}\nstatus=$?\nprintf '\\n[ForgeProxy] Process exited with status %d. Press Enter to close... ' \"$status\"\nread _\nexit \"$status\"\n"
    ));
    script
}

/// Build the PowerShell wrapper script for Windows Terminal / PowerShell.
pub fn build_powershell_wrapper_script(
    program: &str,
    argv: &[String],
    stdin_file: Option<&Path>,
    cleanup_files: &[PathBuf],
    env_vars: &[(&str, String)],
) -> String {
    let display_cmd = format_command_line(program, argv);
    let mut env_prefix = String::new();
    for (k, v) in env_vars {
        env_prefix.push_str(&format!("$env:{k} = {}; ", powershell_single_quote(v)));
    }
    let mut call_parts = Vec::with_capacity(argv.len() + 1);
    call_parts.push(format!("& {}", powershell_single_quote(program)));
    for arg in argv {
        call_parts.push(powershell_single_quote(arg));
    }
    let invocation = if let Some(stdin) = stdin_file {
        format!(
            "Get-Content -Raw -Path {} | {}",
            powershell_single_quote(&stdin.to_string_lossy()),
            call_parts.join(" ")
        )
    } else {
        call_parts.join(" ")
    };
    let cleanup = if cleanup_files.is_empty() {
        String::new()
    } else {
        let paths: Vec<String> = cleanup_files
            .iter()
            .map(|p| powershell_single_quote(&p.to_string_lossy()))
            .collect();
        format!(
            "Remove-Item -Force -ErrorAction SilentlyContinue -- {}",
            paths.join(", ")
        )
    };
    format!(
        "{env_prefix}Write-Host {}; try {{ {} }} finally {{ {} }}; Read-Host 'Press Enter to close'",
        powershell_single_quote(&format!("$ {display_cmd}")),
        invocation,
        cleanup
    )
}

/// Build the `cmd.exe` fallback wrapper command line for Windows.
pub fn build_cmd_wrapper_command(
    program: &str,
    argv: &[String],
    stdin_file: Option<&Path>,
    cleanup_files: &[PathBuf],
    env_vars: &[(&str, String)],
) -> String {
    let mut prefix = String::new();
    for (k, v) in env_vars {
        let safe_val = sanitize_cmd_set_value(v);
        prefix.push_str(&format!("set \"{k}={safe_val}\" & "));
    }
    let mut parts = Vec::with_capacity(argv.len() + 1);
    parts.push(cmd_quote(program));
    for arg in argv {
        parts.push(cmd_quote(arg));
    }
    let mut line = format!("{prefix}{}", parts.join(" "));
    if let Some(stdin) = stdin_file {
        line.push_str(" < ");
        line.push_str(&cmd_quote(&stdin.to_string_lossy()));
    }
    for path in cleanup_files {
        line.push_str(" & del /f /q ");
        line.push_str(&cmd_quote(&path.to_string_lossy()));
        line.push_str(" 2>nul");
    }
    line
}

fn linux_terminal_args(terminal_bin: &str, script: String) -> Vec<String> {
    let base = Path::new(terminal_bin)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(terminal_bin);
    match base {
        "gnome-terminal" => vec!["--".into(), "sh".into(), "-c".into(), script],
        "xfce4-terminal" => vec!["-x".into(), "sh".into(), "-c".into(), script],
        "wezterm" => vec!["start".into(), "--".into(), "sh".into(), "-c".into(), script],
        _ => vec!["-e".into(), "sh".into(), "-c".into(), script],
    }
}

/// Inputs for building a cross-platform native terminal invocation.
pub struct TerminalLaunchSpec<'a> {
    pub program: &'a str,
    pub argv: &'a [String],
    pub stdin_file: Option<&'a Path>,
    pub cleanup_files: &'a [PathBuf],
    pub env_vars: &'a [(&'static str, String)],
    pub macos_script_path: Option<&'a Path>,
    pub os: TargetOs,
    pub env_terminal: Option<&'a str>,
}

/// Build a cross-platform native terminal invocation without executing anything.
pub fn build_terminal_invocation(
    spec: &TerminalLaunchSpec<'_>,
    which: impl Fn(&str) -> bool,
) -> Result<TerminalInvocation, String> {
    let prog = spec.program.trim();
    if prog.is_empty() {
        return Err("No program executable is configured.".to_string());
    }
    match spec.os {
        TargetOs::Linux => {
            let script = build_posix_wrapper_script(
                prog,
                spec.argv,
                spec.stdin_file,
                spec.cleanup_files,
                spec.env_vars,
            );
            let chosen = spec
                .env_terminal
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .filter(|t| which(t))
                .map(str::to_string)
                .or_else(|| {
                    LINUX_TERMINALS
                        .iter()
                        .find(|t| which(t))
                        .map(|t| (*t).to_string())
                })
                .ok_or_else(|| {
                    "No supported system terminal emulator found (tried $TERMINAL, kitty, alacritty, wezterm, konsole, gnome-terminal, xfce4-terminal, xterm). Set $TERMINAL to your preferred terminal.".to_string()
                })?;
            let args = linux_terminal_args(&chosen, script);
            Ok(TerminalInvocation {
                terminal_name: chosen.clone(),
                program: chosen,
                args,
                launcher_script: None,
            })
        }
        TargetOs::MacOs => {
            let script_path = spec
                .macos_script_path
                .ok_or_else(|| "Missing macOS launcher script path.".to_string())?
                .to_path_buf();
            let mut all_cleanup = spec.cleanup_files.to_vec();
            all_cleanup.push(script_path.clone());
            let body = format!(
                "#!/bin/sh\n{}",
                build_posix_wrapper_script(
                    prog,
                    spec.argv,
                    spec.stdin_file,
                    &all_cleanup,
                    spec.env_vars,
                )
            );
            Ok(TerminalInvocation {
                program: "open".to_string(),
                args: vec![
                    "-a".to_string(),
                    "Terminal".to_string(),
                    script_path.to_string_lossy().into_owned(),
                ],
                terminal_name: "Terminal.app".to_string(),
                launcher_script: Some((script_path, body)),
            })
        }
        TargetOs::Windows => {
            let ps_script = build_powershell_wrapper_script(
                prog,
                spec.argv,
                spec.stdin_file,
                spec.cleanup_files,
                spec.env_vars,
            );
            let encoded = encode_powershell_command(&ps_script);
            if which("wt.exe") {
                let shell = if which("pwsh.exe") {
                    "pwsh.exe"
                } else {
                    "powershell.exe"
                };
                Ok(TerminalInvocation {
                    program: "wt.exe".to_string(),
                    args: vec![
                        "new-tab".into(),
                        "--".into(),
                        shell.into(),
                        "-NoLogo".into(),
                        "-EncodedCommand".into(),
                        encoded,
                    ],
                    terminal_name: "Windows Terminal".to_string(),
                    launcher_script: None,
                })
            } else if which("pwsh.exe") {
                Ok(TerminalInvocation {
                    program: "pwsh.exe".to_string(),
                    args: vec!["-NoLogo".into(), "-EncodedCommand".into(), encoded],
                    terminal_name: "PowerShell".to_string(),
                    launcher_script: None,
                })
            } else if which("powershell.exe") {
                Ok(TerminalInvocation {
                    program: "powershell.exe".to_string(),
                    args: vec!["-NoLogo".into(), "-EncodedCommand".into(), encoded],
                    terminal_name: "Windows PowerShell".to_string(),
                    launcher_script: None,
                })
            } else {
                let cmd_line = build_cmd_wrapper_command(
                    prog,
                    spec.argv,
                    spec.stdin_file,
                    spec.cleanup_files,
                    spec.env_vars,
                );
                Ok(TerminalInvocation {
                    program: "cmd.exe".to_string(),
                    args: vec!["/k".into(), cmd_line],
                    terminal_name: "Command Prompt".to_string(),
                    launcher_script: None,
                })
            }
        }
    }
}

/// Check whether `name` is an executable found on `PATH`.
pub fn command_on_path(name: &str) -> bool {
    let candidate = Path::new(name);
    if candidate.is_absolute() {
        return candidate.is_file();
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(name);
        if full.is_file() {
            return true;
        }
        #[cfg(windows)]
        if !name.contains('.') {
            for ext in ["exe", "cmd", "bat"] {
                if dir.join(format!("{name}.{ext}")).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

/// Registry of temporary handoff files created for detached system-terminal runs, so they
/// are NOT deleted right after spawning and are cleaned up on application exit if the
/// terminal wrapper has not already removed them.
fn detached_registry() -> &'static Mutex<Vec<PathBuf>> {
    static REGISTRY: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Vec::new()))
}

/// Register temp files created for a detached terminal run.
pub fn register_detached_temp_files(paths: impl IntoIterator<Item = PathBuf>) {
    let mut reg = detached_registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reg.extend(paths);
}

/// Remove any remaining detached terminal temp files (called on application exit).
pub fn cleanup_detached_temp_files() -> usize {
    let paths: Vec<PathBuf> = {
        let mut reg = detached_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *reg)
    };
    let mut removed = 0usize;
    for path in paths {
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Detached handoff file paths created for a native system terminal run.
#[derive(Clone, Debug, Default)]
pub struct DetachedTempFiles {
    pub req_file: Option<String>,
    pub res_file: Option<String>,
    pub urls_file: Option<String>,
    pub hosts_file: Option<String>,
    pub stdin_file: Option<PathBuf>,
    pub all_paths: Vec<PathBuf>,
}

/// Prepare temporary handoff files for a detached terminal run without wrapping them in
/// `StepFiles` so they outlive the spawn call.
pub fn prepare_detached_temp_files(
    tool: &ExternalTool,
    ctx: &ToolContext,
) -> Result<DetachedTempFiles, String> {
    let wanted = wanted_files(&tool.args);
    let mut created: Vec<PathBuf> = Vec::new();
    let cleanup_on_err = |paths: &[PathBuf]| {
        for p in paths {
            let _ = std::fs::remove_file(p);
        }
    };

    let req_file = if wanted.req {
        match temp_file("request", &ctx.request) {
            Ok(path) => {
                let s = path.to_string_lossy().into_owned();
                created.push(path);
                Some(s)
            }
            Err(e) => {
                cleanup_on_err(&created);
                return Err(format!(
                    "{}: couldn't write the request to a file: {e}",
                    tool.display_name()
                ));
            }
        }
    } else {
        None
    };

    let res_file = if wanted.res {
        match temp_file("response", &ctx.response) {
            Ok(path) => {
                let s = path.to_string_lossy().into_owned();
                created.push(path);
                Some(s)
            }
            Err(e) => {
                cleanup_on_err(&created);
                return Err(format!(
                    "{}: couldn't write the response to a file: {e}",
                    tool.display_name()
                ));
            }
        }
    } else {
        None
    };

    let urls_file = if wanted.urls {
        match temp_file("urls", &urls_file_contents(ctx)) {
            Ok(path) => {
                let s = path.to_string_lossy().into_owned();
                created.push(path);
                Some(s)
            }
            Err(e) => {
                cleanup_on_err(&created);
                return Err(format!(
                    "{}: couldn't write the URLs list to a file: {e}",
                    tool.display_name()
                ));
            }
        }
    } else {
        None
    };

    let hosts_file = if wanted.hosts {
        match temp_file("hosts", &hosts_file_contents(ctx)) {
            Ok(path) => {
                let s = path.to_string_lossy().into_owned();
                created.push(path);
                Some(s)
            }
            Err(e) => {
                cleanup_on_err(&created);
                return Err(format!(
                    "{}: couldn't write the hosts list to a file: {e}",
                    tool.display_name()
                ));
            }
        }
    } else {
        None
    };

    let stdin_file = if let Some(bytes) = stdin_bytes(tool, ctx) {
        let text = String::from_utf8_lossy(&bytes);
        match temp_file("stdin", &text) {
            Ok(path) => {
                created.push(path.clone());
                Some(path)
            }
            Err(e) => {
                cleanup_on_err(&created);
                return Err(format!(
                    "{}: couldn't write standard input to a file: {e}",
                    tool.display_name()
                ));
            }
        }
    } else {
        None
    };

    Ok(DetachedTempFiles {
        req_file,
        res_file,
        urls_file,
        hosts_file,
        stdin_file,
        all_paths: created,
    })
}

/// Launch a registered external tool in the user's native system terminal.
///
/// Temporary placeholder files (`{req_file}`, `{res_file}`, `{urls_file}`, `{hosts_file}`,
/// optional stdin file) are kept alive after spawning, deleted by the wrapper script when the
/// command exits, and also registered for cleanup on application exit.
pub fn launch_in_system_terminal(
    tool: &ExternalTool,
    ctx: &ToolContext,
    runs: &RunLog,
    events: &crate::events::Events,
) -> Result<u64, String> {
    let program = tool.command.trim();
    if program.is_empty() {
        return Err("Set a program executable before launching in a terminal.".to_string());
    }
    let raw_args = tokenize_strict(&tool.args)
        .map_err(|e| format!("{}: {e}", tool.display_name()))?;
    let mut detached = prepare_detached_temp_files(tool, ctx)?;
    let argv = fill_with_files(
        &raw_args,
        ctx,
        FillFiles {
            req_file: detached.req_file.as_deref(),
            res_file: detached.res_file.as_deref(),
            urls_file: detached.urls_file.as_deref(),
            hosts_file: detached.hosts_file.as_deref(),
        },
    );
    let env_vars = proxy_env_overrides(tool.route_via_proxy, ctx, |k| std::env::var(k).ok());

    let os = TargetOs::current();
    let macos_script_path = if os == TargetOs::MacOs {
        let dir = crate::paths::data_dir().join("tmp");
        crate::paths::create_private_dir(&dir)
            .map_err(|e| format!("couldn't prepare launcher directory: {e}"))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Some(dir.join(format!(
            "term-{}-{stamp}-{}.command",
            std::process::id(),
            unique_tag()
        )))
    } else {
        None
    };

    let env_terminal = std::env::var("TERMINAL").ok();
    let spec = TerminalLaunchSpec {
        program,
        argv: &argv,
        stdin_file: detached.stdin_file.as_deref(),
        cleanup_files: &detached.all_paths,
        env_vars: &env_vars,
        macos_script_path: macos_script_path.as_deref(),
        os,
        env_terminal: env_terminal.as_deref(),
    };
    let invocation = match build_terminal_invocation(&spec, command_on_path) {
        Ok(inv) => inv,
        Err(e) => {
            for p in &detached.all_paths {
                let _ = std::fs::remove_file(p);
            }
            return Err(e);
        }
    };

    if let Some((ref script_path, ref body)) = invocation.launcher_script {
        if let Err(e) = crate::paths::write_private(script_path, body.as_bytes()) {
            for p in &detached.all_paths {
                let _ = std::fs::remove_file(p);
            }
            return Err(format!("couldn't write terminal launcher script: {e}"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(script_path, std::fs::Permissions::from_mode(0o700));
        }
        detached.all_paths.push(script_path.clone());
    }

    let spawn_res = Command::new(&invocation.program)
        .args(&invocation.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    match spawn_res {
        Ok(_child) => {
            register_detached_temp_files(detached.all_paths);
            let id = runs.begin(
                &tool.display_name(),
                RunOrigin::Program(tool.name.trim().to_string()),
                ctx,
            );
            runs.set_command_line(id, &format_command_line(program, &argv));
            runs.append_stdout(
                id,
                &format!(
                    "Launched in system terminal ({}).\n",
                    invocation.terminal_name
                ),
            );
            runs.finish(id, RunStatus::Detached, None, 0);
            crate::events::log(
                events,
                format!(
                    "Launched {} in {}",
                    tool.display_name(),
                    invocation.terminal_name
                ),
            );
            Ok(id)
        }
        Err(e) => {
            for p in &detached.all_paths {
                let _ = std::fs::remove_file(p);
            }
            Err(format!(
                "Couldn't launch {} ({}): {e}",
                invocation.terminal_name, invocation.program
            ))
        }
    }
}

/// Inputs for building a zero-config interactive terminal invocation.
pub struct InteractiveTerminalSpec<'a> {
    pub target_summary: &'a str,
    pub env_vars: &'a [(&'static str, String)],
    pub cleanup_files: &'a [PathBuf],
    pub macos_script_path: Option<&'a Path>,
    pub os: TargetOs,
    pub env_terminal: Option<&'a str>,
}

/// Build the POSIX `/bin/sh` wrapper script for `Open in Terminal`: exports context variables,
/// prints a 2-line summary banner, spawns `"${SHELL:-/bin/sh}" -i` as a child (never `exec`),
/// and cleans up private temp files on exit or terminal close via `trap`.
pub fn build_interactive_posix_script(
    target_summary: &str,
    env_vars: &[(&str, String)],
    cleanup_files: &[PathBuf],
) -> String {
    let mut script = String::new();
    if !cleanup_files.is_empty() {
        let rm_targets: Vec<String> = cleanup_files
            .iter()
            .map(|p| posix_shell_quote(&p.to_string_lossy()))
            .collect();
        script.push_str(&format!(
            "cleanup() {{ rm -f -- {}; }}\ntrap cleanup EXIT HUP INT TERM\n",
            rm_targets.join(" ")
        ));
    }
    for (k, v) in env_vars {
        script.push_str(&format!("export {k}={}\n", posix_shell_quote(v)));
    }
    let exported: Vec<String> = env_vars.iter().map(|(k, _)| format!("${k}")).collect();
    script.push_str(&format!(
        "printf '[ForgeProxy] Target: %s\\n' {}\n",
        posix_shell_quote(target_summary)
    ));
    script.push_str(&format!(
        "printf '[ForgeProxy] Exported: %s\\n' {}\n",
        posix_shell_quote(&exported.join(" "))
    ));
    script.push_str("\"${SHELL:-/bin/sh}\" -i\n");
    script
}

/// Build the PowerShell wrapper script for `Open in Terminal` on Windows, running an interactive
/// shell inside `try { ... } finally { Remove-Item ... }`.
pub fn build_interactive_powershell_script(
    shell: &str,
    target_summary: &str,
    env_vars: &[(&str, String)],
    cleanup_files: &[PathBuf],
) -> String {
    let mut env_prefix = String::new();
    for (k, v) in env_vars {
        env_prefix.push_str(&format!("$env:{k} = {}; ", powershell_single_quote(v)));
    }
    let exported: Vec<String> = env_vars.iter().map(|(k, _)| format!("$env:{k}")).collect();
    let line1 = powershell_single_quote(&format!("[ForgeProxy] Target: {target_summary}"));
    let line2 = powershell_single_quote(&format!(
        "[ForgeProxy] Exported: {}",
        exported.join(" ")
    ));
    let cleanup = if cleanup_files.is_empty() {
        String::new()
    } else {
        let paths: Vec<String> = cleanup_files
            .iter()
            .map(|p| powershell_single_quote(&p.to_string_lossy()))
            .collect();
        format!(
            "Remove-Item -Force -ErrorAction SilentlyContinue -- {}",
            paths.join(", ")
        )
    };
    format!(
        "{env_prefix}Write-Host {line1}; Write-Host {line2}; try {{ & {} -NoLogo }} finally {{ {cleanup} }}",
        powershell_single_quote(shell)
    )
}

fn sanitize_cmd_set_value(val: &str) -> String {
    val.replace('"', "")
        .replace(['\r', '\n'], " ")
        .replace('%', "^%")
}

/// Build the `cmd.exe` fallback wrapper command for `Open in Terminal` on Windows.
pub fn build_interactive_cmd_command(
    target_summary: &str,
    env_vars: &[(&str, String)],
    cleanup_files: &[PathBuf],
) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in env_vars {
        let safe_val = sanitize_cmd_set_value(v);
        parts.push(format!("set \"{k}={safe_val}\""));
    }
    let exported: Vec<String> = env_vars.iter().map(|(k, _)| format!("%{k}%")).collect();
    let safe_target =
        target_summary.replace(['&', '|', '<', '>', '^', '(', ')', '"', '%', '\r', '\n'], " ");
    parts.push(format!("echo [ForgeProxy] Target: {safe_target}"));
    parts.push(format!("echo [ForgeProxy] Exported: {}", exported.join(" ")));
    parts.push("cmd.exe".to_string());
    for path in cleanup_files {
        parts.push(format!(
            "del /f /q {} 2>nul",
            cmd_quote(&path.to_string_lossy())
        ));
    }
    parts.join(" & ")
}

/// Build a cross-platform `Open in Terminal` invocation without executing anything.
pub fn build_interactive_terminal_invocation(
    spec: &InteractiveTerminalSpec<'_>,
    which: impl Fn(&str) -> bool,
) -> Result<TerminalInvocation, String> {
    match spec.os {
        TargetOs::Linux => {
            let script = build_interactive_posix_script(
                spec.target_summary,
                spec.env_vars,
                spec.cleanup_files,
            );
            let chosen = spec
                .env_terminal
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .filter(|t| which(t))
                .map(str::to_string)
                .or_else(|| {
                    LINUX_TERMINALS
                        .iter()
                        .find(|t| which(t))
                        .map(|t| (*t).to_string())
                })
                .ok_or_else(|| {
                    "No supported system terminal emulator found (tried $TERMINAL, kitty, alacritty, wezterm, konsole, gnome-terminal, xfce4-terminal, xterm). Set $TERMINAL to your preferred terminal.".to_string()
                })?;
            let args = linux_terminal_args(&chosen, script);
            Ok(TerminalInvocation {
                terminal_name: chosen.clone(),
                program: chosen,
                args,
                launcher_script: None,
            })
        }
        TargetOs::MacOs => {
            let script_path = spec
                .macos_script_path
                .ok_or_else(|| "Missing macOS launcher script path.".to_string())?
                .to_path_buf();
            let mut all_cleanup = spec.cleanup_files.to_vec();
            all_cleanup.push(script_path.clone());
            let body = format!(
                "#!/bin/sh\n{}",
                build_interactive_posix_script(spec.target_summary, spec.env_vars, &all_cleanup)
            );
            Ok(TerminalInvocation {
                program: "open".to_string(),
                args: vec![
                    "-a".to_string(),
                    "Terminal".to_string(),
                    script_path.to_string_lossy().into_owned(),
                ],
                terminal_name: "Terminal.app".to_string(),
                launcher_script: Some((script_path, body)),
            })
        }
        TargetOs::Windows => {
            if which("wt.exe") {
                let shell = if which("pwsh.exe") {
                    "pwsh.exe"
                } else {
                    "powershell.exe"
                };
                let ps_script = build_interactive_powershell_script(
                    shell,
                    spec.target_summary,
                    spec.env_vars,
                    spec.cleanup_files,
                );
                let encoded = encode_powershell_command(&ps_script);
                Ok(TerminalInvocation {
                    program: "wt.exe".to_string(),
                    args: vec![
                        "new-tab".into(),
                        "--".into(),
                        shell.into(),
                        "-NoLogo".into(),
                        "-EncodedCommand".into(),
                        encoded,
                    ],
                    terminal_name: "Windows Terminal".to_string(),
                    launcher_script: None,
                })
            } else if which("pwsh.exe") {
                let ps_script = build_interactive_powershell_script(
                    "pwsh.exe",
                    spec.target_summary,
                    spec.env_vars,
                    spec.cleanup_files,
                );
                let encoded = encode_powershell_command(&ps_script);
                Ok(TerminalInvocation {
                    program: "pwsh.exe".to_string(),
                    args: vec!["-NoLogo".into(), "-EncodedCommand".into(), encoded],
                    terminal_name: "PowerShell".to_string(),
                    launcher_script: None,
                })
            } else if which("powershell.exe") {
                let ps_script = build_interactive_powershell_script(
                    "powershell.exe",
                    spec.target_summary,
                    spec.env_vars,
                    spec.cleanup_files,
                );
                let encoded = encode_powershell_command(&ps_script);
                Ok(TerminalInvocation {
                    program: "powershell.exe".to_string(),
                    args: vec!["-NoLogo".into(), "-EncodedCommand".into(), encoded],
                    terminal_name: "Windows PowerShell".to_string(),
                    launcher_script: None,
                })
            } else {
                let cmd_line = build_interactive_cmd_command(
                    spec.target_summary,
                    spec.env_vars,
                    spec.cleanup_files,
                );
                Ok(TerminalInvocation {
                    program: "cmd.exe".to_string(),
                    args: vec!["/c".into(), cmd_line],
                    terminal_name: "Command Prompt".to_string(),
                    launcher_script: None,
                })
            }
        }
    }
}

/// Prepared handoff files and environment variables for `open_interactive_terminal`.
pub type InteractiveTerminalEnv = (String, Vec<(&'static str, String)>, Vec<PathBuf>);

/// Prepare private handoff files and environment variables for `open_interactive_terminal`.
pub fn prepare_interactive_terminal_env(
    ctx: &ToolContext,
) -> Result<InteractiveTerminalEnv, String> {
    let mut created: Vec<PathBuf> = Vec::new();
    let mut env_vars: Vec<(&'static str, String)> = Vec::new();
    let cleanup_on_err = |paths: &[PathBuf]| {
        for p in paths {
            let _ = std::fs::remove_file(p);
        }
    };

    let is_batch = !ctx.urls.is_empty() || !ctx.hosts.is_empty();
    let target_summary = if is_batch {
        let urls_body = urls_file_contents(ctx);
        let hosts_body = hosts_file_contents(ctx);
        let urls_path = match temp_file("urls", &urls_body) {
            Ok(p) => p,
            Err(e) => return Err(format!("couldn't write the URLs list to a file: {e}")),
        };
        let urls_str = urls_path.to_string_lossy().into_owned();
        created.push(urls_path);

        let hosts_path = match temp_file("hosts", &hosts_body) {
            Ok(p) => p,
            Err(e) => {
                cleanup_on_err(&created);
                return Err(format!("couldn't write the hosts list to a file: {e}"));
            }
        };
        let hosts_str = hosts_path.to_string_lossy().into_owned();
        created.push(hosts_path);

        env_vars.push(("URLS", urls_str));
        env_vars.push(("HOSTS", hosts_str));

        let url_count = urls_body.lines().filter(|l| !l.trim().is_empty()).count();
        let host_count = hosts_body.lines().filter(|l| !l.trim().is_empty()).count();
        format!("{url_count} URL(s), {host_count} host(s)")
    } else {
        if !ctx.url.trim().is_empty() {
            env_vars.push(("URL", ctx.url.trim().to_string()));
        }
        if !ctx.host.trim().is_empty() {
            env_vars.push(("HOST", ctx.host.trim().to_string()));
        }
        let req_path = match temp_file("request", &ctx.request) {
            Ok(p) => p,
            Err(e) => return Err(format!("couldn't write the request to a file: {e}")),
        };
        let req_str = req_path.to_string_lossy().into_owned();
        created.push(req_path);
        env_vars.push(("REQ", req_str));

        if !ctx.response.is_empty() {
            let res_path = match temp_file("response", &ctx.response) {
                Ok(p) => p,
                Err(e) => {
                    cleanup_on_err(&created);
                    return Err(format!("couldn't write the response to a file: {e}"));
                }
            };
            let res_str = res_path.to_string_lossy().into_owned();
            created.push(res_path);
            env_vars.push(("RES", res_str));
        }

        if !ctx.url.trim().is_empty() {
            ctx.url.trim().to_string()
        } else if !ctx.host.trim().is_empty() {
            ctx.host.trim().to_string()
        } else {
            "ForgeProxy exchange".to_string()
        }
    };

    if !ctx.proxy_url.trim().is_empty() {
        env_vars.push(("PROXY", ctx.proxy_url.trim().to_string()));
    }
    if !ctx.ca_cert_path.trim().is_empty() {
        env_vars.push(("CA_CERT", ctx.ca_cert_path.trim().to_string()));
    }

    Ok((target_summary, env_vars, created))
}

/// Open a zero-config interactive native terminal pre-populated with exported ForgeProxy
/// context variables (`$URL`, `$HOST`, `$REQ`, optional `$RES`, or batch `$URLS`/`$HOSTS`,
/// plus `$PROXY` and `$CA_CERT`) and automatic cleanup of private temp files on exit.
pub fn open_interactive_terminal(
    ctx: &ToolContext,
    events: &crate::events::Events,
) -> Result<String, String> {
    let (target_summary, env_vars, mut cleanup_files) = prepare_interactive_terminal_env(ctx)?;

    let os = TargetOs::current();
    let macos_script_path = if os == TargetOs::MacOs {
        let dir = crate::paths::data_dir().join("tmp");
        crate::paths::create_private_dir(&dir)
            .map_err(|e| format!("couldn't prepare launcher directory: {e}"))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        Some(dir.join(format!(
            "shell-{}-{stamp}-{}.command",
            std::process::id(),
            unique_tag()
        )))
    } else {
        None
    };

    let env_terminal = std::env::var("TERMINAL").ok();
    let spec = InteractiveTerminalSpec {
        target_summary: &target_summary,
        env_vars: &env_vars,
        cleanup_files: &cleanup_files,
        macos_script_path: macos_script_path.as_deref(),
        os,
        env_terminal: env_terminal.as_deref(),
    };
    let invocation = match build_interactive_terminal_invocation(&spec, command_on_path) {
        Ok(inv) => inv,
        Err(e) => {
            for p in &cleanup_files {
                let _ = std::fs::remove_file(p);
            }
            return Err(e);
        }
    };

    if let Some((ref script_path, ref body)) = invocation.launcher_script {
        if let Err(e) = crate::paths::write_private(script_path, body.as_bytes()) {
            for p in &cleanup_files {
                let _ = std::fs::remove_file(p);
            }
            return Err(format!("couldn't write terminal launcher script: {e}"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(script_path, std::fs::Permissions::from_mode(0o700));
        }
        cleanup_files.push(script_path.clone());
    }

    let spawn_res = Command::new(&invocation.program)
        .args(&invocation.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    match spawn_res {
        Ok(_child) => {
            register_detached_temp_files(cleanup_files);
            crate::events::log(
                events,
                format!(
                    "Opened interactive terminal ({}) for {target_summary}",
                    invocation.terminal_name
                ),
            );
            Ok(invocation.terminal_name)
        }
        Err(e) => {
            for p in &cleanup_files {
                let _ = std::fs::remove_file(p);
            }
            Err(format!(
                "Couldn't launch {} ({}): {e}",
                invocation.terminal_name, invocation.program
            ))
        }
    }
}
