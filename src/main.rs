#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! ForgeProxy: a native desktop and headless CLI web-testing workbench in Rust + egui.

use eframe::egui;
use forgeproxy_cli::cli;
use forgeproxy_tools::tooling;
use forgeproxy_ui::state::{App, Tab};

/// The window icon: the bundled logo when it decodes, otherwise a drawn fallback in the
/// theme's own colours — a cobalt square on neutral charcoal.
fn window_icon() -> egui::IconData {
    // the shipped logo, embedded so a moved binary still finds it
    if let Some((rgba, width, height)) = forgeproxy_ui::theme::decode_logo_rgba() {
        return egui::IconData { rgba, width, height };
    }
    fallback_icon()
}

/// A 32x32 icon drawn in code, in the theme's own colours: the neutral charcoal canvas, a
/// one-pixel border a shade above it, and the cobalt accent as a square at the centre. Used only
/// when the bundled logo cannot be decoded, so it needs no outside asset of its own.
fn fallback_icon() -> egui::IconData {
    const N: usize = 32;
    const CANVAS: [u8; 3] = [0x12, 0x12, 0x15];
    const EDGE: [u8; 3] = [0x2C, 0x2C, 0x33];
    const ACCENT: [u8; 3] = [0x4F, 0x7D, 0xF3];
    let mut rgba = Vec::with_capacity(N * N * 4);
    for y in 0..N {
        for x in 0..N {
            let rgb = if x == 0 || y == 0 || x == N - 1 || y == N - 1 {
                EDGE
            } else if (9..N - 9).contains(&x) && (9..N - 9).contains(&y) {
                ACCENT
            } else {
                CANVAS
            };
            rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 0xFF]);
        }
    }
    egui::IconData { rgba, width: N as u32, height: N as u32 }
}

#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    // SAFETY: AttachConsole is a standard kernel32 call with no pointer arguments or
    // aliasing preconditions; failing when launched without a parent console is benign.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() -> eframe::Result<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(all(windows, not(debug_assertions)))]
    if !raw_args.is_empty() {
        attach_parent_console();
    }
    let _ = tooling::sweep_stale_temp_files();
    let _ = forgeproxy_ui::project_app::sweep_orphaned_temporary_stores();
    // a subcommand (scan, intruder, repeat, proxy, sequence, decode) runs its own engine and
    // ends the process; anything else is the flat flags, exactly as before
    {
        let mut stdout = std::io::stdout();
        let mut out = cli::TerminalOut::stdout(&mut stdout);
        if let Some(code) = cli::run_subcommand(&raw_args, &mut out, &mut std::io::stderr()) {
            out.finish();
            std::process::exit(code);
        }
    }
    let opts = match cli::parse(raw_args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            eprintln!("Run with --help for the flags there are.");
            std::process::exit(cli::EXIT_FAILED);
        }
    };
    // settings.json is found through this, by the app and by an unattended run alike, so it is
    // set before anything reads it
    if let Some(dir) = &opts.config {
        std::env::set_var("FORGEPROXY_CONFIG_DIR", dir);
    }
    // whatever needs no window is done here, and the process ends with what it came to
    {
        let mut stdout = std::io::stdout();
        let mut out = cli::TerminalOut::stdout(&mut stdout);
        if let Some(code) = cli::run(&opts, &mut out, &mut std::io::stderr()) {
            out.finish();
            std::process::exit(code);
        }
    }

    let shot_path = opts.screenshot.clone();
    let start_tab = opts
        .tab
        .as_deref()
        .and_then(|n| Tab::ALL.into_iter().find(|t| t.label().eq_ignore_ascii_case(n)));
    let light = opts.light;
    let startup = opts.startup();
    if let Some(p) = &shot_path {
        if let Some(parent) = std::path::Path::new(p).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // A Wayland window that isn't visible (locked or hidden screen) gets no frame
        // callbacks, so the 120-frame capture would stall. Use X11 when it's available.
        if std::env::var_os("DISPLAY").is_some() {
            std::env::remove_var("WAYLAND_DISPLAY");
        }
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1460.0, 800.0])
            .with_title("ForgeProxy")
            .with_icon(window_icon()),
        vsync: shot_path.is_none(),
        ..Default::default()
    };
    eframe::run_native(
        "ForgeProxy",
        options,
        Box::new(move |cc| Ok(Box::new(App::new_with(cc, shot_path, start_tab, light, &startup)))),
    )
}
