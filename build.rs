//! Embed the Windows application icon into `forgeproxy.exe` without extra build dependencies.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=packaging/windows/forgeproxy.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(e) => {
            println!("cargo:warning=CARGO_MANIFEST_DIR unset ({e}); skipping Windows icon");
            return;
        }
    };
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(e) => {
            println!("cargo:warning=OUT_DIR unset ({e}); skipping Windows icon");
            return;
        }
    };

    let ico = manifest_dir.join("packaging").join("windows").join("forgeproxy.ico");
    if !ico.is_file() {
        println!("cargo:warning=missing Windows icon at {}; skipping embedding", ico.display());
        return;
    }

    let rc_path = out_dir.join("forgeproxy.rc");
    let escaped_ico = ico.to_string_lossy().replace('\\', "\\\\");
    let rc_contents = format!("1 ICON \"{escaped_ico}\"\n");
    if let Err(e) = std::fs::write(&rc_path, rc_contents) {
        println!("cargo:warning=failed to write {}: {e}", rc_path.display());
        return;
    }

    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let compiled = if env == "gnu" {
        compile_with_windres(&rc_path, &out_dir, &arch)
    } else {
        compile_with_rc(&rc_path, &out_dir, &arch)
    };

    match compiled {
        Ok(Some(res_path)) => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Ok(None) => {
            println!("cargo:warning=no Windows resource compiler (rc.exe/windres) found; skipping icon");
        }
        Err(e) => {
            println!("cargo:warning=Windows resource compilation failed: {e}");
        }
    }
}

fn compile_with_rc(rc_path: &Path, out_dir: &Path, arch: &str) -> Result<Option<PathBuf>, String> {
    let Some(rc_exe) = find_rc_exe(arch) else {
        return Ok(None);
    };
    let res_path = out_dir.join("forgeproxy.res");
    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg(format!("/fo{}", res_path.display()))
        .arg(rc_path)
        .status()
        .map_err(|e| format!("failed to launch {}: {e}", rc_exe.display()))?;
    if !status.success() {
        return Err(format!("{} exited with {status}", rc_exe.display()));
    }
    Ok(Some(res_path))
}

fn compile_with_windres(
    rc_path: &Path,
    out_dir: &Path,
    arch: &str,
) -> Result<Option<PathBuf>, String> {
    let candidates: &[&str] = match arch {
        "x86_64" => &["x86_64-w64-mingw32-windres", "windres"],
        "aarch64" => &["aarch64-w64-mingw32-windres", "windres"],
        _ => &["i686-w64-mingw32-windres", "windres"],
    };
    let Some(tool) = candidates.iter().find(|name| tool_exists(name)) else {
        return Ok(None);
    };
    let obj_path = out_dir.join("forgeproxy_res.o");
    let status = Command::new(tool)
        .arg("-i")
        .arg(rc_path)
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(&obj_path)
        .status()
        .map_err(|e| format!("failed to launch {tool}: {e}"))?;
    if !status.success() {
        return Err(format!("{tool} exited with {status}"));
    }
    Ok(Some(obj_path))
}

fn find_rc_exe(arch: &str) -> Option<PathBuf> {
    if tool_exists("rc.exe") {
        return Some(PathBuf::from("rc.exe"));
    }
    let sdk_arch = match arch {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Some(base) = std::env::var_os(var) else {
            continue;
        };
        let bin_dir = PathBuf::from(base).join("Windows Kits").join("10").join("bin");
        let Ok(entries) = std::fs::read_dir(&bin_dir) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver in versions {
            let candidate = ver.join(sdk_arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn tool_exists(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}
