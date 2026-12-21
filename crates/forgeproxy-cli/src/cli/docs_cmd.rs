use super::*;

// ---- docs ----------------------------------------------------------------

const DOCS_USAGE: &str = "\
forgeproxy docs [PAGE] [options]

Install the bundled offline manual locally and open it in the default web browser.

Arguments:
  PAGE                   Optional manual chapter slug (for example: index, cli, proxy).
                         Defaults to index.

Options:
  --no-open              Install the manual and print its path without launching a browser.
  --dir <path>           Install the manual under this root directory instead of the default
                         application data directory.
  -h, --help             Print this help text and exit.
";

pub fn sub_docs(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    sub_docs_with(args, out, err, forgeproxy_manual::open_url)
}

pub(super) fn sub_docs_with(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    launch: impl FnOnce(&str) -> std::io::Result<()>,
) -> i32 {
    let parsed = match SubArgs::parse(args, &["--dir"], &["--no-open"], &[]) {
        Ok(p) => p,
        Err(e) => return refuse(err, &e),
    };
    if parsed.help {
        let _ = write!(out, "{DOCS_USAGE}");
        return EXIT_OK;
    }
    if parsed.positionals.len() > 1 {
        return refuse(err, "docs accepts at most one PAGE argument.");
    }

    let slug = match parsed.positionals.first() {
        Some(p) => {
            if forgeproxy_manual::page(p).is_none() {
                let valid = forgeproxy_manual::slugs().join(", ");
                let _ = writeln!(err, "Unknown manual page: {p}");
                let _ = writeln!(err, "Available pages: {valid}");
                return EXIT_FAILED;
            }
            p.as_str()
        }
        None => "index",
    };

    let installed = if let Some(dir) = parsed.value("--dir") {
        forgeproxy_manual::install(Path::new(dir))
    } else {
        forgeproxy_manual::install_default()
    };

    let dir = match installed {
        Ok(d) => d,
        Err(e) => {
            let _ = writeln!(err, "Failed to install the offline manual: {e}");
            return EXIT_FAILED;
        }
    };

    let file_path = dir.join(format!("{slug}.html"));
    let _ = writeln!(out, "Manual: {}", file_path.display());

    if !parsed.has("--no-open") {
        let url = forgeproxy_manual::file_url(&file_path);
        if let Err(e) = launch(&url) {
            let _ = writeln!(
                err,
                "Could not open a browser ({e}). Open the file above manually."
            );
        }
    }

    EXIT_OK
}
