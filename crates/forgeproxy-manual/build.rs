use pulldown_cmark::{CowStr, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const BOOK_TITLE: &str = "ForgeProxy Manual";

struct Chapter {
    title: String,
    number: Option<String>,
    md_rel: String,
    html_rel: String,
    depth: usize,
}

struct PageSection {
    id: String,
    title: String,
}

enum SummaryEntry {
    PartTitle(String),
    Chapter(usize),
}

struct SearchDoc {
    title: String,
    breadcrumbs: String,
    url: String,
    body: String,
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR")
            .map_err(|e| format!("failed to read CARGO_MANIFEST_DIR: {e}"))?,
    );
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| {
            format!(
                "failed to resolve workspace root from {}",
                manifest_dir.display()
            )
        })?
        .to_path_buf();
    let manual_dir = repo_root.join("docs").join("manual");
    let src_dir = manual_dir.join("src");
    let theme_dir = manual_dir.join("theme");

    println!("cargo:rerun-if-changed={}", src_dir.display());
    println!("cargo:rerun-if-changed={}", theme_dir.display());

    let out_dir = PathBuf::from(
        std::env::var("OUT_DIR").map_err(|e| format!("failed to read OUT_DIR: {e}"))?,
    );
    let site_dir = out_dir.join("manual-site");
    if site_dir.exists() {
        fs::remove_dir_all(&site_dir)
            .map_err(|e| format!("failed to clean {}: {e}", site_dir.display()))?;
    }
    fs::create_dir_all(&site_dir)
        .map_err(|e| format!("failed to create {}: {e}", site_dir.display()))?;

    let template_path = theme_dir.join("template.html");
    println!("cargo:rerun-if-changed={}", template_path.display());
    let template = fs::read_to_string(&template_path)
        .map_err(|e| format!("failed to read template {}: {e}", template_path.display()))?;

    let summary_path = src_dir.join("SUMMARY.md");
    println!("cargo:rerun-if-changed={}", summary_path.display());
    let summary_md = fs::read_to_string(&summary_path)
        .map_err(|e| format!("failed to read summary {}: {e}", summary_path.display()))?;

    let (entries, chapters) = parse_summary(&summary_md, &summary_path)?;
    if chapters.is_empty() {
        return Err(format!("no chapters found in {}", summary_path.display()).into());
    }

    // Rendered site map: relative site path -> bytes. BTreeMap guarantees sorted & unique order.
    let mut site_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut search_docs: Vec<SearchDoc> = Vec::new();

    for (idx, chapter) in chapters.iter().enumerate() {
        let md_path = src_dir.join(&chapter.md_rel);
        println!("cargo:rerun-if-changed={}", md_path.display());
        let markdown = fs::read_to_string(&md_path)
            .map_err(|e| format!("failed to read chapter {}: {e}", md_path.display()))?;

        let (content_html, chapter_docs, sections) =
            render_markdown(&markdown, &chapter.title, &chapter.html_rel);
        search_docs.extend(chapter_docs);

        let nav_html = render_nav(&entries, &chapters, idx, &sections);
        let prev = idx.checked_sub(1).and_then(|i| chapters.get(i));
        let next = chapters.get(idx + 1);

        let page_html = template
            .replace("{{title}}", &escape_html(&chapter.title))
            .replace("{{book_title}}", BOOK_TITLE)
            .replace("{{nav}}", &nav_html)
            .replace("{{content}}", &content_html)
            .replace("{{prev}}", &render_nav_link(prev, true, false))
            .replace("{{next}}", &render_nav_link(next, false, false))
            .replace("{{prev_wide}}", &render_nav_link(prev, true, true))
            .replace("{{next_wide}}", &render_nav_link(next, false, true));

        site_files.insert(chapter.html_rel.clone(), page_html.into_bytes());
    }

    let search_js = build_searchindex_js(&search_docs);
    site_files.insert("searchindex.js".to_string(), search_js.into_bytes());

    // Static assets from docs/manual/theme/
    collect_dir_assets(
        &theme_dir.join("vendor").join("css"),
        "css",
        &mut site_files,
    )?;
    collect_dir_assets(&theme_dir.join("vendor").join("js"), "js", &mut site_files)?;
    collect_dir_assets(
        &theme_dir.join("vendor").join("searcher"),
        "searcher",
        &mut site_files,
    )?;
    collect_dir_assets(&theme_dir.join("assets"), "assets", &mut site_files)?;

    let forge_css_path = theme_dir.join("forge.css");
    println!("cargo:rerun-if-changed={}", forge_css_path.display());
    let forge_css = fs::read(&forge_css_path)
        .map_err(|e| format!("failed to read {}: {e}", forge_css_path.display()))?;
    site_files.insert("theme/forge.css".to_string(), forge_css);

    // Write all site files into $OUT_DIR/manual-site/ and generate manual_files.rs.
    let mut hasher = Sha256::new();
    let mut generated = String::from("static FILES: &[File] = &[\n");

    for (rel_path, bytes) in &site_files {
        hasher.update(rel_path.as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes);
        hasher.update([0u8]);

        let dest = site_dir.join(rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(&dest, bytes).map_err(|e| format!("failed to write {}: {e}", dest.display()))?;

        let _ = writeln!(
            generated,
            "    File {{ path: {rel_path:?}, bytes: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/manual-site/{rel_path}\")) }},"
        );
    }

    let digest = hasher.finalize();
    let mut fingerprint = String::with_capacity(8);
    for byte in &digest[..4] {
        let _ = write!(fingerprint, "{byte:02x}");
    }

    generated.push_str("];\n");
    let _ = writeln!(generated, "const FINGERPRINT: &str = {fingerprint:?};");

    let out_file = out_dir.join("manual_files.rs");
    fs::write(&out_file, generated)
        .map_err(|e| format!("failed to write {}: {e}", out_file.display()))?;

    Ok(())
}

fn collect_dir_assets(
    dir: &Path,
    prefix: &str,
    site_files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)
        .map_err(|e| format!("failed to read asset directory {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            entries.push(path);
        }
    }
    entries.sort();

    for path in entries {
        println!("cargo:rerun-if-changed={}", path.display());
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 asset filename: {}", path.display()))?;
        let rel = format!("{prefix}/{name}");
        let bytes =
            fs::read(&path).map_err(|e| format!("failed to read asset {}: {e}", path.display()))?;
        site_files.insert(rel, bytes);
    }
    Ok(())
}

fn parse_summary(
    summary_md: &str,
    summary_path: &Path,
) -> Result<(Vec<SummaryEntry>, Vec<Chapter>), Box<dyn Error>> {
    let mut entries = Vec::new();
    let mut chapters = Vec::new();
    let mut seen_html = HashSet::new();
    let mut top_num = 0usize;
    let mut sub_num = 0usize;

    for (line_no, raw_line) in summary_md.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(heading) = trimmed.strip_prefix("# ") {
            let heading = heading.trim();
            if !heading.eq_ignore_ascii_case("summary") && !heading.is_empty() {
                entries.push(SummaryEntry::PartTitle(heading.to_string()));
            }
            continue;
        }

        let indent = raw_line.len() - raw_line.trim_start_matches([' ', '\t']).len();
        let after_bullet = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .unwrap_or(trimmed);

        if let Some((title, target)) = parse_md_link(after_bullet) {
            if !target.ends_with(".md") || target.contains("..") || target.starts_with('/') {
                return Err(format!(
                    "invalid chapter target {target:?} on line {} of {}",
                    line_no + 1,
                    summary_path.display()
                )
                .into());
            }
            let html_rel = format!("{}.html", target.trim_end_matches(".md"));
            if !seen_html.insert(html_rel.clone()) {
                return Err(format!(
                    "duplicate chapter target {target:?} on line {} of {}",
                    line_no + 1,
                    summary_path.display()
                )
                .into());
            }
            let depth = usize::from(indent >= 2);
            let number = if target == "index.md" {
                None
            } else if depth == 0 {
                top_num += 1;
                sub_num = 0;
                Some(format!("{top_num}."))
            } else {
                sub_num += 1;
                Some(format!("{top_num}.{sub_num}."))
            };
            let idx = chapters.len();
            chapters.push(Chapter {
                title: title.to_string(),
                number,
                md_rel: target.to_string(),
                html_rel,
                depth,
            });
            entries.push(SummaryEntry::Chapter(idx));
        }
    }

    Ok((entries, chapters))
}

fn parse_md_link(s: &str) -> Option<(&str, &str)> {
    let rest = s.strip_prefix('[')?;
    let close_bracket = rest.find("](")?;
    let title = &rest[..close_bracket];
    let after = &rest[close_bracket + 2..];
    let close_paren = after.find(')')?;
    let target = after[..close_paren].trim();
    if title.is_empty() || target.is_empty() {
        return None;
    }
    Some((title, target))
}

fn render_markdown(
    markdown: &str,
    chapter_title: &str,
    html_rel: &str,
) -> (String, Vec<SearchDoc>, Vec<PageSection>) {
    let options = Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_HEADING_ATTRIBUTES
        | Options::ENABLE_FOOTNOTES;

    let raw_events: Vec<Event<'_>> = Parser::new_ext(markdown, options).collect();

    let mut out_events: Vec<Event<'_>> = Vec::with_capacity(raw_events.len());
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut sections: Vec<PageSection> = Vec::new();

    // Search document chunking per heading section.
    let mut docs: Vec<SearchDoc> = Vec::new();
    let mut cur_title = chapter_title.to_string();
    let mut cur_breadcrumbs = chapter_title.to_string();
    let mut cur_url = html_rel.to_string();
    let mut cur_body = String::new();

    let mut i = 0usize;
    while i < raw_events.len() {
        match &raw_events[i] {
            Event::Start(Tag::Heading {
                level,
                id,
                classes: _,
                attrs: _,
            }) => {
                // Collect events until End(TagEnd::Heading(_)).
                let mut inner_events = Vec::new();
                let mut heading_text = String::new();
                i += 1;
                while i < raw_events.len() {
                    match &raw_events[i] {
                        Event::End(TagEnd::Heading(_)) => {
                            i += 1;
                            break;
                        }
                        Event::Start(Tag::Table(_)) => {
                            out_events.push(Event::Html(CowStr::Borrowed(
                                "<div class=\"table-wrapper\">",
                            )));
                            out_events.push(raw_events[i].clone());
                            i += 1;
                        }
                        Event::End(TagEnd::Table) => {
                            out_events.push(raw_events[i].clone());
                            out_events.push(Event::Html(CowStr::Borrowed("</div>")));
                            i += 1;
                        }
                        ev => {
                            match ev {
                                Event::Text(t) | Event::Code(t) => heading_text.push_str(t),
                                Event::SoftBreak | Event::HardBreak => heading_text.push(' '),
                                _ => {}
                            }
                            inner_events.push(ev.clone());
                            i += 1;
                        }
                    }
                }

                let resolved_id = match id {
                    Some(explicit) if !explicit.is_empty() => {
                        let s = explicit.to_string();
                        used_ids.insert(s.clone());
                        s
                    }
                    _ => unique_slug(&heading_text, &mut used_ids),
                };

                // Flush previous search section if it has text.
                if !cur_body.trim().is_empty() {
                    docs.push(SearchDoc {
                        title: cur_title.clone(),
                        breadcrumbs: cur_breadcrumbs.clone(),
                        url: cur_url.clone(),
                        body: normalize_ws(&cur_body),
                    });
                    cur_body.clear();
                }

                if *level == HeadingLevel::H1 {
                    cur_title = heading_text.trim().to_string();
                    cur_breadcrumbs = chapter_title.to_string();
                    cur_url = html_rel.to_string();
                } else {
                    cur_title = heading_text.trim().to_string();
                    cur_breadcrumbs = format!("{chapter_title} \u{00bb} {}", cur_title);
                    cur_url = format!("{html_rel}#{resolved_id}");
                    if *level == HeadingLevel::H2 {
                        sections.push(PageSection {
                            id: resolved_id.clone(),
                            title: cur_title.clone(),
                        });
                    }
                }

                let mut inner_html = String::new();
                pulldown_cmark::html::push_html(&mut inner_html, inner_events.into_iter());
                let tag_name = heading_tag(*level);
                let heading_html = format!(
                    "<{tag_name} id=\"{id}\"><a class=\"header\" href=\"#{id}\">{inner_html}</a></{tag_name}>\n",
                    id = escape_html(&resolved_id),
                );
                out_events.push(Event::Html(CowStr::Boxed(heading_html.into_boxed_str())));
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                let rewritten = rewrite_md_href(dest_url);
                out_events.push(Event::Start(Tag::Link {
                    link_type: *link_type,
                    dest_url: CowStr::Boxed(rewritten.into_boxed_str()),
                    title: title.clone(),
                    id: id.clone(),
                }));
                i += 1;
            }
            Event::Start(Tag::Table(_)) => {
                out_events.push(Event::Html(CowStr::Borrowed(
                    "<div class=\"table-wrapper\">",
                )));
                out_events.push(raw_events[i].clone());
                i += 1;
            }
            Event::End(TagEnd::Table) => {
                out_events.push(raw_events[i].clone());
                out_events.push(Event::Html(CowStr::Borrowed("</div>")));
                i += 1;
            }
            ev => {
                match ev {
                    Event::Text(t) | Event::Code(t) => {
                        cur_body.push_str(t);
                        cur_body.push(' ');
                    }
                    Event::SoftBreak | Event::HardBreak => cur_body.push(' '),
                    _ => {}
                }
                out_events.push(ev.clone());
                i += 1;
            }
        }
    }

    if !cur_body.trim().is_empty() || docs.is_empty() {
        docs.push(SearchDoc {
            title: cur_title,
            breadcrumbs: cur_breadcrumbs,
            url: cur_url,
            body: normalize_ws(&cur_body),
        });
    }

    let mut html_out = String::new();
    pulldown_cmark::html::push_html(&mut html_out, out_events.into_iter());
    (html_out, docs, sections)
}

fn heading_tag(level: HeadingLevel) -> &'static str {
    match level {
        HeadingLevel::H1 => "h1",
        HeadingLevel::H2 => "h2",
        HeadingLevel::H3 => "h3",
        HeadingLevel::H4 => "h4",
        HeadingLevel::H5 => "h5",
        HeadingLevel::H6 => "h6",
    }
}

fn unique_slug(text: &str, used: &mut HashSet<String>) -> String {
    let mut base = String::new();
    let mut prev_dash = false;
    for ch in text.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !prev_dash && !base.is_empty() {
            base.push('-');
            prev_dash = true;
        }
    }
    let base = base.trim_end_matches('-');
    let base = if base.is_empty() { "section" } else { base };
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 1usize;
    loop {
        let candidate = format!("{base}-{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn rewrite_md_href(url: &str) -> String {
    if url.starts_with("http://") || url.starts_with("https://") || url.starts_with("mailto:") {
        return url.to_string();
    }
    if let Some((path, frag)) = url.split_once('#') {
        if let Some(stem) = path.strip_suffix(".md") {
            return format!("{stem}.html#{frag}");
        }
    } else if let Some(stem) = url.strip_suffix(".md") {
        return format!("{stem}.html");
    }
    url.to_string()
}

fn render_nav(
    entries: &[SummaryEntry],
    chapters: &[Chapter],
    current: usize,
    sections: &[PageSection],
) -> String {
    let mut out = String::from("<ol class=\"chapter\">");
    for (entry_idx, entry) in entries.iter().enumerate() {
        match entry {
            SummaryEntry::PartTitle(title) => {
                if entry_idx > 0 {
                    out.push_str("<li class=\"spacer\"></li>");
                }
                let _ = write!(out, "<li class=\"part-title\">{}</li>", escape_html(title));
            }
            SummaryEntry::Chapter(idx) => {
                let ch = &chapters[*idx];
                let item_class = match (ch.number.is_none(), ch.depth > 0) {
                    (true, _) => "chapter-item expanded affix",
                    (false, true) => "chapter-item expanded sub-chapter",
                    (false, false) => "chapter-item expanded",
                };
                let active = if *idx == current {
                    " class=\"active\""
                } else {
                    ""
                };
                let num_html = match &ch.number {
                    Some(n) => format!("<strong aria-hidden=\"true\">{}</strong> ", escape_html(n)),
                    None => String::new(),
                };
                let _ = write!(
                    out,
                    "<li class=\"{item_class}\"><a href=\"{href}\"{active}>{num_html}{title}</a>",
                    href = escape_html(&ch.html_rel),
                    title = escape_html(&ch.title),
                );
                if *idx == current && !sections.is_empty() {
                    out.push_str("<ol class=\"section on-this-page\">");
                    for sec in sections {
                        let _ = write!(
                            out,
                            "<li class=\"header-item\"><a href=\"#{id}\">{title}</a></li>",
                            id = escape_html(&sec.id),
                            title = escape_html(&sec.title),
                        );
                    }
                    out.push_str("</ol>");
                }
                out.push_str("</li>");
            }
        }
    }
    out.push_str("</ol>");
    out
}

fn render_nav_link(target: Option<&Chapter>, is_prev: bool, wide: bool) -> String {
    let Some(ch) = target else {
        return String::new();
    };
    let (rel, dir_class, label, key, svg_path) = if is_prev {
        (
            "prev",
            "previous",
            "Previous chapter",
            "Left",
            "M9.78 12.78a.75.75 0 0 1-1.06 0L4.47 8.53a.75.75 0 0 1 0-1.06l4.25-4.25a.751.751 0 0 1 1.042.018.751.751 0 0 1 .018 1.042L6.06 8l3.72 3.72a.75.75 0 0 1 0 1.06Z",
        )
    } else {
        (
            "next",
            "next",
            "Next chapter",
            "Right",
            "M6.22 3.22a.75.75 0 0 1 1.06 0l4.25 4.25a.75.75 0 0 1 0 1.06l-4.25 4.25a.751.751 0 0 1-1.042-.018.751.751 0 0 1-.018-1.042L9.94 8 6.22 4.28a.75.75 0 0 1 0-1.06Z",
        )
    };
    let cls = if wide {
        format!("nav-chapters {dir_class}")
    } else {
        format!("mobile-nav-chapters {dir_class}")
    };
    format!(
        "<a rel=\"{rel}\" href=\"{href}\" class=\"{cls}\" title=\"{label}: {title}\" aria-label=\"{label}\" aria-keyshortcuts=\"{key}\"><span class=\"fa-svg\"><svg viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"{svg_path}\"/></svg></span></a>",
        href = escape_html(&ch.html_rel),
        title = escape_html(&ch.title),
    )
}

fn build_searchindex_js(docs: &[SearchDoc]) -> String {
    let mut out = String::from("window.search = window.search || {};\nwindow.search.docs = [\n");
    for (id, doc) in docs.iter().enumerate() {
        let _ = writeln!(
            out,
            "  {{\"id\":{id},\"title\":{},\"breadcrumbs\":{},\"url\":{},\"body\":{}}},",
            json_string(&doc.title),
            json_string(&doc.breadcrumbs),
            json_string(&doc.url),
            json_string(&doc.body),
        );
    }
    out.push_str(
        "];\nif (window.forgeManualBuildSearchIndex) { window.forgeManualBuildSearchIndex(); }\n",
    );
    out
}

fn normalize_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out.trim_end().to_string()
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
