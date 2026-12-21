//! Intruder attack types. Names and behaviour per the product's documented set
//! (Sniper, Battering ram, Pitchfork, Cluster bomb). The template marks each payload
//! position with § on both sides, like the original (ProjectDefaults intercept rules use §).

pub use crate::intruder_engine::{run_attack, IntruderRunConfig, IntruderRunSummary};

/// One row of the Intruder attack results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntResult {
    pub request: usize,
    pub payload: String,
    pub status: String,
    pub length: usize,
    pub elapsed_ms: u64,
    pub differs_from_baseline: bool,
    pub grep_matches: Vec<String>,
    pub extracts: Vec<String>,
    pub error: String,
    /// The request/response as recorded in history, or 0 when it was not recorded because
    /// Logger's capture was paused.
    pub history_id: usize,
}

impl IntResult {
    pub fn to_stored(&self, attack_id: u64) -> crate::store::StoredIntruderResult {
        crate::store::StoredIntruderResult {
            attack_id,
            request: self.request,
            payload: self.payload.clone(),
            status: self.status.clone(),
            status_code: crate::http::status_code(&self.status),
            length: self.length,
            elapsed_ms: self.elapsed_ms,
            differs_from_baseline: self.differs_from_baseline,
            grep_matches: self.grep_matches.clone(),
            extracts: self.extracts.clone(),
            error: self.error.clone(),
            history_id: self.history_id,
        }
    }

    pub fn from_stored(s: crate::store::StoredIntruderResult) -> Self {
        Self {
            request: s.request,
            payload: s.payload,
            status: s.status,
            length: s.length,
            elapsed_ms: s.elapsed_ms,
            differs_from_baseline: s.differs_from_baseline,
            grep_matches: s.grep_matches,
            extracts: s.extracts,
            error: s.error,
            history_id: s.history_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AttackType {
    #[default]
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl AttackType {
    pub const ALL: [AttackType; 4] =
        [AttackType::Sniper, AttackType::BatteringRam, AttackType::Pitchfork, AttackType::ClusterBomb];
    pub fn label(&self) -> &'static str {
        match self {
            AttackType::Sniper => "Sniper",
            AttackType::BatteringRam => "Battering ram",
            AttackType::Pitchfork => "Pitchfork",
            AttackType::ClusterBomb => "Cluster bomb",
        }
    }
}

/// Columns the Intruder attack results table can be sorted by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IntruderSortColumn {
    Request,
    Payload,
    StatusCode,
    Length,
    ElapsedMs,
    DiffersBaseline,
    GrepMatches,
    Extract(usize),
    Error,
}

impl IntruderSortColumn {
    pub fn to_store_sort(self) -> crate::store::IntruderStoreSort {
        use crate::store::IntruderStoreSort as S;
        match self {
            Self::Request => S::Request,
            Self::Payload => S::Payload,
            Self::StatusCode => S::StatusCode,
            Self::Length => S::Length,
            Self::ElapsedMs => S::ElapsedMs,
            Self::DiffersBaseline => S::DiffersBaseline,
            Self::GrepMatches => S::GrepMatches,
            Self::Extract(i) => S::Extract(i),
            Self::Error => S::Error,
        }
    }
}

/// Filter applied to the Intruder attack results table (A11).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntruderFilter {
    /// Substring matched case-insensitively against payload, status, grep matches, extracts and error.
    pub search: String,
    /// Show only rows flagged as differing from the baseline response.
    pub differs_only: bool,
    /// Show only rows that matched at least one grep-match rule.
    pub matched_only: bool,
    /// Optional status filter: e.g. `200`, `2xx`, `4xx`, `!404`, or comma-separated list.
    pub status_filter: String,
}

impl IntruderFilter {
    pub fn to_store_filter(&self) -> crate::store::IntruderStoreFilter {
        crate::store::IntruderStoreFilter {
            search: self.search.clone(),
            differs_only: self.differs_only,
            matched_only: self.matched_only,
            status_filter: self.status_filter.clone(),
        }
    }
}

impl IntruderFilter {
    pub fn is_empty(&self) -> bool {
        self.search.trim().is_empty()
            && !self.differs_only
            && !self.matched_only
            && self.status_filter.trim().is_empty()
    }

    pub fn matches(&self, row: &IntResult) -> bool {
        if self.differs_only && !row.differs_from_baseline {
            return false;
        }
        if self.matched_only && row.grep_matches.is_empty() {
            return false;
        }
        let sf = self.status_filter.trim();
        if !sf.is_empty() {
            let code = crate::http::status_code(&row.status);
            let mut positives = Vec::new();
            let mut negatives = Vec::new();
            for tok in sf.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if let Some(rest) = tok.strip_prefix('!') {
                    negatives.push(rest);
                } else {
                    positives.push(tok);
                }
            }
            let match_tok = |tok: &str, code: Option<u16>| -> bool {
                let Some(c) = code else { return false };
                let low = tok.to_ascii_lowercase();
                if let Some(prefix) = low.strip_suffix("xx") {
                    if let Ok(hundreds) = prefix.parse::<u16>() {
                        return c / 100 == hundreds;
                    }
                }
                low.parse::<u16>().is_ok_and(|want| c == want)
            };
            if !positives.is_empty() && !positives.iter().any(|t| match_tok(t, code)) {
                return false;
            }
            if negatives.iter().any(|t| match_tok(t, code)) {
                return false;
            }
        }
        let q = self.search.trim().to_ascii_lowercase();
        if !q.is_empty() {
            let hit = row.payload.to_ascii_lowercase().contains(&q)
                || row.status.to_ascii_lowercase().contains(&q)
                || row.error.to_ascii_lowercase().contains(&q)
                || row.grep_matches.iter().any(|m| m.to_ascii_lowercase().contains(&q))
                || row.extracts.iter().any(|e| e.to_ascii_lowercase().contains(&q));
            if !hit {
                return false;
            }
        }
        true
    }
}

/// The attack results table's sort order. The results themselves are never reordered:
/// [`IntruderSort::order`] hands back the row indices to draw, so every row keeps the
/// history id it was recorded with and the detail pane stays on the request the user picked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntruderSort {
    pub sort_column: Option<IntruderSortColumn>,
    pub sort_desc: bool,
}

impl Default for IntruderSort {
    /// Request order ascending: the order results arrive in, so the table does not jump the
    /// moment the first header is clicked.
    fn default() -> Self {
        IntruderSort { sort_column: Some(IntruderSortColumn::Request), sort_desc: false }
    }
}

impl IntruderSort {
    /// Click on a column header: the same column flips the order, another one sorts by it
    /// ascending.
    pub fn click_column(&mut self, col: IntruderSortColumn) {
        if self.sort_column == Some(col) {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_column = Some(col);
            self.sort_desc = false;
        }
    }

    /// Indices into `rows` in display order, after applying `filter`.
    pub fn filtered_order(&self, rows: &[IntResult], filter: &IntruderFilter) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..rows.len()).filter(|&i| filter.matches(&rows[i])).collect();
        self.sort_indices(rows, &mut idx);
        idx
    }

    /// Indices into `rows` in display order. Numeric columns compare as numbers, so a 558-byte
    /// response sorts before a 1024-byte one; requests that never got a response sort after
    /// every status code, and rows without an error after every error, whichever way the
    /// column is pointing. Ties keep request order, so the table never shuffles on its own.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn order(&self, rows: &[IntResult]) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..rows.len()).collect();
        self.sort_indices(rows, &mut idx);
        idx
    }

    fn sort_indices(&self, rows: &[IntResult], idx: &mut [usize]) {
        use std::cmp::Ordering;
        let Some(col) = self.sort_column else { return };
        let text = |a: &str, b: &str| a.to_lowercase().cmp(&b.to_lowercase());
        idx.sort_by(|&x, &y| {
            let (a, b) = (&rows[x], &rows[y]);
            let flip = |o: Ordering| if self.sort_desc { o.reverse() } else { o };
            let primary = match col {
                IntruderSortColumn::Request => a.request.cmp(&b.request),
                IntruderSortColumn::Payload => text(&a.payload, &b.payload),
                IntruderSortColumn::Length => a.length.cmp(&b.length),
                IntruderSortColumn::ElapsedMs => a.elapsed_ms.cmp(&b.elapsed_ms),
                IntruderSortColumn::DiffersBaseline => a.differs_from_baseline.cmp(&b.differs_from_baseline),
                IntruderSortColumn::GrepMatches => {
                    a.grep_matches.len().cmp(&b.grep_matches.len())
                        .then_with(|| text(&a.grep_matches.join(","), &b.grep_matches.join(",")))
                }
                IntruderSortColumn::Extract(k) => {
                    let ea = a.extracts.get(k).map_or("", String::as_str);
                    let eb = b.extracts.get(k).map_or("", String::as_str);
                    match (ea.is_empty(), eb.is_empty()) {
                        (false, false) => text(ea, eb),
                        (false, true) => return Ordering::Less,
                        (true, false) => return Ordering::Greater,
                        (true, true) => Ordering::Equal,
                    }
                }
                IntruderSortColumn::StatusCode => {
                    match (crate::http::status_code(&a.status), crate::http::status_code(&b.status)) {
                        (Some(m), Some(n)) => m.cmp(&n),
                        // no response at all: always last, both ways round
                        (Some(_), None) => return Ordering::Less,
                        (None, Some(_)) => return Ordering::Greater,
                        (None, None) => Ordering::Equal,
                    }
                }
                IntruderSortColumn::Error => match (a.error.is_empty(), b.error.is_empty()) {
                    (false, false) => text(&a.error, &b.error),
                    // the rows that went through carry no error text, and sit under the ones
                    // that failed however the column is pointing
                    (false, true) => return Ordering::Less,
                    (true, false) => return Ordering::Greater,
                    (true, true) => Ordering::Equal,
                },
            };
            flip(primary).then(a.request.cmp(&b.request))
        });
    }
}

/// Mark `name=value` pairs in a query string or URL-encoded form body (`&` or `;` delimited),
/// stopping each extracted value strictly at `&`, `;`, `\r`, `\n`, or whitespace so trailing
/// newlines or blank lines are never captured inside `§...§`.
fn mark_urlencoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        if matches!(ch, '&' | ';') {
            out.push_str(&mark_one_pair(&s[start..idx]));
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    out.push_str(&mark_one_pair(&s[start..]));
    out
}

fn mark_one_pair(pair: &str) -> String {
    match pair.split_once('=') {
        Some((k, v)) if !k.trim().is_empty() && !k.trim().contains(char::is_whitespace) => {
            let val_end = v
                .find(|c: char| matches!(c, '&' | ';' | '\r' | '\n') || c.is_whitespace())
                .unwrap_or(v.len());
            let (val, suffix) = v.split_at(val_end);
            format!("{k}=§{val}§{suffix}")
        }
        _ => pair.to_string(),
    }
}

/// Mark values in a JSON body (`"key": "§value§"` and `"key": §123§`), ensuring the closing
/// `§` never consumes closing quotes, commas, braces, or trailing whitespace/newlines.
fn mark_json_body(b: &str) -> String {
    let bytes = b.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(b.len() + 16);
    let mut i = 0;

    while i < n {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(n);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            out.push_str(&b[start..i]);

            let ws_start = i;
            while i < n && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < n && bytes[i] == b':' {
                i += 1;
                while i < n && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                out.push_str(&b[ws_start..i]);

                if i < n && bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                    let val_start = i;
                    while i < n {
                        if bytes[i] == b'\\' {
                            i = (i + 2).min(n);
                        } else if bytes[i] == b'"' {
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    out.push('§');
                    out.push_str(&b[val_start..i]);
                    out.push('§');
                    if i < n && bytes[i] == b'"' {
                        out.push('"');
                        i += 1;
                    }
                } else if i < n && !matches!(bytes[i], b'{' | b'[' | b'}' | b']' | b',') {
                    let val_start = i;
                    while i < n
                        && !matches!(bytes[i], b',' | b'}' | b']' | b'\r' | b'\n')
                        && !bytes[i].is_ascii_whitespace()
                    {
                        i += 1;
                    }
                    if i > val_start {
                        out.push('§');
                        out.push_str(&b[val_start..i]);
                        out.push('§');
                    }
                }
            } else {
                i = ws_start;
            }
        } else {
            let Some(ch) = b[i..].chars().next() else { break };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Does the request's Host header carry payload positions? Its value is then the user's to
/// place and the target must leave it alone: rewriting `Host: §sub§.example.test` as a plain
/// host would drop a position and renumber every position after it. The line is matched with
/// its markers stripped, so a position around the field name (`§Host§: x`) counts too.
pub fn host_marked(template: &str) -> bool {
    template
        .split('\n')
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .any(|l| l.contains('§') && l.replace('§', "").split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("host")))
}

/// Does the request's Content-Length header carry payload positions? When the operator is
/// explicitly fuzzing `Content-Length`, `fill_values` must preserve their substituted value
/// instead of overwriting it with the computed body length.
pub fn content_length_marked(template: &str) -> bool {
    template
        .split('\n')
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .any(|l| {
            l.contains('§')
                && l.replace('§', "")
                    .split_once(':')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        })
}

/// "Auto §": clear existing markers, then mark every parameter value in the query string,
/// the Cookie header, a form-style body (name=value pairs), or a JSON body.
pub fn auto_positions(template: &str) -> String {
    let clean = template.replace('§', "");
    let (head, sep_str, body) = match (clean.find("\r\n\r\n"), clean.find("\n\n")) {
        (Some(a), Some(b)) if a <= b => (clean[..a].to_string(), "\r\n\r\n", Some(clean[a + 4..].to_string())),
        (Some(_), Some(b)) => (clean[..b].to_string(), "\n\n", Some(clean[b + 2..].to_string())),
        (Some(a), None) => (clean[..a].to_string(), "\r\n\r\n", Some(clean[a + 4..].to_string())),
        (None, Some(b)) => (clean[..b].to_string(), "\n\n", Some(clean[b + 2..].to_string())),
        (None, None) => (clean.clone(), "", None),
    };
    let line_sep = if head.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = Vec::new();
    for (i, raw_line) in head.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if i == 0 {
            let mut parts: Vec<String> = line.splitn(3, ' ').map(String::from).collect();
            if parts.len() >= 2 {
                if let Some((path, q)) = parts[1].split_once('?') {
                    parts[1] = format!("{path}?{}", mark_urlencoded(q));
                }
            }
            out.push(parts.join(" "));
        } else if let Some((k, v)) = line.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("cookie")) {
            let cookies: Vec<String> = v
                .split(';')
                .map(|c| {
                    let lead: String = c.chars().take_while(|ch| ch.is_whitespace()).collect();
                    let trimmed = &c[lead.len()..];
                    match trimmed.split_once('=') {
                        Some((n, val_part)) if !n.trim().is_empty() => {
                            let val_end = val_part
                                .find(|ch: char| matches!(ch, '&' | ';' | '\r' | '\n') || ch.is_whitespace())
                                .unwrap_or(val_part.len());
                            let (val, suffix) = val_part.split_at(val_end);
                            format!("{lead}{n}=§{val}§{suffix}")
                        }
                        _ => c.to_string(),
                    }
                })
                .collect();
            out.push(format!("{k}:{}", cookies.join(";")));
        } else {
            out.push(line.to_string());
        }
    }
    let mut res = out.join(line_sep);
    if let Some(b) = body {
        res.push_str(sep_str);
        let trimmed = b.trim_start();
        let marked_body = if trimmed.starts_with('{') || trimmed.starts_with('[') {
            mark_json_body(&b)
        } else if b.contains('=') {
            mark_urlencoded(&b)
        } else {
            b
        };
        res.push_str(&marked_body);
    }
    res
}

/// How many marked positions a request has, worded for a reader: "1 payload position", not
/// "1 payload positions".
pub fn positions_label(n: usize) -> String {
    format!("{n} payload position{}", if n == 1 { "" } else { "s" })
}

/// Count the § positions in a template (pairs of markers).
pub fn count_positions(template: &str) -> usize {
    template.matches('§').count() / 2
}

/// Ready-made payload lists for common tests: HTTP verbs, parameter names and API routes.
pub const PRESETS: &[(&str, &[&str])] = &[
    ("HTTP verbs", &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]),
    ("Parameter names", &["id", "user", "redirect", "url", "file", "token", "debug"]),
    ("API routes", &["/api", "/health", "/status", "/metrics", "/version", "/docs"]),
];

/// A preset's payloads, one per line.
pub fn preset_lines(name: &str) -> Option<String> {
    PRESETS.iter().find(|(n, _)| *n == name).map(|(_, lines)| lines.join("\n"))
}

/// Split a template into the fixed text around its positions and each position's default
/// (the text between a § pair). `parts[k]` precedes position `k`, and the final part comes
/// after the last position, so there is one more part than positions. An unclosed final §
/// is ignored, matching `count_positions` (which counts marker pairs).
fn split_template(template: &str) -> (Vec<String>, Vec<String>) {
    let mut parts = Vec::new();
    let mut defaults = Vec::new();
    let mut cur = String::new();
    let mut base = String::new();
    let mut inside = false;
    for ch in template.chars() {
        if ch == '§' {
            if inside {
                defaults.push(std::mem::take(&mut base));
            } else {
                parts.push(std::mem::take(&mut cur));
            }
            inside = !inside;
        } else if inside {
            base.push(ch);
        } else {
            cur.push(ch);
        }
    }
    parts.push(cur);
    (parts, defaults)
}

/// Build one request from the template pieces and the value chosen for each position
/// (`None` keeps that position's default). If the request contains a `Content-Length`
/// header (without `§` markers on that header line itself) and a body separated by a
/// blank line, `Content-Length` is dynamically updated to match the substituted body length.
fn fill_values(
    parts: &[String],
    defaults: &[String],
    values: &[Option<String>],
    encoding: PayloadEncoding,
    contexts: &[PositionContext],
    sync_cl: bool,
) -> String {
    let mut out = String::new();
    for (k, default) in defaults.iter().enumerate() {
        out.push_str(parts.get(k).map_or("", |s| s.as_str()));
        match values.get(k).and_then(|v| v.as_ref()) {
            // only a substituted payload is encoded; a position left at the value the operator
            // wrote in the template is theirs, and goes out as written
            Some(v) => out.push_str(&encoding.apply_in(v, contexts.get(k).copied().unwrap_or(PositionContext::Url))),
            None => out.push_str(default),
        }
    }
    out.push_str(parts.get(defaults.len()).map_or("", |s| s.as_str()));
    if sync_cl {
        crate::http::sync_content_length(out)
    } else {
        out
    }
}


/// Where an input iteration set's values come from, as the Intruder panel and a project keep
/// it. [`InputSource::build`] turns it into the [`InputSet`] an attack reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind")]
pub enum InputSource {
    /// The panel's list, one value per line.
    #[default]
    List,
    /// `from` to `to` (both included) in steps of `step`, zero-padded to `pad` digits, each
    /// after `prefix`.
    Numbers { from: i64, to: i64, step: i64, pad: usize, prefix: String },
    /// Every string of `min_len` to `max_len` characters from `charset`, each after `prefix`.
    Characters { charset: String, min_len: usize, max_len: usize, prefix: String },
    /// Every combination of one value from each slot, joined by `separator`. `slots` holds one
    /// slot per line, its values separated by `|`.
    Combinations { slots: String, separator: String },
    /// A text file read a line at a time while the attack runs, never loaded whole.
    File { path: String },
    /// An embedded Rhai `InputGenerator` script evaluated lazily by index.
    Script { script_name: String, count: usize },
}

impl InputSource {
    pub const KINDS: [&'static str; 6] = ["List", "Numbers", "Characters", "Combinations", "File", "Script"];

    /// Which of [`InputSource::KINDS`] this is.
    pub fn kind_index(&self) -> usize {
        match self {
            InputSource::List => 0,
            InputSource::Numbers { .. } => 1,
            InputSource::Characters { .. } => 2,
            InputSource::Combinations { .. } => 3,
            InputSource::File { .. } => 4,
            InputSource::Script { .. } => 5,
        }
    }

    /// A source of kind `index` (of [`InputSource::KINDS`]) with its usual starting settings.
    pub fn of_kind(index: usize) -> InputSource {
        match index {
            1 => InputSource::Numbers { from: 1, to: 100, step: 1, pad: 0, prefix: String::new() },
            2 => InputSource::Characters { charset: "abcdefghijklmnopqrstuvwxyz0123456789".into(), min_len: 1, max_len: 3, prefix: String::new() },
            3 => InputSource::Combinations { slots: String::new(), separator: String::new() },
            4 => InputSource::File { path: String::new() },
            5 => InputSource::Script { script_name: String::new(), count: 100 },
            _ => InputSource::List,
        }
    }

    /// The set an attack reads. `list` is the panel's list, used by [`InputSource::List`].
    pub fn build(&self, list: &str) -> Result<InputSet, String> {
        self.build_with_scripts(list, &[])
    }

    /// Build an [`InputSet`], resolving [`InputSource::Script`] against registered user scripts.
    pub fn build_with_scripts(&self, list: &str, scripts: &[crate::script::UserScript]) -> Result<InputSet, String> {
        Ok(match self {
            InputSource::List => InputSet::List(crate::codec::payload_lines(list)),
            InputSource::Numbers { from, to, step, pad, prefix } => InputSet::numbers(*from, *to, *step, *pad, prefix),
            InputSource::Characters { charset, min_len, max_len, prefix } => InputSet::characters(charset, *min_len, *max_len, prefix),
            InputSource::Combinations { slots, separator } => InputSet::combinations(
                slots.lines().filter(|l| !l.trim().is_empty()).map(|l| l.split('|').map(str::to_string).collect()).collect(),
                separator,
            ),
            InputSource::File { path } => InputSet::File(WordFile::open(std::path::Path::new(path))?),
            InputSource::Script { script_name, count } => {
                let wanted = script_name.trim();
                if wanted.is_empty() {
                    return Err("Select an Input generator script (Automation > Scripts)".into());
                }
                let script = scripts
                    .iter()
                    .find(|s| s.kind == crate::script::ScriptKind::InputGenerator && s.name.trim() == wanted)
                    .cloned()
                    .ok_or_else(|| format!("Input generator script '{wanted}' not found"))?;
                if !script.enabled {
                    return Err(format!("Input generator script '{wanted}' is disabled"));
                }
                crate::script::compile_check(&script.source)
                    .map_err(|e| format!("Script '{wanted}' compile error: {e}"))?;
                InputSet::Script { script, count: *count }
            }
        })
    }
}

/// An input iteration set: values worked out by index when a request needs one, rather than
/// generated up front, so a range of a million numbers or every 4-character string costs
/// nothing until it is sent.
#[derive(Clone, Debug, PartialEq)]
pub enum InputSet {
    List(Vec<String>),
    Numbers { from: i64, step: i64, count: usize, pad: usize, prefix: String },
    Characters { chars: Vec<char>, min_len: usize, max_len: usize, prefix: String, count: usize },
    Combinations { slots: Vec<Vec<String>>, separator: String, count: usize },
    File(WordFile),
    Script { script: crate::script::UserScript, count: usize },
}

impl InputSet {
    pub fn numbers(from: i64, to: i64, step: i64, pad: usize, prefix: &str) -> InputSet {
        let count = if step == 0 || (step > 0 && from > to) || (step < 0 && from < to) {
            0
        } else {
            // in i128, so a range across the whole of i64 cannot overflow while it is measured
            let span = (to as i128 - from as i128).unsigned_abs() / (step as i128).unsigned_abs();
            usize::try_from(span).map_or(usize::MAX, |n| n.saturating_add(1))
        };
        InputSet::Numbers { from, step, count, pad, prefix: prefix.to_string() }
    }

    pub fn characters(charset: &str, min_len: usize, max_len: usize, prefix: &str) -> InputSet {
        let mut chars: Vec<char> = Vec::new();
        for c in charset.chars() {
            if !chars.contains(&c) {
                chars.push(c);
            }
        }
        let min_len = min_len.max(1);
        let count = if chars.is_empty() || min_len > max_len {
            0
        } else {
            (min_len..=max_len).try_fold(0usize, |acc, len| chars.len().checked_pow(len as u32).and_then(|n| acc.checked_add(n))).unwrap_or(usize::MAX)
        };
        InputSet::Characters { chars, min_len, max_len, prefix: prefix.to_string(), count }
    }

    pub fn combinations(slots: Vec<Vec<String>>, separator: &str) -> InputSet {
        let count = if slots.is_empty() || slots.iter().any(Vec::is_empty) {
            0
        } else {
            slots.iter().try_fold(1usize, |acc, s| acc.checked_mul(s.len())).unwrap_or(usize::MAX)
        };
        InputSet::Combinations { slots, separator: separator.to_string(), count }
    }

    /// How many values the set holds (`usize::MAX` for one too large to count).
    pub fn len(&self) -> usize {
        match self {
            InputSet::List(v) => v.len(),
            InputSet::Numbers { count, .. }
            | InputSet::Characters { count, .. }
            | InputSet::Combinations { count, .. }
            | InputSet::Script { count, .. } => *count,
            InputSet::File(f) => f.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Value `i`, or `None` past the end (or a file line that can no longer be read).
    pub fn get(&self, i: usize) -> Option<String> {
        if i >= self.len() {
            return None;
        }
        match self {
            InputSet::List(v) => v.get(i).cloned(),
            InputSet::Numbers { from, step, pad, prefix, .. } => {
                let n = *from as i128 + i as i128 * *step as i128;
                Some(if *pad > 0 && n >= 0 { format!("{prefix}{n:0pad$}") } else { format!("{prefix}{n}") })
            }
            InputSet::Characters { chars, min_len, max_len, prefix, .. } => {
                // the strings of each length in turn, shortest first; within a length, the
                // index read as a number in base `chars.len()`, most significant digit first
                let mut rest = i;
                for len in *min_len..=*max_len {
                    let here = chars.len().checked_pow(len as u32).unwrap_or(usize::MAX);
                    if rest < here {
                        let mut digits = vec![chars[0]; len];
                        let mut n = rest;
                        for d in digits.iter_mut().rev() {
                            *d = chars[n % chars.len()];
                            n /= chars.len();
                        }
                        return Some(format!("{prefix}{}", digits.into_iter().collect::<String>()));
                    }
                    rest -= here;
                }
                None
            }
            InputSet::Combinations { slots, separator, .. } => {
                // the last slot varies fastest, as nested loops over the slots would
                let mut picks = vec![""; slots.len()];
                let mut n = i;
                for (k, slot) in slots.iter().enumerate().rev() {
                    picks[k] = &slot[n % slot.len()];
                    n /= slot.len();
                }
                Some(picks.join(separator))
            }
            InputSet::File(f) => f.get(i),
            InputSet::Script { script, count } => {
                crate::script::run_input_generator_item(script, i, *count).ok().flatten()
            }
        }
    }
}

/// A wordlist read from disk as an attack goes: one value per line that isn't blank. Only the
/// position of every [`WordFile::STRIDE`]th line is kept in memory, and lines are read as they
/// are asked for, so a list of millions costs a few hundred kilobytes.
pub struct WordFile {
    path: std::path::PathBuf,
    count: usize,
    /// Byte offset of every `STRIDE`th value's line.
    marks: Vec<u64>,
    /// The open file and the index of the value it will read next, for the common case of
    /// values asked for in order.
    reader: std::sync::Mutex<Option<(std::io::BufReader<std::fs::File>, usize)>>,
}

impl WordFile {
    pub const STRIDE: usize = 512;

    pub fn open(path: &std::path::Path) -> Result<WordFile, String> {
        use std::io::BufRead;
        let file = std::fs::File::open(path).map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
        let mut r = std::io::BufReader::new(file);
        let (mut count, mut marks, mut at, mut line) = (0usize, Vec::new(), 0u64, Vec::new());
        loop {
            line.clear();
            let n = r.read_until(b'\n', &mut line).map_err(|e| format!("Couldn't read {}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            if !String::from_utf8_lossy(&line).trim().is_empty() {
                if count % Self::STRIDE == 0 {
                    marks.push(at);
                }
                count += 1;
            }
            at += n as u64;
        }
        Ok(WordFile { path: path.to_path_buf(), count, marks, reader: std::sync::Mutex::new(None) })
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn get(&self, i: usize) -> Option<String> {
        use std::io::{BufRead, Seek};
        if i >= self.count {
            return None;
        }
        let mut guard = self.reader.lock().unwrap_or_else(|e| e.into_inner());
        // carry on from where the last read stopped when that is at or before `i` within the
        // same stretch; otherwise jump to the nearest mark at or before it
        let reuse = matches!(&*guard, Some((_, next)) if *next <= i && i / Self::STRIDE == *next / Self::STRIDE);
        if !reuse {
            let mut r = std::io::BufReader::new(std::fs::File::open(&self.path).ok()?);
            r.seek(std::io::SeekFrom::Start(self.marks[i / Self::STRIDE])).ok()?;
            *guard = Some((r, i / Self::STRIDE * Self::STRIDE));
        }
        let (r, next) = guard.as_mut()?;
        let mut line = Vec::new();
        loop {
            line.clear();
            if r.read_until(b'\n', &mut line).ok()? == 0 {
                return None;
            }
            let text = String::from_utf8_lossy(&line);
            if text.trim().is_empty() {
                continue;
            }
            let value = text.trim_end_matches(['\n', '\r']).to_string();
            *next += 1;
            if *next - 1 == i {
                return Some(value);
            }
        }
    }
}

impl Clone for WordFile {
    fn clone(&self) -> Self {
        WordFile { path: self.path.clone(), count: self.count, marks: self.marks.clone(), reader: std::sync::Mutex::new(None) }
    }
}

impl PartialEq for WordFile {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.count == other.count
    }
}

impl std::fmt::Debug for WordFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WordFile({}, {} values)", self.path.display(), self.count)
    }
}

/// The payloads a request used, in position order, for the results label.
fn label_of(values: &[Option<String>]) -> String {
    values.iter().flatten().cloned().collect::<Vec<_>>().join(", ")
}

/// How a payload is written into the request it is substituted into.
///
/// A marked position is almost always a URL query value, a urlencoded body field or a cookie,
/// and in every one of those a raw space ends the token and a raw `&` or `=` starts the next
/// field. Sent unencoded, the target receives something other than the test vector and answers
/// normally, so the results table reads as healthy and the finding is missed -- which is why
/// encoding is the default and raw is the deliberate choice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PayloadEncoding {
    /// Encode each payload for the place its position sits: percent-encoded in the request line,
    /// a cookie or a form body; escaped inside a JSON string; as written in a JSON number or a
    /// header value (less any line break, which would end the header).
    #[default]
    Auto,
    /// Percent-encode everything outside the unreserved set (`A-Z a-z 0-9 - _ . ~`).
    UrlUnsafe,
    /// Substitute the payload byte for byte, for when the exact bytes on the wire are the test.
    Raw,
}

impl PayloadEncoding {
    pub fn label(self) -> &'static str {
        match self {
            PayloadEncoding::Auto => "Encode for its position",
            PayloadEncoding::UrlUnsafe => "URL-encode unsafe characters",
            PayloadEncoding::Raw => "Send raw",
        }
    }

    /// Every encoding, in the order the Intruder offers them.
    pub const ALL: [PayloadEncoding; 3] = [PayloadEncoding::Auto, PayloadEncoding::UrlUnsafe, PayloadEncoding::Raw];

    /// Apply the encoding to one payload placed in a position of the given context.
    pub fn apply_in(self, payload: &str, context: PositionContext) -> String {
        match self {
            PayloadEncoding::UrlUnsafe => crate::codec::url_encode(payload, false),
            PayloadEncoding::Raw => payload.to_string(),
            PayloadEncoding::Auto => match context {
                PositionContext::Url => crate::codec::url_encode(payload, false),
                PositionContext::JsonString => {
                    let quoted = serde_json::Value::String(payload.to_string()).to_string();
                    quoted[1..quoted.len() - 1].to_string()
                }
                PositionContext::Header => payload.replace(['\r', '\n'], ""),
                PositionContext::Raw => payload.to_string(),
            },
        }
    }
}

/// Where in the request a position sits, which decides how `Auto` encodes its payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PositionContext {
    /// The request line, a cookie, or a URL-encoded body: percent-encoded.
    Url,
    /// Inside a quoted string of a JSON body: JSON-escaped.
    JsonString,
    /// A header value other than Cookie: as written, without line breaks.
    Header,
    /// A JSON number or literal, or a body of another kind: as written.
    Raw,
}

/// The context of each position in a template, worked out from the text in front of it.
pub fn position_contexts(parts: &[String], defaults: &[String]) -> Vec<PositionContext> {
    let template: String = parts.iter().zip(defaults.iter().chain(std::iter::once(&String::new()))).map(|(p, d)| format!("{p}{d}")).collect();
    let body_kind = match template.split_once("\n\n").or_else(|| template.split_once("\r\n\r\n")) {
        Some((head, body)) => {
            let t = body.trim_start();
            let ct = head.to_ascii_lowercase();
            if t.starts_with('{') || t.starts_with('[') || ct.contains("json") {
                Some(PositionContext::JsonString)
            } else if ct.contains("multipart/") {
                Some(PositionContext::Raw)
            } else if body.contains('=') {
                Some(PositionContext::Url)
            } else {
                Some(PositionContext::Raw)
            }
        }
        None => None,
    };
    let mut before = String::new();
    let mut out = Vec::with_capacity(defaults.len());
    for k in 0..defaults.len() {
        before.push_str(&parts[k]);
        let ctx = match before.find("\n\n").or_else(|| before.find("\r\n\r\n")) {
            // still in the head
            None => match before.rfind('\n') {
                None => PositionContext::Url,
                Some(nl) => {
                    let name = before[nl + 1..].split(':').next().unwrap_or("").trim();
                    if name.eq_ignore_ascii_case("cookie") { PositionContext::Url } else { PositionContext::Header }
                }
            },
            Some(blank) => match body_kind {
                Some(PositionContext::JsonString) => {
                    // inside a string when an odd number of unescaped quotes come before it
                    let body = &before[blank..];
                    let mut quotes = 0;
                    let mut escaped = false;
                    for c in body.chars() {
                        match c {
                            '\\' if !escaped => escaped = true,
                            '"' if !escaped => quotes += 1,
                            _ => escaped = false,
                        }
                        if c != '\\' {
                            escaped = false;
                        }
                    }
                    if quotes % 2 == 1 { PositionContext::JsonString } else { PositionContext::Raw }
                }
                Some(k) => k,
                None => PositionContext::Raw,
            },
        };
        out.push(ctx);
        before.push_str(&defaults[k]);
    }
    out
}

/// A transformation applied lazily to each generated value of an input iteration set (A12).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind")]
pub enum ProcessingRule {
    Prefix { value: String },
    Suffix { value: String },
    UrlEncode,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    HtmlEncode,
    HtmlDecode,
    HexEncode,
    Uppercase,
    Lowercase,
    HashMd5,
    HashSha1,
    HashSha256,
    RegexReplace { pattern: String, replacement: String },
}

impl ProcessingRule {
    pub const KINDS: [&'static str; 15] = [
        "Add prefix",
        "Add suffix",
        "URL encode",
        "URL decode",
        "Base64 encode",
        "Base64 decode",
        "HTML encode",
        "HTML decode",
        "Hex encode",
        "Uppercase",
        "Lowercase",
        "MD5 hash",
        "SHA-1 hash",
        "SHA-256 hash",
        "Regex replace",
    ];

    pub fn of_kind(index: usize) -> Self {
        match index {
            0 => ProcessingRule::Prefix { value: String::new() },
            1 => ProcessingRule::Suffix { value: String::new() },
            2 => ProcessingRule::UrlEncode,
            3 => ProcessingRule::UrlDecode,
            4 => ProcessingRule::Base64Encode,
            5 => ProcessingRule::Base64Decode,
            6 => ProcessingRule::HtmlEncode,
            7 => ProcessingRule::HtmlDecode,
            8 => ProcessingRule::HexEncode,
            9 => ProcessingRule::Uppercase,
            10 => ProcessingRule::Lowercase,
            11 => ProcessingRule::HashMd5,
            12 => ProcessingRule::HashSha1,
            13 => ProcessingRule::HashSha256,
            _ => ProcessingRule::RegexReplace { pattern: String::new(), replacement: String::new() },
        }
    }

    pub fn summary(&self) -> String {
        match self {
            ProcessingRule::Prefix { value } => format!("Prefix \"{value}\""),
            ProcessingRule::Suffix { value } => format!("Suffix \"{value}\""),
            ProcessingRule::UrlEncode => "URL encode".into(),
            ProcessingRule::UrlDecode => "URL decode".into(),
            ProcessingRule::Base64Encode => "Base64 encode".into(),
            ProcessingRule::Base64Decode => "Base64 decode".into(),
            ProcessingRule::HtmlEncode => "HTML encode".into(),
            ProcessingRule::HtmlDecode => "HTML decode".into(),
            ProcessingRule::HexEncode => "Hex encode".into(),
            ProcessingRule::Uppercase => "Uppercase".into(),
            ProcessingRule::Lowercase => "Lowercase".into(),
            ProcessingRule::HashMd5 => "MD5 hash".into(),
            ProcessingRule::HashSha1 => "SHA-1 hash".into(),
            ProcessingRule::HashSha256 => "SHA-256 hash".into(),
            ProcessingRule::RegexReplace { pattern, replacement } => format!("Regex s/{pattern}/{replacement}/g"),
        }
    }

    pub fn apply(&self, input: &str) -> String {
        match self {
            ProcessingRule::Prefix { value } => format!("{value}{input}"),
            ProcessingRule::Suffix { value } => format!("{input}{value}"),
            ProcessingRule::UrlEncode => crate::codec::url_encode(input, false),
            ProcessingRule::UrlDecode => crate::codec::url_decode(input),
            ProcessingRule::Base64Encode => crate::codec::base64_encode(input.as_bytes(), false, true),
            ProcessingRule::Base64Decode => {
                let b = crate::codec::base64_decode(input);
                if b.is_empty() && !input.trim().is_empty() {
                    input.to_string()
                } else {
                    String::from_utf8_lossy(&b).into_owned()
                }
            }
            ProcessingRule::HtmlEncode => crate::codec::html_encode(input, crate::codec::HtmlMode::Standard),
            ProcessingRule::HtmlDecode => crate::codec::html_decode(input),
            ProcessingRule::HexEncode => crate::codec::hex_encode(input.as_bytes()),
            ProcessingRule::Uppercase => input.to_uppercase(),
            ProcessingRule::Lowercase => input.to_lowercase(),
            ProcessingRule::HashMd5 => {
                use md5::Digest;
                crate::codec::hex_encode(&md5::Md5::digest(input.as_bytes()))
            }
            ProcessingRule::HashSha1 => {
                use sha1::Digest;
                crate::codec::hex_encode(&sha1::Sha1::digest(input.as_bytes()))
            }
            ProcessingRule::HashSha256 => {
                use sha2::Digest;
                crate::codec::hex_encode(&sha2::Sha256::digest(input.as_bytes()))
            }
            ProcessingRule::RegexReplace { pattern, replacement } => {
                if pattern.is_empty() {
                    return input.to_string();
                }
                match crate::regex_cache::get(pattern) {
                    Some(re) => re.replace_all(input, replacement.as_str()).into_owned(),
                    None => input.to_string(),
                }
            }
        }
    }
}

/// Apply a sequence of [`ProcessingRule`]s in order.
pub fn apply_processing_rules(input: &str, rules: &[ProcessingRule]) -> String {
    let mut cur = input.to_string();
    for rule in rules {
        cur = rule.apply(&cur);
    }
    cur
}

/// Complete configuration for one input iteration set (source, list text, and processing rules).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PayloadSetConfig {
    #[serde(default)]
    pub source: InputSource,
    #[serde(default)]
    pub list: String,
    #[serde(default)]
    pub rules: Vec<ProcessingRule>,
}

/// Per-attack grep-match rule: flags responses containing a substring or matching a regex (A11).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrepMatchRule {
    pub label: String,
    pub pattern: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
}

impl GrepMatchRule {
    pub fn display_label(&self) -> &str {
        if self.label.trim().is_empty() {
            &self.pattern
        } else {
            &self.label
        }
    }

    pub fn matches(&self, haystack: &str) -> bool {
        if self.pattern.is_empty() {
            return false;
        }
        if self.regex {
            let pat = if self.case_sensitive {
                self.pattern.clone()
            } else {
                format!("(?i){}", self.pattern)
            };
            crate::regex_cache::get(&pat).is_some_and(|re| re.is_match(haystack))
        } else if self.case_sensitive {
            haystack.contains(&self.pattern)
        } else {
            haystack.to_ascii_lowercase().contains(&self.pattern.to_ascii_lowercase())
        }
    }
}

/// Per-attack regex extract rule: adds a column showing capture group 1 (or the full match) (A11).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GrepExtractRule {
    pub name: String,
    pub pattern: String,
}

impl GrepExtractRule {
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            "Extract"
        } else {
            &self.name
        }
    }

    pub fn extract(&self, haystack: &str) -> String {
        const MAX_EXTRACT_CHARS: usize = 200;
        if self.pattern.is_empty() {
            return String::new();
        }
        let Some(re) = crate::regex_cache::get(&self.pattern) else {
            return String::new();
        };
        let Some(caps) = re.captures(haystack) else {
            return String::new();
        };
        let m = caps.get(1).or_else(|| caps.get(0)).map_or("", |m| m.as_str());
        if m.chars().count() > MAX_EXTRACT_CHARS {
            let mut s: String = m.chars().take(MAX_EXTRACT_CHARS).collect();
            s.push('…');
            s
        } else {
            m.to_string()
        }
    }
}

/// Captured baseline response (the template with default values substituted) used to flag
/// anomalous responses in Intruder results (A11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineRef {
    pub status_code: Option<u16>,
    pub length: usize,
    pub body_sample: String,
}

impl BaselineRef {
    const SAMPLE_CAP: usize = 64 * 1024;

    pub fn from_response(status: &str, length: usize, body: &str) -> Self {
        let cap = body.floor_char_boundary(Self::SAMPLE_CAP.min(body.len()));
        BaselineRef {
            status_code: crate::http::status_code(status),
            length,
            body_sample: body[..cap].to_string(),
        }
    }

    /// True when the response differs meaningfully from the baseline (different status code,
    /// noticeable length delta, or body similarity below 98%).
    pub fn differs_from(&self, status: &str, length: usize, body: &str) -> bool {
        if crate::http::status_code(status) != self.status_code {
            return true;
        }
        let delta = self.length.abs_diff(length);
        let tol = (self.length / 50).max(16);
        if delta > tol {
            return true;
        }
        let cap = body.floor_char_boundary(Self::SAMPLE_CAP.min(body.len()));
        let sample = &body[..cap];
        if sample == self.body_sample {
            return false;
        }
        crate::checks::active::body_similarity(&self.body_sample, sample) < 0.98
    }
}

fn default_attack_config_version() -> u32 {
    1
}

/// Serializable Intruder attack configuration for Save / Load (A12).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttackConfig {
    #[serde(default = "default_attack_config_version")]
    pub version: u32,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub attack_type: AttackType,
    #[serde(default)]
    pub update_host: bool,
    #[serde(default)]
    pub payload_encoding: PayloadEncoding,
    #[serde(default)]
    pub sets: Vec<PayloadSetConfig>,
    #[serde(default)]
    pub grep_match: Vec<GrepMatchRule>,
    #[serde(default)]
    pub grep_extract: Vec<GrepExtractRule>,
    #[serde(default)]
    pub compare_baseline: bool,
}

/// An attack prepared for execution: it computes request `i` from its index on demand, so
/// even a large Cluster bomb needs no memory beyond the template and the payload lists.
///
/// `sets` holds one payload list per marker. Sniper and Battering ram use only the first
/// list; Pitchfork and Cluster bomb give marker `k` the list `sets[k]` (an empty or missing
/// list leaves that marker at its default). The first list is the primary set: when it is
/// empty the attack produces no requests.
#[derive(Clone, Debug, PartialEq)]
pub struct AttackPlan {
    kind: AttackType,
    parts: Vec<String>,
    defaults: Vec<String>,
    sets: Vec<InputSet>,
    rules: Vec<Vec<ProcessingRule>>,
    len: usize,
    encoding: PayloadEncoding,
    contexts: Vec<PositionContext>,
    sync_cl: bool,
}

impl AttackPlan {
    #[cfg(test)]
    pub fn new(kind: AttackType, template: &str, sets: &[Vec<String>]) -> Self {
        Self::with_sets(kind, template, sets.iter().cloned().map(InputSet::List).collect())
    }

    /// An attack over input iteration sets of any kind (lists, ranges, combinations, files).
    pub fn with_sets(kind: AttackType, template: &str, sets: Vec<InputSet>) -> Self {
        Self::with_sets_and_rules(kind, template, sets, Vec::new())
    }

    /// An attack over input iteration sets with optional per-set [`ProcessingRule`] pipelines.
    pub fn with_sets_and_rules(
        kind: AttackType,
        template: &str,
        sets: Vec<InputSet>,
        rules: Vec<Vec<ProcessingRule>>,
    ) -> Self {
        let sync_cl = !content_length_marked(template);
        let (parts, defaults) = split_template(template);
        let positions = defaults.len();
        let s0 = sets.first().map_or(0, |s| s.len());
        // lists that actually vary a marker (non-empty, within the marker count); empty
        // when the primary set is empty, so the attack then produces nothing
        let driving: Vec<usize> = if s0 == 0 {
            Vec::new()
        } else {
            (0..positions).filter_map(|k| sets.get(k).map(InputSet::len).filter(|&n| n > 0)).collect()
        };
        let len = if positions == 0 {
            0
        } else {
            match kind {
                AttackType::Sniper => s0.saturating_mul(positions),
                AttackType::BatteringRam => s0,
                AttackType::Pitchfork => driving.iter().copied().min().unwrap_or(0),
                AttackType::ClusterBomb => driving.iter().try_fold(1usize, |a, &n| a.checked_mul(n)).unwrap_or(usize::MAX),
            }
        };
        let len = if driving.is_empty() && !matches!(kind, AttackType::Sniper | AttackType::BatteringRam) { 0 } else { len };
        let contexts = position_contexts(&parts, &defaults);
        AttackPlan { kind, parts, defaults, sets, rules, len, encoding: PayloadEncoding::default(), contexts, sync_cl }
    }

    /// Two payload lists, the shape the current UI produces: Sniper and Battering ram take
    /// only `set_a`; Pitchfork and Cluster bomb take both.
    #[cfg(test)]
    pub fn from_two(kind: AttackType, template: &str, set_a: &[String], set_b: &[String]) -> Self {
        Self::from_two_sets(kind, template, InputSet::List(set_a.to_vec()), InputSet::List(set_b.to_vec()))
    }

    /// [`AttackPlan::from_two`] over input iteration sets of any kind.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_two_sets(kind: AttackType, template: &str, set_a: InputSet, set_b: InputSet) -> Self {
        let sets = match kind {
            AttackType::Sniper | AttackType::BatteringRam => vec![set_a],
            AttackType::Pitchfork | AttackType::ClusterBomb => vec![set_a, set_b],
        };
        Self::with_sets(kind, template, sets)
    }

    /// True when the template explicitly marked `Content-Length` as a payload position so the
    /// sender must preserve the filled-in `Content-Length` header verbatim on the wire.
    pub fn preserves_content_length(&self) -> bool {
        !self.sync_cl
    }

    /// The baseline request: every marked position left at its template default.
    pub fn baseline_request(&self) -> String {
        let values = vec![None; self.defaults.len()];
        fill_values(&self.parts, &self.defaults, &values, self.encoding, &self.contexts, self.sync_cl)
    }

    fn value_for(&self, set_idx: usize, item_idx: usize) -> Option<String> {
        let raw = self.sets.get(set_idx)?.get(item_idx)?;
        match self.rules.get(set_idx) {
            Some(r) if !r.is_empty() => Some(apply_processing_rules(&raw, r)),
            _ => Some(raw),
        }
    }

    /// How payloads are written into the request. Encoding is the default; this is how a
    /// caller asks for the bytes to go out exactly as typed.
    pub fn with_encoding(mut self, encoding: PayloadEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// How many requests the attack sends.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Request `i` (for `i < len`): the payloads it uses (for the label) and the filled
    /// request text.
    pub fn request(&self, i: usize) -> (String, String) {
        let positions = self.defaults.len();
        let mut values: Vec<Option<String>> = vec![None; positions];
        match self.kind {
            AttackType::Sniper => {
                if let Some(slot) = i.checked_div(positions) {
                    if let Some(p) = self.value_for(0, slot) {
                        values[i % positions] = Some(p);
                    }
                }
            }
            AttackType::BatteringRam => {
                if let Some(p) = self.value_for(0, i) {
                    for v in values.iter_mut() {
                        *v = Some(p.clone());
                    }
                }
            }
            AttackType::Pitchfork => {
                for (k, slot) in values.iter_mut().enumerate().take(positions) {
                    if self.sets.get(k).is_some_and(|s| !s.is_empty()) {
                        *slot = self.value_for(k, i);
                    }
                }
            }
            AttackType::ClusterBomb => {
                // active markers, most-significant first; the last marker varies fastest,
                // so request order matches nested loops over the lists
                let active: Vec<usize> = (0..positions)
                    .filter(|&k| self.sets.get(k).is_some_and(|s| !s.is_empty()))
                    .collect();
                let mut idx = i;
                for &k in active.iter().rev() {
                    let s = &self.sets[k];
                    values[k] = self.value_for(k, idx % s.len());
                    idx /= s.len();
                }
            }
        }
        (label_of(&values), fill_values(&self.parts, &self.defaults, &values, self.encoding, &self.contexts, self.sync_cl))
    }
}

/// Headers to send for one filled-in request. The connection always goes to the attack
/// target; with `update_host` the HTTP client writes the target's host as the Host header,
/// otherwise the request's own Host header (if it has one) is sent as written.
pub fn dispatch_headers(raw: &str, update_host: bool) -> Vec<(String, String)> {
    dispatch_headers_preserving(raw, update_host, false)
}

/// Like [`dispatch_headers`], additionally preserving an explicit `Content-Length` header when
/// `preserve_content_length` is true (e.g. when `Content-Length` is a marked payload position).
pub fn dispatch_headers_preserving(
    raw: &str,
    update_host: bool,
    preserve_content_length: bool,
) -> Vec<(String, String)> {
    let parts = crate::http::parse_raw_request_bytes(raw.as_bytes());
    let mut headers = parts.headers;
    if !update_host {
        if let Some(host) = parts.host {
            headers.insert(0, ("Host".to_string(), host));
        }
    }
    if preserve_content_length {
        if let Some(cl) = parts.content_length {
            headers.push(("Content-Length".to_string(), cl));
        }
    }
    headers
}

/// How many requests an attack over N sets will produce, computed in O(positions) with zero allocations.
pub fn request_count_sets(kind: AttackType, positions: usize, counts: &[usize]) -> usize {
    if positions == 0 {
        return 0;
    }
    let s0 = counts.first().copied().unwrap_or(0);
    if s0 == 0 {
        return 0;
    }
    match kind {
        AttackType::Sniper => s0.saturating_mul(positions),
        AttackType::BatteringRam => s0,
        AttackType::Pitchfork => (0..positions)
            .filter_map(|k| counts.get(k).copied().filter(|&n| n > 0))
            .min()
            .unwrap_or(0),
        AttackType::ClusterBomb => (0..positions)
            .filter_map(|k| counts.get(k).copied().filter(|&n| n > 0))
            .try_fold(1usize, |acc, n| acc.checked_mul(n))
            .unwrap_or(usize::MAX),
    }
}

/// How many requests the attack will produce, computed in O(1) with zero allocations.
/// `set_a`/`set_b` are payload-line counts (two-set convenience wrapper).
#[cfg_attr(not(test), allow(dead_code))]
pub fn request_count(kind: AttackType, positions: usize, set_a: usize, set_b: usize) -> usize {
    request_count_sets(kind, positions, &[set_a, set_b])
}

/// Produce all the filled requests for an attack (the runner uses `AttackPlan` lazily
/// instead; this materialises the whole list, for tests and comparison).
#[cfg(test)]
pub fn requests(kind: AttackType, template: &str, set_a: &[String], set_b: &[String]) -> Vec<(String, String)> {
    let plan = AttackPlan::from_two(kind, template, set_a, set_b);
    (0..plan.len()).map(|i| plan.request(i)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::assert_table;

    /// Five finished requests, with the lengths and status codes chosen so that a text sort
    /// and a numeric sort disagree ("1024" sorts before "558" as text, after it as a number),
    /// and two of them with no response at all.
    fn results() -> Vec<IntResult> {
        let row = |request, payload: &str, status: &str, length, error: &str| IntResult {
            request,
            payload: payload.to_string(),
            status: status.to_string(),
            length,
            elapsed_ms: 0,
            differs_from_baseline: false,
            grep_matches: Vec::new(),
            extracts: Vec::new(),
            error: error.to_string(),
            history_id: 100 + request,
        };
        vec![
            row(1, "beta", "404 Not Found", 1024, ""),
            row(2, "alpha", "200 OK", 558, ""),
            row(3, "Gamma", "", 0, "timed out"),
            row(4, "delta", "500 Internal Server Error", 90, ""),
            row(5, "epsilon", "", 0, "connection refused"),
        ]
    }

    /// The request numbers `sort` puts the table in.
    fn shown(sort: IntruderSort, rows: &[IntResult]) -> Vec<usize> {
        sort.order(rows).into_iter().map(|i| rows[i].request).collect()
    }

    #[test]
    fn attack_results_sort_by_every_column_matrix() {
        use IntruderSortColumn as C;
        let rows = results();
        let cases: [(&str, Option<C>, bool, [usize; 5]); 11] = [
            ("unsorted keeps the order the results arrived in", None, false, [1, 2, 3, 4, 5]),
            ("request ascending", Some(C::Request), false, [1, 2, 3, 4, 5]),
            ("request descending", Some(C::Request), true, [5, 4, 3, 2, 1]),
            // 558 before 1024, not "1024" before "558"
            ("length ascending is numeric", Some(C::Length), false, [3, 5, 4, 2, 1]),
            ("length descending is numeric", Some(C::Length), true, [1, 2, 4, 3, 5]),
            // 200, 404, 500, then the two that never answered
            ("status ascending is numeric, no response last", Some(C::StatusCode), false, [2, 1, 4, 3, 5]),
            ("status descending is numeric, no response still last", Some(C::StatusCode), true, [4, 1, 2, 3, 5]),
            ("payload ascending ignores case", Some(C::Payload), false, [2, 1, 4, 5, 3]),
            ("payload descending ignores case", Some(C::Payload), true, [3, 5, 4, 1, 2]),
            ("error ascending, the requests that worked last", Some(C::Error), false, [5, 3, 1, 2, 4]),
            ("error descending, the requests that worked still last", Some(C::Error), true, [3, 5, 1, 2, 4]),
        ];
        assert_table!(cases, |idx, (what, column, sort_desc, want)| {
            let sort = IntruderSort { sort_column: column, sort_desc };
            assert_eq!(shown(sort, &rows), want, "case #{idx} ({what})");
            assert_eq!(rows, results(), "case #{idx} ({what}): the results themselves are untouched");
        });
    }

    #[test]
    fn clicking_a_header_sorts_by_it_then_flips_it() {
        use IntruderSortColumn as C;
        let mut sort = IntruderSort::default();
        let mut seen = Vec::new();
        // the default column, another column, then that one twice more
        for col in [C::Request, C::Length, C::Length, C::Length] {
            sort.click_column(col);
            seen.push((sort.sort_column, sort.sort_desc));
        }
        assert_eq!(seen, [
            (Some(C::Request), true),  // the column already sorted on: flip it
            (Some(C::Length), false),  // a new column: ascending
            (Some(C::Length), true),   // flip
            (Some(C::Length), false),  // and back
        ]);
    }

    /// The table draws rows by index and reports the row's history id, so the open detail pane
    /// stays on the request the user clicked however the table is sorted.
    #[test]
    fn the_open_row_follows_its_request_through_every_sort() {
        use IntruderSortColumn as C;
        let rows = results();
        let open = rows.iter().find(|r| r.request == 4).unwrap().history_id;
        let columns = [None, Some(C::Request), Some(C::Payload), Some(C::StatusCode), Some(C::Length), Some(C::Error)];
        assert_table!(columns, |idx, column| {
            for sort_desc in [false, true] {
                let order = IntruderSort { sort_column: column, sort_desc }.order(&rows);
                let picked: Vec<&IntResult> = order.iter().map(|&i| &rows[i]).filter(|r| r.history_id == open).collect();
                assert_eq!(picked.len(), 1, "case #{idx} ({column:?}, desc {sort_desc}): the open row is drawn exactly once");
                assert_eq!(picked[0].request, 4, "case #{idx} ({column:?}, desc {sort_desc}): and it is still request 4");
                assert_eq!(order.len(), rows.len(), "case #{idx} ({column:?}, desc {sort_desc}): every row is drawn");
            }
        });
    }

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|x| x.to_string()).collect()
    }

    struct AttackMatrixCase<'a> {
        name: &'a str,
        attack_type: AttackType,
        template: &'a str,
        payload_sets: Vec<Vec<String>>,
        expected_request_count: usize,
        expected_payload_combinations: Vec<(&'a str, &'a str)>,
    }

    #[test]
    fn attack_type_matrix() {
        let cases = [
            // 1 position
            AttackMatrixCase {
                name: "Sniper with 1 position and 3 payloads",
                attack_type: AttackType::Sniper,
                template: "GET /item?id=§1§ HTTP/1.1",
                payload_sets: vec![v(&["10", "20", "30"])],
                expected_request_count: 3,
                expected_payload_combinations: vec![
                    ("10", "GET /item?id=10 HTTP/1.1"),
                    ("20", "GET /item?id=20 HTTP/1.1"),
                    ("30", "GET /item?id=30 HTTP/1.1"),
                ],
            },
            AttackMatrixCase {
                name: "BatteringRam with 1 position and 2 payloads",
                attack_type: AttackType::BatteringRam,
                template: "GET /item?id=§1§ HTTP/1.1",
                payload_sets: vec![v(&["A", "B"])],
                expected_request_count: 2,
                expected_payload_combinations: vec![
                    ("A", "GET /item?id=A HTTP/1.1"),
                    ("B", "GET /item?id=B HTTP/1.1"),
                ],
            },
            // 2 positions
            AttackMatrixCase {
                name: "Sniper with 2 positions keeps base value in non-targeted position",
                attack_type: AttackType::Sniper,
                template: "a=§x§&b=§y§",
                payload_sets: vec![v(&["P", "Q"])],
                expected_request_count: 4,
                expected_payload_combinations: vec![
                    ("P", "a=P&b=y"),
                    ("P", "a=x&b=P"),
                    ("Q", "a=Q&b=y"),
                    ("Q", "a=x&b=Q"),
                ],
            },
            AttackMatrixCase {
                name: "BatteringRam with 2 positions broadcasts same payload to all positions",
                attack_type: AttackType::BatteringRam,
                template: "a=§x§&b=§y§",
                payload_sets: vec![v(&["P", "Q"])],
                expected_request_count: 2,
                expected_payload_combinations: vec![
                    ("P, P", "a=P&b=P"),
                    ("Q, Q", "a=Q&b=Q"),
                ],
            },
            AttackMatrixCase {
                name: "Pitchfork with 2 positions zips in lockstep up to shortest list",
                attack_type: AttackType::Pitchfork,
                template: "u=§x§&p=§y§",
                payload_sets: vec![v(&["a", "b", "c"]), v(&["1", "2"])],
                expected_request_count: 2,
                expected_payload_combinations: vec![
                    ("a, 1", "u=a&p=1"),
                    ("b, 2", "u=b&p=2"),
                ],
            },
            AttackMatrixCase {
                name: "ClusterBomb with 2 positions produces Cartesian product (last position fastest)",
                attack_type: AttackType::ClusterBomb,
                template: "u=§x§&p=§y§",
                payload_sets: vec![v(&["a", "b"]), v(&["1", "2", "3"])],
                expected_request_count: 6,
                expected_payload_combinations: vec![
                    ("a, 1", "u=a&p=1"),
                    ("a, 2", "u=a&p=2"),
                    ("a, 3", "u=a&p=3"),
                    ("b, 1", "u=b&p=1"),
                    ("b, 2", "u=b&p=2"),
                    ("b, 3", "u=b&p=3"),
                ],
            },
            // 3 positions
            AttackMatrixCase {
                name: "Sniper with 3 positions and 2 payloads",
                attack_type: AttackType::Sniper,
                template: "§a§-§b§-§c§",
                payload_sets: vec![v(&["1", "2"])],
                expected_request_count: 6,
                expected_payload_combinations: vec![
                    ("1", "1-b-c"),
                    ("1", "a-1-c"),
                    ("1", "a-b-1"),
                    ("2", "2-b-c"),
                    ("2", "a-2-c"),
                    ("2", "a-b-2"),
                ],
            },
            AttackMatrixCase {
                name: "BatteringRam with 3 positions broadcasts one value everywhere",
                attack_type: AttackType::BatteringRam,
                template: "a=§x§&b=§y§&c=§z§",
                payload_sets: vec![v(&["P", "Q"])],
                expected_request_count: 2,
                expected_payload_combinations: vec![
                    ("P, P, P", "a=P&b=P&c=P"),
                    ("Q, Q, Q", "a=Q&b=Q&c=Q"),
                ],
            },
            AttackMatrixCase {
                name: "Pitchfork with 3 positions and 3 payload sets",
                attack_type: AttackType::Pitchfork,
                template: "§p§-§q§-§r§",
                payload_sets: vec![v(&["a", "b"]), v(&["1", "2", "3"]), v(&["x", "y"])],
                expected_request_count: 2,
                expected_payload_combinations: vec![
                    ("a, 1, x", "a-1-x"),
                    ("b, 2, y", "b-2-y"),
                ],
            },
            AttackMatrixCase {
                name: "ClusterBomb with 3 positions and 3 payload sets (2x3x2 = 12)",
                attack_type: AttackType::ClusterBomb,
                template: "§p§-§q§-§r§",
                payload_sets: vec![v(&["a", "b"]), v(&["1", "2", "3"]), v(&["x", "y"])],
                expected_request_count: 12,
                expected_payload_combinations: vec![
                    ("a, 1, x", "a-1-x"),
                    ("a, 1, y", "a-1-y"),
                    ("a, 2, x", "a-2-x"),
                    ("a, 2, y", "a-2-y"),
                    ("a, 3, x", "a-3-x"),
                    ("a, 3, y", "a-3-y"),
                    ("b, 1, x", "b-1-x"),
                    ("b, 1, y", "b-1-y"),
                    ("b, 2, x", "b-2-x"),
                    ("b, 2, y", "b-2-y"),
                    ("b, 3, x", "b-3-x"),
                    ("b, 3, y", "b-3-y"),
                ],
            },
            // Edge cases: unclosed final marker, zero markers, empty primary set
            AttackMatrixCase {
                name: "unclosed final marker is ignored without panic",
                attack_type: AttackType::Sniper,
                template: "a§b§c§d",
                payload_sets: vec![v(&["P"])],
                expected_request_count: 1,
                expected_payload_combinations: vec![("P", "aPc")],
            },
            AttackMatrixCase {
                name: "template without markers produces 0 requests",
                attack_type: AttackType::BatteringRam,
                template: "no markers here",
                payload_sets: vec![v(&["P"])],
                expected_request_count: 0,
                expected_payload_combinations: vec![],
            },
            AttackMatrixCase {
                name: "empty primary payload set produces 0 requests",
                attack_type: AttackType::ClusterBomb,
                template: "a=§x§&b=§y§",
                payload_sets: vec![vec![], v(&["p"])],
                expected_request_count: 0,
                expected_payload_combinations: vec![],
            },
        ];

        assert_table!(cases, |idx, case| {
            let plan = AttackPlan::new(case.attack_type, case.template, &case.payload_sets);
            assert_eq!(plan.len(), case.expected_request_count, "case #{idx} ({}) count", case.name);
            assert_eq!(plan.is_empty(), case.expected_request_count == 0, "case #{idx} ({}) is_empty", case.name);
            let generated: Vec<(String, String)> = (0..plan.len()).map(|i| plan.request(i)).collect();
            let expected: Vec<(String, String)> = case
                .expected_payload_combinations
                .iter()
                .map(|(l, r)| (l.to_string(), r.to_string()))
                .collect();
            assert_eq!(generated, expected, "case #{idx} ({}) combinations", case.name);
        });

        // Verify lazy AttackPlan::from_two matches eager requests() and request_count() across all modes
        let t = "u=§x§&p=§y§&z=§q§";
        for kind in AttackType::ALL {
            for (a, b) in [
                (v(&["1", "2", "3"]), v(&["p", "q"])),
                (v(&["only"]), vec![]),
                (vec![], v(&["p"])),
                (v(&["a", "b", "c", "d"]), v(&["x", "y", "z"])),
            ] {
                let plan = AttackPlan::from_two(kind, t, &a, &b);
                let eager = requests(kind, t, &a, &b);
                assert_eq!(plan.len(), eager.len(), "{} count", kind.label());
                assert_eq!(request_count(kind, count_positions(t), a.len(), b.len()), eager.len(), "{} request_count", kind.label());
                for (i, expected) in eager.iter().enumerate() {
                    assert_eq!(&plan.request(i), expected, "{} request {i}", kind.label());
                }
            }
        }
        assert_eq!(split_template("plain"), (vec!["plain".to_string()], Vec::<String>::new()));
    }

    #[test]
    fn auto_positions_delimiter_matrix() {
        let cases: [(&str, &str, &str, usize); 6] = [
            (
                "marks query, Cookie header, and form body simultaneously",
                "POST /a?x=1&y=2 HTTP/1.1\nCookie: s=abc; t=9\nHost: h\n\nu=me&p=pw",
                "POST /a?x=§1§&y=§2§ HTTP/1.1\nCookie: s=§abc§; t=§9§\nHost: h\n\nu=§me§&p=§pw§",
                6,
            ),
            (
                "stops before CRLF, semicolon, ampersand, and trailing blank lines",
                "POST /login?a=1;b=2 HTTP/1.1\r\nHost: example.com\r\nCookie: sid=tok123\r\n\r\nuser=admin&pass=secret\r\n\r\n",
                "POST /login?a=§1§;b=§2§ HTTP/1.1\r\nHost: example.com\r\nCookie: sid=§tok123§\r\n\r\nuser=§admin§&pass=§secret§\r\n\r\n",
                5,
            ),
            (
                "stops before trailing spaces and newlines in form body",
                "POST /api HTTP/1.1\nHost: example.com\n\nq=search_term   \n\n",
                "POST /api HTTP/1.1\nHost: example.com\n\nq=§search_term§   \n\n",
                1,
            ),
            (
                "marks JSON string, number, and boolean values without consuming quotes or commas",
                "POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"key\": \"value\", \"count\": 123, \"active\": true}\r\n",
                "POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"key\": \"§value§\", \"count\": §123§, \"active\": §true§}\r\n",
                3,
            ),
            (
                "handles JSON escaped quotes inside string values",
                "POST /api HTTP/1.1\nHost: h\n\n{\"msg\":\"he said \\\"hi\\\"\",\"n\":-42}",
                "POST /api HTTP/1.1\nHost: h\n\n{\"msg\":\"§he said \\\"hi\\\"§\",\"n\":§-42§}",
                2,
            ),
            (
                "clears pre-existing § markers before re-marking",
                "GET /p?x=§old§ HTTP/1.1\nHost: §h§\n\n",
                "GET /p?x=§old§ HTTP/1.1\nHost: h\n\n",
                1,
            ),
        ];

        assert_table!(cases, |idx, (name, input, expected_marked, expected_count)| {
            let marked = auto_positions(input);
            assert_eq!(marked, expected_marked, "case #{idx} ({name}) marked output");
            assert_eq!(count_positions(&marked), expected_count, "case #{idx} ({name}) position count");
        });
    }

    #[test]
    fn content_length_and_header_recalculation_matrix() {
        let cl_cases: [(&str, &str, &[&str], &[&str]); 3] = [
            (
                "LF request updates Content-Length across varying payload sizes",
                "POST /login HTTP/1.1\nHost: example.com\nContent-Length: 9\n\nuser=§root§",
                &["a", "administrator", ""],
                &[
                    "POST /login HTTP/1.1\nHost: example.com\nContent-Length: 6\n\nuser=a",
                    "POST /login HTTP/1.1\nHost: example.com\nContent-Length: 18\n\nuser=administrator",
                    "POST /login HTTP/1.1\nHost: example.com\nContent-Length: 5\n\nuser=",
                ],
            ),
            (
                "CRLF request preserves CRLF and updates case-insensitive content-length",
                "POST /api HTTP/1.1\r\nHost: example.com\r\ncontent-length: 12\r\n\r\n{\"k\":\"§val§\"}",
                &["x", "longer_payload_value"],
                &[
                    "POST /api HTTP/1.1\r\nHost: example.com\r\ncontent-length: 9\r\n\r\n{\"k\":\"x\"}",
                    "POST /api HTTP/1.1\r\nHost: example.com\r\ncontent-length: 28\r\n\r\n{\"k\":\"longer_payload_value\"}",
                ],
            ),
            (
                "request without Content-Length header leaves headers untouched",
                "POST /api HTTP/1.1\nHost: example.com\n\nbody=§x§",
                &["short", "much_longer"],
                &[
                    "POST /api HTTP/1.1\nHost: example.com\n\nbody=short",
                    "POST /api HTTP/1.1\nHost: example.com\n\nbody=much_longer",
                ],
            ),
        ];

        assert_table!(cl_cases, |idx, (name, template, payloads, expected_requests)| {
            let plan = AttackPlan::from_two(AttackType::Sniper, template, &v(payloads), &[]);
            let got: Vec<String> = (0..plan.len()).map(|i| plan.request(i).1).collect();
            let expected: Vec<String> = expected_requests.iter().map(|s| s.to_string()).collect();
            assert_eq!(got, expected, "case #{idx} ({name})");
        });

        // Host header recalculation / preservation in dispatch_headers
        let raw = "GET /a HTTP/1.1\nHost: §x§.internal\nCookie: c=1\n\n";
        let filled = &requests(AttackType::Sniper, raw, &v(&["evil"]), &[])[0].1;
        let has_host = |h: &[(String, String)]| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")).map(|(_, v)| v.clone());
        assert_eq!(has_host(&dispatch_headers(filled, true)), None);
        let off = dispatch_headers(filled, false);
        assert_eq!(has_host(&off).as_deref(), Some("evil.internal"));
        assert!(off.iter().any(|(k, v)| k == "Cookie" && v == "c=1"));
        assert_eq!(has_host(&dispatch_headers("GET / HTTP/1.1\nAccept: */*\n\n", false)), None);
    }

    /// A wordlist on disk is read a line at a time as values are asked for, in order or not:
    /// blank lines are skipped, line endings dropped, and the values match the list as the
    /// panel would read it.
    #[test]
    fn a_word_file_is_read_lazily_and_matches_the_list() {
        let dir = std::env::temp_dir().join(format!("forge-wordfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("words.txt");
        // more than two strides of values, with blank lines, CRLF endings and a line that is
        // not UTF-8 among them
        let mut body = Vec::new();
        for n in 0..(WordFile::STRIDE * 2 + 37) {
            body.extend_from_slice(format!("word{n}").as_bytes());
            body.extend_from_slice(if n % 3 == 0 { b"\r\n" } else { b"\n" });
            if n % 100 == 0 {
                body.extend_from_slice(b"   \n\n");
            }
        }
        body.extend_from_slice(&[b'x', 0xff, b'\n']);
        std::fs::write(&path, &body).unwrap();
        let expected: Vec<String> = crate::codec::payload_lines(&String::from_utf8_lossy(&body)).into_iter().map(|l| l.trim_end_matches('\r').to_string()).collect();

        let set = InputSource::File { path: path.display().to_string() }.build("").expect("it opens");
        assert_eq!(set.len(), expected.len());
        let in_order: Vec<String> = (0..set.len()).map(|i| set.get(i).unwrap()).collect();
        assert_eq!(in_order, expected, "read in order");
        for i in [expected.len() - 1, 0, WordFile::STRIDE, WordFile::STRIDE - 1, 700, 3, expected.len() / 2] {
            assert_eq!(set.get(i).as_deref(), Some(expected[i].as_str()), "read out of order: {i}");
        }
        assert_eq!(set.get(expected.len()), None);
        if let InputSet::File(f) = &set {
            assert_eq!(f.marks.len(), expected.len().div_ceil(WordFile::STRIDE), "one mark per stride, not one per line");
        }
        assert!(InputSource::File { path: dir.join("absent.txt").display().to_string() }.build("").is_err());

        // an attack over a generated set and the file: Cluster bomb pairs every value of each
        let plan = AttackPlan::from_two_sets(AttackType::ClusterBomb, "GET /?a=§1§&b=§2§ HTTP/1.1\n\n", InputSet::numbers(1, 2, 1, 0, ""), set.clone());
        assert_eq!(plan.len(), 2 * expected.len());
        assert_eq!(plan.request(1).1, format!("GET /?a=1&b={} HTTP/1.1\n\n", expected[1]));
        assert_eq!(plan.request(expected.len()).1, format!("GET /?a=2&b={} HTTP/1.1\n\n", expected[0]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every kind of input iteration set yields its values by index, in the same order the
    /// old generators built them, without building them first.
    #[test]
    fn input_sets_matrix() {
        let cases: Vec<(&str, InputSet, Vec<&str>)> = vec![
            ("a list keeps its items exactly", InputSet::List(v(&["admin", "guest", "root"])), vec!["admin", "guest", "root"]),
            ("numbers ascending in steps of 5, with a prefix", InputSet::numbers(10, 25, 5, 0, "id_"), vec!["id_10", "id_15", "id_20", "id_25"]),
            ("numbers zero-padded to 3", InputSet::numbers(1, 3, 1, 3, "u"), vec!["u001", "u002", "u003"]),
            ("numbers descending", InputSet::numbers(3, 1, -1, 0, ""), vec!["3", "2", "1"]),
            ("a step of 0 gives nothing", InputSet::numbers(1, 5, 0, 0, ""), vec![]),
            ("a step that never reaches the end gives nothing", InputSet::numbers(5, 1, 1, 0, ""), vec![]),
            ("a step past the end stops before it", InputSet::numbers(0, 10, 4, 0, ""), vec!["0", "4", "8"]),
            ("combinations, the last slot fastest", InputSet::combinations(vec![v(&["admin", "dev"]), v(&["1", "2"])], ":"), vec!["admin:1", "admin:2", "dev:1", "dev:2"]),
            ("an empty slot gives nothing", InputSet::combinations(vec![v(&["a"]), vec![]], ":"), vec![]),
            ("characters, shortest first", InputSet::characters("ab", 1, 2, "p_"), vec!["p_a", "p_b", "p_aa", "p_ab", "p_ba", "p_bb"]),
            ("a repeated character counts once", InputSet::characters("aab", 1, 1, ""), vec!["a", "b"]),
        ];
        assert_table!(cases, |idx, (name, set, expected)| {
            let expected: Vec<String> = expected.into_iter().map(String::from).collect();
            assert_eq!(set.len(), expected.len(), "case #{idx} ({name}): the count");
            let got: Vec<String> = (0..set.len()).map(|i| set.get(i).expect("in range")).collect();
            assert_eq!(got, expected, "case #{idx} ({name})");
            assert_eq!(set.get(set.len()), None, "case #{idx} ({name}): nothing past the end");
        });

        // huge sets are counted without being built, and any value is reachable directly
        let all = InputSet::numbers(i64::MIN, i64::MAX, 1, 0, "");
        assert_eq!(all.len(), usize::MAX, "a span too large to count saturates");
        let four = InputSet::characters("abcdefghijklmnopqrstuvwxyz0123456789", 4, 4, "");
        assert_eq!(four.len(), 36usize.pow(4));
        assert_eq!(four.get(0).as_deref(), Some("aaaa"));
        assert_eq!(four.get(36usize.pow(4) - 1).as_deref(), Some("9999"));
        assert_eq!(four.get(37).as_deref(), Some("aabb"), "index 37 is 1*36 + 1");
        assert_eq!(InputSet::characters("ab", 1, 64, "").len(), usize::MAX, "a length too long to count saturates");

        // Built-in PRESETS table
        assert_eq!(preset_lines("HTTP verbs").unwrap().lines().next(), Some("GET"));
        assert_eq!(preset_lines("Parameter names").unwrap().lines().count(), 7);
        assert!(preset_lines("API routes").unwrap().contains("/metrics"));
        assert_eq!(preset_lines("Nonexistent"), None);
        for (name, lines) in PRESETS {
            assert!(!lines.is_empty(), "{name}");
        }
    }

    /// A payload carrying characters that mean something in a URL is percent-encoded before it
    /// is substituted, so it reaches the server as one value.
    ///
    /// Sent raw, a space ends the request line and everything after it is read as the HTTP
    /// version; an `&` starts a new parameter. Either way the target sees something other than
    /// the test vector and answers 200, so the results table looks healthy and the finding is
    /// missed.
    #[test]
    fn payloads_are_percent_encoded_so_they_cannot_break_the_request() {
        let template = "GET /s?q=\u{a7}seed\u{a7} HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let cases = [
            ("a space", "1 OR 1", "q=1%20OR%201"),
            ("an ampersand", "a&b=c", "q=a%26b%3dc"),
            ("an equals sign", "x=y", "q=x%3dy"),
            ("a hash", "a#b", "q=a%23b"),
            ("a percent", "100%", "q=100%25"),
            ("plain text is left alone", "simple", "q=simple"),
        ];
        assert_table!(cases, |(name, payload, expected)| {
            let plan = AttackPlan::from_two(AttackType::Sniper, template, &[payload.to_string()], &[]);
            let (_, req) = plan.request(0);
            assert!(req.contains(expected), "{name}: expected {expected} in {req:?}");
            assert!(req.starts_with("GET /s?q="), "{name}: the request line is intact: {req:?}");
        });
    }

    /// The raw setting turns encoding off for the operator who needs the exact bytes on the
    /// wire -- testing how a server parses a malformed request, say.
    #[test]
    fn raw_encoding_substitutes_the_payload_byte_for_byte() {
        let template = "GET /s?q=\u{a7}seed\u{a7} HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let plan = AttackPlan::from_two(AttackType::Sniper, template, &["1 OR 1".to_string()], &[])
            .with_encoding(PayloadEncoding::Raw);
        let (_, req) = plan.request(0);
        assert!(req.contains("q=1 OR 1"), "the payload is sent as written: {req:?}");
    }

    /// Encoding touches the payload only: a position left at its default is untouched, so a
    /// template's own punctuation survives.
    #[test]
    fn encoding_leaves_unfilled_positions_at_their_written_default() {
        let template = "POST /f HTTP/1.1\r\nHost: a.test\r\n\r\na=\u{a7}one\u{a7}&b=\u{a7}two two\u{a7}";
        // Sniper fills one position at a time: the other keeps the default, spaces and all
        let plan = AttackPlan::from_two(AttackType::Sniper, template, &["x y".to_string()], &[]);
        let (_, req) = plan.request(0);
        assert!(req.contains("a=x%20y"), "the filled position is encoded: {req:?}");
        assert!(req.contains("b=two two"), "the default is left as written: {req:?}");
    }

    /// The marked-position count reads as English at one, which is the count a request most
    /// often has.
    #[test]
    fn one_payload_position_is_not_plural() {
        let cases = [(0, "0 payload positions"), (1, "1 payload position"), (2, "2 payload positions")];
        assert_table!(cases, |(n, expected)| {
            assert_eq!(positions_label(n), expected);
        });
    }

    #[test]
    fn each_position_is_encoded_for_where_it_sits() {
        let template = "POST /s?q=§a§ HTTP/1.1\nHost: x\nX-Note: §b§\nCookie: c=§c§\nContent-Type: application/json\n\n{\"name\":\"§d§\",\"n\":§e§}";
        let (parts, defaults) = split_template(template);
        assert_eq!(
            position_contexts(&parts, &defaults),
            vec![PositionContext::Url, PositionContext::Header, PositionContext::Url, PositionContext::JsonString, PositionContext::Raw]
        );
        let plan = AttackPlan::new(AttackType::BatteringRam, template, &[vec!["x \"y\"\r\n".to_string()]]);
        let (_, req) = plan.request(0);
        assert!(req.contains("?q=x%20%22y%22%0d%0a HTTP/1.1"), "{req}");
        assert!(req.contains("X-Note: x \"y\"\n"), "no line break reaches a header: {req}");
        assert!(req.contains(r#""name":"x \"y\"\r\n""#), "JSON-escaped inside the string: {req}");
    }

    #[test]
    fn an_escaped_quote_does_not_end_a_json_string() {
        let template = "POST / HTTP/1.1\n\n{\"a\":\"x\\\"y §p§\"}";
        let (parts, defaults) = split_template(template);
        assert_eq!(position_contexts(&parts, &defaults), vec![PositionContext::JsonString]);
    }

    #[test]
    fn processing_rules_chain_and_apply_lazily_in_attack_plan() {
        let rules = vec![
            ProcessingRule::Prefix { value: "usr_".into() },
            ProcessingRule::Suffix { value: "!".into() },
            ProcessingRule::Uppercase,
            ProcessingRule::RegexReplace { pattern: "!".into(), replacement: "_ok".into() },
        ];
        assert_eq!(apply_processing_rules("alice", &rules), "USR_ALICE_ok");
        assert_eq!(ProcessingRule::Base64Encode.apply("hi"), "aGk=");
        assert_eq!(ProcessingRule::Base64Decode.apply("aGk="), "hi");
        assert_eq!(ProcessingRule::HexEncode.apply("AB"), "4142");
        assert_eq!(ProcessingRule::HashSha256.apply("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        let template = "GET /api?u=§a§&p=§b§&r=§c§ HTTP/1.1\r\nHost: x.test\r\n\r\n";
        let sets = vec![
            InputSet::List(vec!["a".into(), "b".into()]),
            InputSet::List(vec!["1".into(), "2".into()]),
            InputSet::List(vec!["x".into(), "y".into()]),
        ];
        let set_rules = vec![
            vec![ProcessingRule::Prefix { value: "u-".into() }],
            vec![ProcessingRule::Suffix { value: "0".into() }],
            vec![ProcessingRule::Uppercase],
        ];
        let plan = AttackPlan::with_sets_and_rules(AttackType::ClusterBomb, template, sets, set_rules);
        assert_eq!(plan.len(), 8);
        assert_eq!(request_count_sets(AttackType::ClusterBomb, 3, &[2, 2, 2]), 8);
        assert_eq!(request_count_sets(AttackType::Pitchfork, 3, &[2, 3, 4]), 2);
        let (lbl, req) = plan.request(0);
        assert_eq!(lbl, "u-a, 10, X");
        assert!(req.contains("u=u-a&p=10&r=X"));
        assert!(plan.baseline_request().contains("u=a&p=b&r=c"));
    }

    #[test]
    fn grep_match_extract_baseline_and_filter_work() {
        let gm = GrepMatchRule { label: "Flag".into(), pattern: "secret-\\d+".into(), regex: true, case_sensitive: false };
        assert!(gm.matches("HTTP/1.1 200 OK\n\nFound SECRET-42 here"));
        assert!(!gm.matches("HTTP/1.1 200 OK\n\nnothing"));

        let ge = GrepExtractRule { name: "Role".into(), pattern: r#""role"\s*:\s*"([^"]+)""#.into() };
        assert_eq!(ge.extract(r#"{"role": "admin"}"#), "admin");
        assert_eq!(ge.extract("{}"), "");

        let base = BaselineRef::from_response("200 OK", 20, "welcome guest user!!");
        assert!(!base.differs_from("200 OK", 20, "welcome guest user!!"));
        assert!(base.differs_from("403 Forbidden", 20, "welcome guest user!!"));
        assert!(base.differs_from("200 OK", 200, "a completely different page with much more content than baseline"));

        let rows = vec![
            IntResult { request: 1, payload: "a".into(), status: "200 OK".into(), length: 100, elapsed_ms: 40, differs_from_baseline: false, grep_matches: vec![], extracts: vec!["user".into()], error: String::new(), history_id: 1 },
            IntResult { request: 2, payload: "b".into(), status: "200 OK".into(), length: 240, elapsed_ms: 15, differs_from_baseline: true, grep_matches: vec!["Flag".into()], extracts: vec!["admin".into()], error: String::new(), history_id: 2 },
            IntResult { request: 3, payload: "c".into(), status: "404 Not Found".into(), length: 10, elapsed_ms: 90, differs_from_baseline: true, grep_matches: vec![], extracts: vec!["".into()], error: String::new(), history_id: 3 },
        ];
        let mut f = IntruderFilter { differs_only: true, status_filter: "2xx".into(), ..Default::default() };
        let sort = IntruderSort { sort_column: Some(IntruderSortColumn::ElapsedMs), sort_desc: false };
        assert_eq!(sort.filtered_order(&rows, &f), vec![1]);
        f.differs_only = false;
        f.status_filter = "!404".into();
        assert_eq!(sort.filtered_order(&rows, &f), vec![1, 0]);
    }

    #[test]
    fn attack_config_round_trips_json() {
        let cfg = AttackConfig {
            version: 1,
            target: "https://api.example".into(),
            template: "GET /?a=§1§&b=§2§&c=§3§ HTTP/1.1\nHost: api.example\n\n".into(),
            attack_type: AttackType::Pitchfork,
            update_host: false,
            payload_encoding: PayloadEncoding::Raw,
            sets: vec![
                PayloadSetConfig { source: InputSource::List, list: "a\nb".into(), rules: vec![ProcessingRule::Uppercase] },
                PayloadSetConfig { source: InputSource::Numbers { from: 1, to: 2, step: 1, pad: 0, prefix: String::new() }, list: String::new(), rules: vec![] },
                PayloadSetConfig { source: InputSource::List, list: "x\ny".into(), rules: vec![ProcessingRule::HashMd5] },
            ],
            grep_match: vec![GrepMatchRule { label: "Hit".into(), pattern: "ok".into(), regex: false, case_sensitive: false }],
            grep_extract: vec![GrepExtractRule { name: "Id".into(), pattern: "id=(\\d+)".into() }],
            compare_baseline: true,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let back: AttackConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
    }
}
