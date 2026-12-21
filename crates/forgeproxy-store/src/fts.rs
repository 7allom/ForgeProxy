//! FTS5 indexing, header/body extraction, binary sniffing, metadata bitmask flags, and
//! crash-resumable backfill for schema v5 `.forge` databases.

use crate::http::{self, EntryRow, HttpEntry};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;

/// Maximum bytes of raw request or response headers indexed into `entries_fts`.
pub const FTS_MAX_HEADERS_BYTES: usize = 16 * 1024;
/// Maximum bytes of request or response body text indexed into `entries_fts`.
pub const FTS_MAX_BODY_BYTES: usize = 64 * 1024;
/// Databases with at most this many entries backfill synchronously inside `open_db`.
pub const FTS_BACKFILL_SYNC_THRESHOLD: usize = 2_000;
/// Number of entries processed per atomic backfill transaction chunk.
pub const FTS_BACKFILL_CHUNK_SIZE: usize = 250;

/// `meta` key set to `"1"` once schema v5 backfill finishes.
pub const FTS_BACKFILL_DONE_KEY: &str = "fts_backfill_done";
/// `meta` key storing the last backfilled entry id during chunked background backfill.
pub const FTS_BACKFILL_CURSOR_KEY: &str = "fts_backfill_cursor";

/// `entries.flags` bitmask constants.
pub const FLAG_HAS_COOKIE: i64 = 1 << 0;
pub const FLAG_HAS_AUTH: i64 = 1 << 1;
pub const FLAG_HAS_BODY: i64 = 1 << 2;
pub const FLAG_HAS_JSON: i64 = 1 << 3;
pub const FLAG_HAS_GRAPHQL: i64 = 1 << 4;
pub const FLAG_HAS_HIGHLIGHT: i64 = 1 << 5;
pub const FLAG_HAS_COMMENT: i64 = 1 << 6;
pub const FLAG_HAS_TAG: i64 = 1 << 7;
/// Internal flag set when headers/body were truncated past FTS5 caps or body was binary-skipped.
/// Allows regex pre-filtering to include partial/unindexed entries without missing matches.
pub const FLAG_FTS_PARTIAL: i64 = 1 << 8;

/// Mask of flag bits derived purely from `EntryRow` metadata (updated on annotation edits).
pub const ROW_FLAG_MASK: i64 =
    FLAG_HAS_GRAPHQL | FLAG_HAS_HIGHLIGHT | FLAG_HAS_COMMENT | FLAG_HAS_TAG;

/// Mask of flag bits derived from request/response messages (preserved on annotation edits).
pub const MESSAGE_FLAG_MASK: i64 =
    FLAG_HAS_COOKIE | FLAG_HAS_AUTH | FLAG_HAS_BODY | FLAG_HAS_JSON | FLAG_FTS_PARTIAL;

/// Columns added to `entries` in schema v5.
pub const V5_COLUMNS: [(&str, &str); 5] = [
    ("path", "TEXT NOT NULL DEFAULT ''"),
    ("status_code", "INTEGER"),
    ("length", "INTEGER NOT NULL DEFAULT 0"),
    ("elapsed_ms", "INTEGER NOT NULL DEFAULT 0"),
    ("flags", "INTEGER NOT NULL DEFAULT 0"),
];

/// SQL statements to create the `entries_fts` virtual table and v5 B-tree indexes.
pub const V5_SCHEMA: &str = "
    CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
        host,
        path,
        req_headers,
        req_body,
        res_headers,
        res_body,
        meta_text,
        tokenize = 'unicode61 remove_diacritics 2 tokenchars ''_'''
    );
    CREATE INDEX IF NOT EXISTS idx_entries_status_code ON entries(status_code);
    CREATE INDEX IF NOT EXISTS idx_entries_length ON entries(length);
    CREATE INDEX IF NOT EXISTS idx_entries_elapsed_ms ON entries(elapsed_ms);
";

/// Extracted, capped text columns ready to bind into `entries_fts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtsDoc {
    pub host: String,
    pub path: String,
    pub req_headers: String,
    pub req_body: String,
    pub res_headers: String,
    pub res_body: String,
    pub meta_text: String,
    pub flags: i64,
}

/// Truncate UTF-8 text cleanly on a character boundary without appending a synthetic suffix.
pub fn cap_utf8_clean(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let cut = s.floor_char_boundary(max_bytes);
    &s[..cut]
}

/// Whether a MIME type denotes a binary format whose body should be skipped from FTS5.
pub fn is_binary_mime(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("image/")
        || base.starts_with("audio/")
        || base.starts_with("video/")
        || base.starts_with("font/")
        || matches!(
            base.as_str(),
            "application/octet-stream"
                | "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/wasm"
                | "application/vnd.ms-fontobject"
        )
}

/// Sniff the first 512 bytes of a body: binary if it contains NUL or >30% non-whitespace
/// ASCII control bytes (`< 0x20` excluding `\t`, `\n`, `\r`).
pub fn looks_binary(body: &[u8]) -> bool {
    let sample = &body[..body.len().min(512)];
    if sample.is_empty() {
        return false;
    }
    let mut control = 0usize;
    for &b in sample {
        if b == 0 {
            return true;
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
            control += 1;
        }
    }
    control * 10 > sample.len() * 3
}

/// Compute `meta_text` (comment, tags, graphql, mime) for FTS5 indexing.
pub fn build_meta_text(row: &EntryRow) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(3 + row.tags.len());
    let comment = row.comment.trim();
    if !comment.is_empty() {
        parts.push(comment);
    }
    for tag in &row.tags {
        let t = tag.trim();
        if !t.is_empty() {
            parts.push(t);
        }
    }
    let gql = row.graphql.trim();
    if !gql.is_empty() {
        parts.push(gql);
    }
    let mime = row.mime.trim();
    if !mime.is_empty() {
        parts.push(mime);
    }
    parts.join(" ")
}

/// Compute the row-derived flag bits (bits 4..=7).
pub fn compute_row_flags(row: &EntryRow) -> i64 {
    let mut flags = 0i64;
    if !row.graphql.is_empty() {
        flags |= FLAG_HAS_GRAPHQL;
    }
    if row.highlight.is_some() {
        flags |= FLAG_HAS_HIGHLIGHT;
    }
    if !row.comment.trim().is_empty() {
        flags |= FLAG_HAS_COMMENT;
    }
    if !row.tags.is_empty() {
        flags |= FLAG_HAS_TAG;
    }
    flags
}

fn scan_header_flags(head: &[u8], flags: &mut i64) {
    // Skip start line (request line / status line).
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = trim_ascii_bytes(&line[..colon]);
        if name.eq_ignore_ascii_case(b"cookie") || name.eq_ignore_ascii_case(b"set-cookie") {
            *flags |= FLAG_HAS_COOKIE;
        } else if name.eq_ignore_ascii_case(b"authorization")
            || name.eq_ignore_ascii_case(b"proxy-authorization")
            || name.eq_ignore_ascii_case(b"x-api-key")
        {
            *flags |= FLAG_HAS_AUTH;
        }
    }
}

fn trim_ascii_bytes(mut b: &[u8]) -> &[u8] {
    while let Some(first) = b.first() {
        if first.is_ascii_whitespace() {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(last) = b.last() {
        if last.is_ascii_whitespace() {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

fn starts_with_json_sigil(body: &[u8]) -> bool {
    let Some(first) = body.iter().find(|b| !b.is_ascii_whitespace()) else {
        return false;
    };
    matches!(*first, b'{' | b'[')
}

fn decode_capped(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    let truncated = bytes.len() > max_bytes;
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let lossy = String::from_utf8_lossy(slice);
    let clean = cap_utf8_clean(&lossy, max_bytes);
    (clean.to_string(), truncated || clean.len() < lossy.len())
}

fn extract_message(raw: &[u8], mime: &str, check_mime_binary: bool) -> (String, String, bool, bool, bool) {
    let (head, body) = http::split_head_body_bytes(raw);
    let (headers, head_truncated) = decode_capped(head, FTS_MAX_HEADERS_BYTES);
    let has_body = !body.is_empty();
    let skip_body = has_body && ((check_mime_binary && is_binary_mime(mime)) || looks_binary(body));
    let is_json = has_body && !skip_body && starts_with_json_sigil(body);
    let (body_text, body_truncated) = if !has_body || skip_body {
        (String::new(), skip_body)
    } else {
        decode_capped(body, FTS_MAX_BODY_BYTES)
    };
    let partial = head_truncated || body_truncated;
    (headers, body_text, has_body, is_json, partial)
}

/// Extract FTS5 text fields and metadata flags from an `HttpEntry` (without mutating it).
pub fn extract_doc(entry: &HttpEntry) -> FtsDoc {
    extract_doc_parts(&entry.row, entry.request.bytes(), entry.response.bytes())
}

/// Extract FTS5 text fields and metadata flags from an `EntryRow` and raw message bytes.
pub fn extract_doc_parts(row: &EntryRow, req_bytes: &[u8], res_bytes: &[u8]) -> FtsDoc {
    let mut flags = compute_row_flags(row);
    let (req_head_raw, _) = http::split_head_body_bytes(req_bytes);
    let (res_head_raw, _) = http::split_head_body_bytes(res_bytes);
    scan_header_flags(req_head_raw, &mut flags);
    scan_header_flags(res_head_raw, &mut flags);

    if contains_ascii_ignore_case(row.mime.as_bytes(), b"json") {
        flags |= FLAG_HAS_JSON;
    }

    // Request MIME isn't stored separately on EntryRow; rely on content sniffing for requests
    // and both MIME + content sniffing for responses.
    let (req_headers, req_body, req_has_body, req_is_json, req_partial) =
        extract_message(req_bytes, "", false);
    let (res_headers, res_body, res_has_body, res_is_json, res_partial) =
        extract_message(res_bytes, &row.mime, true);

    if req_has_body || res_has_body {
        flags |= FLAG_HAS_BODY;
    }
    if req_is_json || res_is_json {
        flags |= FLAG_HAS_JSON;
    }
    if req_partial || res_partial {
        flags |= FLAG_FTS_PARTIAL;
    }

    FtsDoc {
        host: row.host.clone(),
        path: row.path.clone(),
        req_headers,
        req_body,
        res_headers,
        res_body,
        meta_text: build_meta_text(row),
        flags,
    }
}

fn contains_ascii_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// Insert or replace an entry's indexed text document in `entries_fts`.
pub fn upsert_fts(conn: &Connection, id: i64, doc: &FtsDoc) -> rusqlite::Result<()> {
    conn.prepare_cached(
        "INSERT OR REPLACE INTO entries_fts \
         (rowid, host, path, req_headers, req_body, res_headers, res_body, meta_text) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )?
    .execute(params![
        id,
        &doc.host,
        &doc.path,
        &doc.req_headers,
        &doc.req_body,
        &doc.res_headers,
        &doc.res_body,
        &doc.meta_text,
    ])?;
    Ok(())
}

/// Remove an entry's document from `entries_fts`.
pub fn delete_fts(conn: &Connection, id: i64) -> rusqlite::Result<()> {
    conn.prepare_cached("DELETE FROM entries_fts WHERE rowid = ?1")?
        .execute(params![id])?;
    Ok(())
}

/// Update only `meta_text` on an existing `entries_fts` row (for annotation edits).
pub fn update_fts_meta(conn: &Connection, id: i64, meta_text: &str) -> rusqlite::Result<()> {
    conn.prepare_cached("UPDATE entries_fts SET meta_text = ?1 WHERE rowid = ?2")?
        .execute(params![meta_text, id])?;
    Ok(())
}

/// Delete all rows from `entries_fts`.
pub fn clear_fts(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM entries_fts", [])?;
    Ok(())
}

/// Ensure schema v5 columns, `entries_fts`, and v5 indexes exist (idempotent).
pub fn ensure_v5_schema(conn: &Connection) -> Result<(), String> {
    let existing_cols: HashSet<String> = {
        let mut st = conn
            .prepare("PRAGMA table_info(entries)")
            .map_err(|e| e.to_string())?;
        let names = st
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .collect::<rusqlite::Result<HashSet<_>>>()
            .map_err(|e| e.to_string())?;
        names
    };
    for (col, decl) in V5_COLUMNS {
        if !existing_cols.contains(col) {
            conn.execute(&format!("ALTER TABLE entries ADD COLUMN {col} {decl}"), [])
                .map_err(|e| e.to_string())?;
        }
    }
    conn.execute_batch(V5_SCHEMA).map_err(|e| e.to_string())?;
    Ok(())
}

/// Read `meta[key]` if present.
pub fn get_meta(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())
}

/// Write `meta[key] = value`.
pub fn set_meta(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
        params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Delete `meta[key]`.
pub fn delete_meta(conn: &Connection, key: &str) -> Result<(), String> {
    conn.execute("DELETE FROM meta WHERE key = ?1", params![key])
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Return the active backfill cursor if FTS5 backfill has not completed yet.
pub fn backfill_cursor(conn: &Connection) -> Option<usize> {
    let done = get_meta(conn, FTS_BACKFILL_DONE_KEY).ok().flatten();
    if done.as_deref() == Some("1") {
        return None;
    }
    get_meta(conn, FTS_BACKFILL_CURSOR_KEY)
        .ok()
        .flatten()
        .and_then(|s| s.parse::<usize>().ok())
}

/// Backfill result of one chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackfillChunkOutcome {
    pub processed: usize,
    pub last_id: usize,
    pub finished: bool,
}

/// Backfill up to `limit` entries strictly after `after_id` in a single atomic transaction,
/// advancing `meta['fts_backfill_cursor']` (or setting `meta['fts_backfill_done'] = '1'` when
/// exhausted).
pub fn backfill_chunk(
    conn: &Connection,
    after_id: usize,
    limit: usize,
) -> Result<BackfillChunkOutcome, String> {
    let batch: Vec<(i64, EntryRow, Vec<u8>, Vec<u8>)> = {
        let mut st = conn
            .prepare_cached(
                "SELECT id, row, request, response FROM entries WHERE id > ?1 ORDER BY id LIMIT ?2",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = st
            .query(params![after_id as i64, limit as i64])
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            let id: i64 = r.get(0).map_err(|e| e.to_string())?;
            let row_json = r
                .get_ref(1)
                .map_err(|e| e.to_string())?
                .as_str()
                .map_err(|e| e.to_string())?;
            let req = r
                .get_ref(2)
                .map_err(|e| e.to_string())?
                .as_blob()
                .map_err(|e| e.to_string())?
                .to_vec();
            let res = r
                .get_ref(3)
                .map_err(|e| e.to_string())?
                .as_blob()
                .map_err(|e| e.to_string())?
                .to_vec();
            let row = serde_json::from_str::<EntryRow>(row_json).unwrap_or_default();
            out.push((id, row, req, res));
        }
        out
    };

    let processed = batch.len();
    let last_id = batch.last().map(|(id, _, _, _)| (*id).max(0) as usize).unwrap_or(after_id);
    let finished = processed < limit;

    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    {
        let mut upd = tx
            .prepare_cached(
                "UPDATE entries SET path = ?1, status_code = ?2, length = ?3, elapsed_ms = ?4, flags = ?5 WHERE id = ?6",
            )
            .map_err(|e| e.to_string())?;
        for (id, row, req, res) in &batch {
            let doc = extract_doc_parts(row, req, res);
            let status_code = row.status_code().map(i64::from);
            upd.execute(params![
                &row.path,
                status_code,
                row.length as i64,
                row.elapsed_ms as i64,
                doc.flags,
                id,
            ])
            .map_err(|e| e.to_string())?;
            upsert_fts(&tx, *id, &doc).map_err(|e| e.to_string())?;
        }
    }
    if finished {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, '1')",
            params![FTS_BACKFILL_DONE_KEY],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM meta WHERE key = ?1",
            params![FTS_BACKFILL_CURSOR_KEY],
        )
        .map_err(|e| e.to_string())?;
    } else {
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![FTS_BACKFILL_CURSOR_KEY, last_id.to_string()],
        )
        .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())?;

    Ok(BackfillChunkOutcome {
        processed,
        last_id,
        finished,
    })
}

/// Initialize or run synchronous FTS5 backfill during `open_db`.
///
/// Returns `Ok(true)` if the database has more than [`FTS_BACKFILL_SYNC_THRESHOLD`] entries
/// (or an interrupted chunked backfill cursor) and needs background chunked backfill.
pub fn init_backfill(conn: &Connection) -> Result<bool, String> {
    if get_meta(conn, FTS_BACKFILL_DONE_KEY)?.as_deref() == Some("1") {
        return Ok(false);
    }
    let total: usize = conn
        .query_row("SELECT COUNT(*) FROM entries", [], |r| r.get::<_, i64>(0))
        .map_err(|e| e.to_string())?
        .max(0) as usize;
    if total == 0 {
        set_meta(conn, FTS_BACKFILL_DONE_KEY, "1")?;
        delete_meta(conn, FTS_BACKFILL_CURSOR_KEY)?;
        return Ok(false);
    }
    let existing_cursor = get_meta(conn, FTS_BACKFILL_CURSOR_KEY)?
        .and_then(|s| s.parse::<usize>().ok());
    if existing_cursor.is_none() && total <= FTS_BACKFILL_SYNC_THRESHOLD {
        // Small database: backfill synchronously in one transaction.
        let mut cursor = 0usize;
        loop {
            let outcome = backfill_chunk(conn, cursor, total.max(1) + 1)?;
            cursor = outcome.last_id;
            if outcome.finished {
                break;
            }
        }
        return Ok(false);
    }
    if existing_cursor.is_none() {
        set_meta(conn, FTS_BACKFILL_CURSOR_KEY, "0")?;
    }
    Ok(true)
}
