use super::compiler::{extract_fts_anchor, fts_quote_literal};
use super::*;
use crate::fts::{
    backfill_chunk, backfill_cursor, extract_doc_parts, get_meta, looks_binary, set_meta,
    FLAG_FTS_PARTIAL, FTS_BACKFILL_CURSOR_KEY, FTS_BACKFILL_DONE_KEY, FTS_MAX_BODY_BYTES,
    FTS_MAX_HEADERS_BYTES,
};
use crate::http::{EntryRow, HttpEntry, Message};
use crate::store::{Store, SCHEMA_VERSION};
use crate::test_utils::{assert_table, HttpFixture};
use rusqlite::{params, Connection};
use std::sync::atomic::AtomicBool;

fn mk_entry(
    id: usize,
    meta: (&str, &str, &str, &str, &str, &str), // (tool, method, host, path, status, mime)
    metrics: (usize, u64),                      // (length, elapsed_ms)
    req: impl Into<Message>,
    res: impl Into<Message>,
) -> HttpEntry {
    let (tool, method, host, path, status, mime) = meta;
    let (length, elapsed_ms) = metrics;
    HttpEntry {
        row: EntryRow {
            id,
            tool: tool.into(),
            method: method.into(),
            host: host.into(),
            path: path.into(),
            status: status.into(),
            mime: mime.into(),
            length,
            elapsed_ms,
            url: format!("https://{host}{path}"),
            ..Default::default()
        },
        request: req.into(),
        response: res.into(),
    }
}

fn run_query(store: &Store, src: &str) -> Vec<usize> {
    let compiled = CompiledQuery::compile(src, &[], &[])
        .unwrap_or_else(|e| panic!("query `{src}` failed to compile: {e}"));
    store.query_entries(&compiled)
}

fn run_query_with_presets(
    store: &Store,
    src: &str,
    project: &[FilterPreset],
    global: &[FilterPreset],
) -> Vec<usize> {
    let compiled = CompiledQuery::compile(src, project, global)
        .unwrap_or_else(|e| panic!("query `{src}` failed to compile: {e}"));
    store.query_entries(&compiled)
}

fn assert_sql_valid(store: &Store, src: &str) {
    let compiled = CompiledQuery::compile(src, &[], &[])
        .unwrap_or_else(|e| panic!("expected `{src}` to parse cleanly, got: {e}"));
    if compiled.is_row_only() {
        return;
    }
    let path = store.path().expect("temp db path");
    let conn = Connection::open(&path).expect("open db");
    let cursor = backfill_cursor(&conn);
    let plan = compiled.to_sql_plan(cursor);
    let sql = format!("SELECT id FROM entries WHERE {} ORDER BY id", plan.where_sql);
    let mut stmt = conn
        .prepare(&sql)
        .unwrap_or_else(|e| panic!("SQL prepare failed for `{src}` ({sql}): {e}"));
    let mut rows = stmt
        .query(rusqlite::params_from_iter(plan.params.iter()))
        .unwrap_or_else(|e| panic!("SQL exec failed for `{src}` ({sql}): {e}"));
    while let Some(r) = rows.next().unwrap_or_else(|e| panic!("SQL step failed for `{src}`: {e}")) {
        let _: i64 = r.get(0).expect("id col");
    }
}

fn build_rich_store() -> Store {
    let store = Store::temporary();

    // 1: POST API login with auth + cookie + JSON + comment + tag + highlight + graphql
    let mut e1 = mk_entry(
        1,
        ("Proxy", "POST", "api.example.com", "/v1/auth/login", "201 Created", "application/json"),
        (1536, 340),
        "POST /v1/auth/login HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer eyJhbGciOi\r\nX-Api-Key: secret_123\r\nCookie: sid=abc\r\n\r\n{\"user_id\":42,\"cafe\":\"caf\u{e9}\"}",
        "HTTP/1.1 201 Created\r\nSet-Cookie: session=xyz; HttpOnly; SameSite=None\r\nContent-Type: application/json\r\n\r\n{\"role\":\"admin\",\"token\":\"tok_999\"}",
    );
    e1.row.graphql = "mutation SignIn".into();
    e1.row.comment = "Check privilege escalation".into();
    e1.row.tags = vec!["auth".into(), "idor".into()];
    e1.row.highlight = Some(0); // Red
    e1.row.protocol = "HTTP/2".into();
    store.push(e1);

    // 2: Static PNG asset on CDN
    let e2 = mk_entry(
        2,
        ("Proxy", "GET", "cdn.example.com", "/assets/logo.PNG?v=2", "200 OK", "image/png"),
        (20 * 1024, 120),
        "GET /assets/logo.PNG?v=2 HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRsecret_bin".to_vec(),
    );
    store.push(e2);

    // 3: 404 API error with foo.bar delimiter & separate header lines
    let e3 = mk_entry(
        3,
        ("Repeater", "GET", "api.example.com", "/v2/users/99", "404 Not Found", "application/json"),
        (512, 1500),
        "GET /v2/users/99 HTTP/1.1\r\nHost: api.example.com\r\nX-Custom: foo.bar\r\nX-Other: bearer\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n",
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{\"error\":\"missing\",\"sep\":\"===\",\"proto\":\"://\"}",
    );
    store.push(e3);

    // 4: 500 server error with foo/bar and x.api.key (delimiter collision test)
    let e4 = mk_entry(
        4,
        ("Scanner", "PUT", "admin.example.com", "/api/settings.json", "500 Internal Server Error", "text/plain"),
        (4096, 2500),
        "PUT /api/settings.json HTTP/1.1\r\nHost: admin.example.com\r\nX.Api.Key: decoy\r\n\r\nfoo/bar user_profile",
        "HTTP/1.1 500 Internal Server Error\r\n\r\nTraceback superadmin error",
    );
    store.push(e4);

    // 5: Connection failed (NULL status_code, no response)
    let mut e5 = HttpFixture::get("down.example.com", "/health")
        .into_history_entry(5, "Intruder");
    e5.row.status = crate::http::CONNECTION_FAILED.into();
    e5.response = Message::default();
    store.push(e5);

    store.flush();
    store
}

#[test]
fn empty_and_whitespace_queries_are_row_only_all() {
    let store = build_rich_store();
    for q in ["", "   ", "\t\n"] {
        let compiled = CompiledQuery::compile(q, &[], &[]).expect("empty query succeeds");
        assert!(compiled.is_row_only(), "`{q:?}` must take Tier 0 fast path");
        assert_eq!(store.query_entries(&compiled), vec![1, 2, 3, 4, 5]);
    }
    let err = CompiledQuery::compile("()", &[], &[]).expect_err("empty parens should error");
    assert_eq!(err.kind, QueryErrorKind::Syntax);
}

#[test]
fn malformed_fts5_inputs_never_cause_sqlite_errors() {
    let store = build_rich_store();
    let nasty_inputs = [
        "\"\"",
        "\"unclosed escaped \\\"\"",
        "foo\"bar",
        "a\"b\"c",
        "NEAR",
        "near",
        "not",
        "and",
        "or",
        "*",
        "^",
        ":",
        "://",
        "===",
        "foo\0bar",
        "\"foo\0bar\"",
        "caf\u{e9}",
        "cafe",
        "\"foo NEAR bar\"",
        "\"a*b^c:d(e)f\"",
        "foo*",
        "bar^",
        "-",
    ];
    for q in nasty_inputs {
        assert_sql_valid(&store, q);
    }

    // Syntax errors for dangling operators/parens/unclosed quotes are rejected cleanly at parse time.
    for bad in ["OR", "AND", "NOT", "status:200 OR", "status:200 AND", "(foo", "foo)", "\"unclosed", "hots:api", "status:"] {
        assert!(
            CompiledQuery::compile(bad, &[], &[]).is_err(),
            "expected parse error for `{bad}`"
        );
    }

    // NUL bytes stripped and double quotes doubled in FTS5 literal escaping.
    assert_eq!(fts_quote_literal("a\"b\0c"), "\"a\"\"bc\"");
}

#[test]
fn punctuation_only_and_diacritics_and_tokenchars_underscore() {
    let store = build_rich_store();

    // Punctuation-only terms bypass FTS5 and match via substring post-filter.
    assert_eq!(run_query(&store, "==="), vec![3]);
    assert_eq!(run_query(&store, "://"), vec![3]);

    // Unicode diacritics normalized by unicode61 remove_diacritics 2.
    assert_eq!(run_query(&store, "cafe"), vec![1]);
    assert_eq!(run_query(&store, "café"), vec![1]);

    // `tokenchars '_'` keeps underscore identifiers intact as single tokens.
    assert_eq!(run_query(&store, "user_id"), vec![1]);
    assert_eq!(run_query(&store, "user_profile"), vec![4]);
    assert_eq!(run_query(&store, "secret_123"), vec![1]);
}

#[test]
fn delimiter_tokens_match_exact_punctuation_and_resist_negation_overapprox() {
    let store = build_rich_store();

    // foo.bar matches entry 3 (foo.bar) and NOT entry 4 (foo/bar).
    assert_eq!(run_query(&store, "foo.bar"), vec![3]);
    assert_eq!(run_query(&store, "foo/bar"), vec![4]);

    // x-api-key matches entry 1 (X-Api-Key) and NOT entry 4 (X.Api.Key).
    assert_eq!(run_query(&store, "x-api-key"), vec![1]);
    assert_eq!(run_query(&store, "x.api.key"), vec![4]);

    // Negation of a delimiter token MUST NOT falsely drop collision rows!
    assert_eq!(run_query(&store, "-foo.bar"), vec![1, 2, 4, 5]);
    assert_eq!(run_query(&store, "-x-api-key"), vec![2, 3, 4, 5]);

    // Quoted delimiter phrases behave the same way.
    assert_eq!(run_query(&store, "\"/api/settings.json\""), vec![4]);
}

#[test]
fn dsl_grammar_operators_ranges_headers_and_precedence() {
    let store = build_rich_store();
    let cases: Vec<(&str, Vec<usize>)> = vec![
        // Implicit AND vs explicit OR precedence: `a OR b c` == `a OR (b AND c)`
        ("status:500 OR method:POST status:201", vec![1, 4]),
        ("(status:500 OR method:POST) status:404", vec![]),
        ("status:404 || status:500", vec![3, 4]),
        ("method:GET && status:200", vec![2]),
        // Negation on keys, groups, regex
        ("NOT method:GET", vec![1, 4]),
        ("-(host:cdn OR ext:json)", vec![1, 3, 5]),
        // Host & path operators
        ("host:=api.example.com", vec![1, 3]),
        ("host:^cdn.", vec![2]),
        ("path:$.json", vec![4]),
        ("path:/v1/", vec![1]),
        ("path:/^\\/v\\d+\\/users/", vec![3]),
        ("path:/api/", vec![4]),
        // Method, source, mime, ext
        ("m:POST,PUT", vec![1, 4]),
        ("source:Repeater,Scanner", vec![3, 4]),
        ("mime:json", vec![1, 3]),
        ("ext:png", vec![2]),
        ("-ext:png,json", vec![1, 3, 5]),
        // Status codes, classes, ranges, comparisons, lists
        ("status:404", vec![3]),
        ("status:4xx", vec![3]),
        ("status:400..599", vec![3, 4]),
        ("status:>=400", vec![3, 4]),
        ("status:201,5xx", vec![1, 4]),
        ("status:2xx", vec![1, 2]),
        // Size units & ranges
        ("size:>10kb", vec![2]),
        ("size:500..2048", vec![1, 3]),
        ("size:>=1.5kb size:<5kb", vec![1, 4]),
        // Time units & ranges
        ("time:>1s", vec![3, 4]),
        ("time:100ms..500ms", vec![1, 2]),
        // Row/id
        ("id:2", vec![2]),
        ("row:2..4", vec![2, 3, 4]),
        ("id:>=4", vec![4, 5]),
        // has: flags (comma = OR, repeated = AND)
        ("has:cookie", vec![1]),
        ("has:auth", vec![1, 3]),
        ("has:cookie has:auth", vec![1]),
        ("has:auth,graphql", vec![1, 3]),
        ("has:body", vec![1, 2, 3, 4]),
        ("has:json", vec![1, 3]),
        ("has:highlight", vec![1]),
        ("has:comment", vec![1]),
        ("has:tag", vec![1]),
        // Annotations & protocol
        ("tag:idor", vec![1]),
        ("note:escalation", vec![1]),
        ("highlight:red", vec![1]),
        ("highlight:=none", vec![2, 3, 4, 5]),
        ("op:SignIn", vec![1]),
        ("proto:h2", vec![1]),
        // Header presence vs same-line key=value (entry 3 has Authorization: Basic and X-Other: bearer on DIFFERENT lines!)
        ("header:authorization", vec![1, 3]),
        ("header:authorization=bearer", vec![1]),
        ("res.header:\"set-cookie=samesite=none\"", vec![1]),
        ("req.header:x-api-key=secret_123", vec![1]),
        // Column-scoped FTS5
        ("req:eyJhbGciOi", vec![1]),
        ("res:tok_999", vec![1]),
        ("res:eyJhbGciOi", vec![]),
        // Mixed-tier OR (both operand orders)
        ("status:500 OR res:/tok_\\d+/", vec![1, 4]),
        ("res:/tok_\\d+/ OR status:500", vec![1, 4]),
        ("method:PUT (status:500 OR res:/tok_\\d+/)", vec![4]),
        // Built-in presets
        ("preset:no-static", vec![1, 3, 4, 5]),
        ("preset:errors-only", vec![3, 4]),
        ("preset:api-json", vec![1, 3, 4]),
        ("preset:auth-traffic", vec![1, 3]),
        ("preset:mutations", vec![1, 4]),
        ("preset:slow-requests", vec![3, 4]),
    ];

    assert_table!(cases, |idx, (src, want)| {
        assert_eq!(run_query(&store, src), want, "case #{idx}: `{src}`");
    });
}

#[test]
fn presets_precedence_chaining_cycles_depth_and_missing() {
    let store = build_rich_store();

    let global = vec![
        FilterPreset {
            name: "errors-only".into(),
            query: "status:404".into(),
            description: "global override".into(),
        },
        FilterPreset {
            name: "chain-b".into(),
            query: "host:api".into(),
            description: "".into(),
        },
        FilterPreset {
            name: "chain-a".into(),
            query: "preset:chain-b status:>=400".into(),
            description: "".into(),
        },
    ];
    let project = vec![FilterPreset {
        name: "errors-only".into(),
        query: "status:500".into(),
        description: "project override".into(),
    }];

    // Project overrides Global which overrides Built-in (case-insensitive).
    assert_eq!(
        run_query_with_presets(&store, "preset:ERRORS-ONLY", &project, &global),
        vec![4]
    );
    assert_eq!(
        run_query_with_presets(&store, "preset:errors-only", &[], &global),
        vec![3]
    );
    assert_eq!(
        run_query_with_presets(&store, "preset:chain-a", &project, &global),
        vec![3]
    );

    // Direct self cycle: a -> a
    let self_cycle = vec![FilterPreset {
        name: "a".into(),
        query: "preset:a".into(),
        description: "".into(),
    }];
    let err = CompiledQuery::compile("preset:a", &self_cycle, &[]).expect_err("self cycle");
    assert_eq!(err.kind, QueryErrorKind::PresetCycle);
    assert!(err.message.contains("a -> a"), "{}", err.message);
    assert_eq!(err.span, (0, 8));

    // Indirect cycle: a -> b -> a
    let indirect = vec![
        FilterPreset { name: "a".into(), query: "preset:b".into(), description: "".into() },
        FilterPreset { name: "b".into(), query: "status:200 preset:a".into(), description: "".into() },
    ];
    let err = CompiledQuery::compile("host:api preset:a", &indirect, &[]).expect_err("indirect cycle");
    assert_eq!(err.kind, QueryErrorKind::PresetCycle);
    assert!(err.message.contains("a -> b -> a"), "{}", err.message);
    assert_eq!(err.span, (9, 17));

    // Depth limit (> 8)
    let deep: Vec<FilterPreset> = (0..10)
        .map(|i| FilterPreset {
            name: format!("d{i}"),
            query: if i == 9 { "status:200".into() } else { format!("preset:d{}", i + 1) },
            description: "".into(),
        })
        .collect();
    let err = CompiledQuery::compile("preset:d0", &deep, &[]).expect_err("depth exceeded");
    assert_eq!(err.kind, QueryErrorKind::PresetDepthExceeded);

    // Missing preset
    let err = CompiledQuery::compile("preset:nope", &[], &[]).expect_err("unknown preset");
    assert_eq!(err.kind, QueryErrorKind::UnknownPreset);
    assert_eq!(err.span, (0, 11));
}

#[test]
fn large_utf8_and_binary_bodies_and_regex_past_64kib() {
    let store = Store::temporary();

    // Entry 1: multi-byte UTF-8 body > 64 KiB with a JSON needle past the 64 KiB FTS5 cap.
    let mut big_body = "\u{00e9}".repeat(FTS_MAX_BODY_BYTES / 2 + 100); // 2 bytes each
    big_body.push_str(" {\"role\":\"admin\",\"past64k\":\"needle_past_64k\"}");
    let res1 = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{big_body}");
    let doc1 = extract_doc_parts(&EntryRow { id: 1, mime: "text/plain".into(), ..Default::default() }, b"", res1.as_bytes());
    assert!(doc1.res_body.len() <= FTS_MAX_BODY_BYTES);
    assert!((doc1.flags & FLAG_FTS_PARTIAL) != 0);
    assert!(!doc1.res_body.contains("needle_past_64k"), "body truncated before needle");
    store.push(mk_entry(
        1, ("Proxy", "GET", "big.test", "/huge", "200 OK", "text/plain"),
        (big_body.len(), 50), "GET /huge HTTP/1.1\r\nHost: big.test\r\n\r\n", res1,
    ));

    // Entry 2: binary body (PNG magic + NUL bytes) skips body indexing but still indexes headers.
    let mut bin_res = b"HTTP/1.1 200 OK\r\nX-Asset-Token: hdr_visible_token\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n\x1a\n\x00\x00\x00".to_vec();
    bin_res.extend_from_slice(b"hidden_bin_body_word");
    assert!(looks_binary(b"\x89PNG\r\n\x1a\n\x00\x00\x00"));
    store.push(mk_entry(
        2, ("Proxy", "GET", "bin.test", "/img", "200 OK", "image/png"),
        (64, 10), "GET /img HTTP/1.1\r\nHost: bin.test\r\n\r\n", bin_res,
    ));

    // Entry 3: headers > 16 KiB with regex needle past 16 KiB header cap.
    let big_hdr = format!(
        "HTTP/1.1 200 OK\r\nX-Pad: {}\r\nX-Late: \"role\":\"admin\"\r\n\r\nok",
        "A".repeat(FTS_MAX_HEADERS_BYTES + 200)
    );
    store.push(mk_entry(
        3, ("Proxy", "GET", "hdr.test", "/h", "200 OK", "text/plain"),
        (2, 10), "GET /h HTTP/1.1\r\nHost: hdr.test\r\n\r\n", big_hdr,
    ));
    store.flush();

    // FTS5 text query finds header on binary response, skips binary body.
    assert_eq!(run_query(&store, "hdr_visible_token"), vec![2]);
    assert_eq!(run_query(&store, "hidden_bin_body_word"), Vec::<usize>::new());

    // Regex scans FULL raw bodies — including with FTS5 literal anchor pre-filtering active!
    assert_eq!(extract_fts_anchor("\"role\"\\s*:\\s*\"admin\"").as_deref(), Some("admin"));
    assert_eq!(run_query(&store, "res:/\"role\"\\s*:\\s*\"admin\"/"), vec![1, 3]);
    assert_eq!(run_query(&store, "res:/needle_past_64k/"), vec![1]);
    assert_eq!(run_query(&store, "res:/hidden_bin_body_word/"), vec![2]);
    assert_eq!(run_query(&store, "-res:/needle_past_64k/"), vec![2, 3]);
}

#[test]
fn regex_validation_flags_and_anchor_safety() {
    let store = build_rich_store();

    // Invalid regex
    let err = CompiledQuery::compile("/[unclosed/", &[], &[]).expect_err("invalid regex");
    assert_eq!(err.kind, QueryErrorKind::InvalidRegex);

    // Escaped slashes
    assert_eq!(run_query(&store, "/\\/v1\\/auth\\//"), vec![1]);

    // Case-insensitive default vs case-sensitive `/c`
    assert_eq!(run_query(&store, "/signin/"), vec![1]);
    assert_eq!(run_query(&store, "/signin/c"), Vec::<usize>::new());
    assert_eq!(run_query(&store, "/SignIn/c"), vec![1]);

    // Anchor safety: unanchored `/admin/` must still match `superadmin` in entry 4!
    assert_eq!(extract_fts_anchor("admin"), None);
    assert_eq!(extract_fts_anchor("foo|bar"), None);
    assert_eq!(run_query(&store, "/admin/"), vec![1, 4]);

    // Oversized regex hits size_limit(1 << 20) cleanly.
    let huge_re = format!("/{}/", "a{1000}".repeat(20));
    let err = CompiledQuery::compile(&huge_re, &[], &[]).expect_err("oversized regex");
    assert_eq!(err.kind, QueryErrorKind::InvalidRegex);
}

#[test]
fn v1_to_v4_migration_and_resumable_chunked_backfill() {
    let dir = std::env::temp_dir().join(format!("fp_fts5_mig_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. v4 database upgrades cleanly to v5 and backfills synchronously (<= 2,000 rows).
    let v4_path = dir.join("v4.forge");
    {
        let conn = Connection::open(&v4_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE entries (
                 id INTEGER PRIMARY KEY, row TEXT NOT NULL, request BLOB NOT NULL, response BLOB NOT NULL,
                 host TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
                 tool TEXT NOT NULL DEFAULT '', time INTEGER NOT NULL DEFAULT 0, mime TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE websocket_messages (id INTEGER PRIMARY KEY, message TEXT NOT NULL);
             CREATE TABLE tool_runs (
                 id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL, label TEXT NOT NULL,
                 tool_name TEXT NOT NULL, target_url TEXT NOT NULL, command_line TEXT NOT NULL,
                 status TEXT NOT NULL, exit_code INTEGER, elapsed_ms INTEGER NOT NULL,
                 imported_count INTEGER NOT NULL, output_segments_json TEXT NOT NULL
             );
             CREATE TABLE intruder_results (
                 attack_id INTEGER NOT NULL, request_idx INTEGER NOT NULL, payload TEXT NOT NULL,
                 status TEXT NOT NULL, status_code INTEGER, length INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL,
                 differs_from_baseline INTEGER NOT NULL DEFAULT 0, grep_matches_json TEXT NOT NULL DEFAULT '[]',
                 extracts_json TEXT NOT NULL DEFAULT '[]', error TEXT NOT NULL DEFAULT '',
                 history_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (attack_id, request_idx)
             );
             CREATE TABLE repeater_history (
                 tab_id INTEGER NOT NULL, seq INTEGER NOT NULL, method TEXT NOT NULL, url TEXT NOT NULL,
                 request TEXT NOT NULL, response TEXT, response_status INTEGER, response_time_ms INTEGER,
                 response_bytes INTEGER, status_text TEXT NOT NULL DEFAULT '', time_ms INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (tab_id, seq)
             );
             CREATE TABLE organizer_payloads (
                 item_id INTEGER PRIMARY KEY, request TEXT NOT NULL, response TEXT NOT NULL
             );",
        )
        .unwrap();
        let row = EntryRow {
            id: 1,
            tool: "Proxy".into(),
            method: "POST".into(),
            host: "legacy.test".into(),
            path: "/v4/endpoint".into(),
            status: "202 Accepted".into(),
            length: 42,
            elapsed_ms: 333,
            mime: "application/json".into(),
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO entries (id, row, request, response, host, method, status, tool, time, mime) \
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
            params![
                serde_json::to_string(&row).unwrap(),
                b"POST /v4/endpoint HTTP/1.1\r\nAuthorization: Bearer old_v4\r\n\r\n{}".as_slice(),
                b"HTTP/1.1 202 Accepted\r\n\r\n{\"legacy\":\"v4needle\"}".as_slice(),
                &row.host,
                &row.method,
                &row.status,
                &row.tool,
                &row.mime,
            ],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 4u32).unwrap();
    }

    let store = Store::at(&v4_path).expect("v4 migrates to v5");
    assert_eq!(run_query(&store, "v4needle status:202 time:333ms has:auth has:json"), vec![1]);
    drop(store);

    let conn = Connection::open(&v4_path).unwrap();
    let ver: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
    assert_eq!(ver, SCHEMA_VERSION);
    assert_eq!(get_meta(&conn, FTS_BACKFILL_DONE_KEY).unwrap().as_deref(), Some("1"));
    drop(conn);

    // 2. Crash-resumable chunked backfill: simulate interruption at cursor = 2, verify tail
    //    query accuracy mid-backfill, and verify Store::open resumes & completes cleanly.
    let resume_path = dir.join("resume.forge");
    {
        let s = Store::at(&resume_path).unwrap();
        for id in 1..=5 {
            let p = format!("/p/{id}");
            s.push(mk_entry(
                id, ("Proxy", "GET", "res.test", &p, "200 OK", "text/plain"),
                (10, 50), format!("GET {p} HTTP/1.1\r\n\r\n"), format!("HTTP/1.1 200 OK\r\n\r\nitem_{id}"),
            ));
        }
        s.flush();
    }
    // Simulate interrupted backfill by clearing entries_fts, resetting done, and setting cursor = 0.
    {
        let conn = Connection::open(&resume_path).unwrap();
        conn.execute("DELETE FROM entries_fts", []).unwrap();
        conn.execute("DELETE FROM meta WHERE key = ?1", params![FTS_BACKFILL_DONE_KEY]).unwrap();
        set_meta(&conn, FTS_BACKFILL_CURSOR_KEY, "0").unwrap();
        let out = backfill_chunk(&conn, 0, 2).unwrap();
        assert_eq!(out.processed, 2);
        assert_eq!(out.last_id, 2);
        assert!(!out.finished);
        assert_eq!(backfill_cursor(&conn), Some(2));
    }

    // Reopening resumes from cursor = 2 and finishes in the background.
    let resumed = Store::at(&resume_path).unwrap();
    // Querying immediately (whether before or after worker completes) must still find tail item_5!
    assert_eq!(run_query(&resumed, "item_5"), vec![5]);
    for _ in 0..200 {
        if resumed.fts_backfill_progress().is_none() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(resumed.fts_backfill_progress().is_none());
    assert_eq!(run_query(&resumed, "item_5"), vec![5]);
    drop(resumed);

    let conn = Connection::open(&resume_path).unwrap();
    assert_eq!(get_meta(&conn, FTS_BACKFILL_DONE_KEY).unwrap().as_deref(), Some("1"));
    assert_eq!(backfill_cursor(&conn), None);
    drop(conn);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_sync_eviction_annotations_clear_and_cancellation() {
    let store = Store::temporary();
    let e1 = mk_entry(
        1, ("Proxy", "POST", "sync.test", "/login", "200 OK", "application/json"),
        (10, 20), "POST /login HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n{}", "HTTP/1.1 200 OK\r\n\r\nalpha_word",
    );
    let e2 = mk_entry(
        2, ("Proxy", "GET", "sync.test", "/two", "200 OK", "text/plain"),
        (10, 20), "GET /two HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nbeta_word",
    );
    assert!(store.push_bounded(e1, 2, true));
    assert!(store.push_bounded(e2, 2, true));
    assert_eq!(run_query(&store, "alpha_word"), vec![1]);

    // Annotation edit updates meta_text AND preserves message flag bits (has:auth, has:json)!
    assert!(store.set_comment(1, "unique_note_xyz".into()));
    assert!(store.set_tags(1, vec!["vip_tag".into()]));
    assert!(store.set_highlight(1, Some(1)));
    assert_eq!(run_query(&store, "unique_note_xyz vip_tag has:auth has:json has:comment has:tag has:highlight"), vec![1]);

    // Evicting entry 1 removes it from entries_fts too.
    let e3 = mk_entry(
        3, ("Proxy", "GET", "sync.test", "/three", "200 OK", "text/plain"),
        (10, 20), "GET /three HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\ngamma_word",
    );
    assert!(store.push_bounded(e3, 2, true));
    assert_eq!(run_query(&store, "alpha_word"), Vec::<usize>::new());
    assert_eq!(run_query(&store, "gamma_word"), vec![3]);

    // Cancellation aborts immediately.
    let cancel = AtomicBool::new(true);
    let compiled = CompiledQuery::compile("beta_word", &[], &[]).unwrap();
    assert!(store.query_entries_cancellable(&compiled, &cancel).is_empty());

    // Clear empties entries_fts as well.
    store.clear();
    assert!(run_query(&store, "beta_word").is_empty());
    assert!(run_query(&store, "gamma_word").is_empty());
}

#[test]
fn text_operators_exact_substring_glob_escaping_and_negation() {
    let store = Store::temporary();

    store.push(mk_entry(
        1,
        ("Proxy", "GET", "api.example.com", "/login", "200 OK", "application/json"),
        (10, 10),
        "GET /login HTTP/1.1\r\nHost: api.example.com\r\nX-Env: prod\r\nX-Custom-Name: val_100%_ok\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-Mode: fast\r\n\r\nok",
    ));
    store.push(mk_entry(
        2,
        ("Proxy", "POST", "sub.api.example.com", "/api/v1/users", "200 OK", "application/json; charset=utf-8"),
        (10, 10),
        "POST /api/v1/users HTTP/1.1\r\nHost: sub.api.example.com\r\nX-Env: production\r\nX-Custom-Name: valX100ZZZok\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-Mode: faster\r\n\r\nok",
    ));
    store.push(mk_entry(
        3,
        ("Proxy", "PATCH", "other.test", "/api/v2/users", "200 OK", "text/plain"),
        (10, 10),
        "PATCH /api/v2/users HTTP/1.1\r\nHost: other.test\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nok",
    ));
    store.push(mk_entry(
        4,
        ("Proxy", "GET", "wild.test", "/report/100%_final", "200 OK", "text/html"),
        (10, 10),
        "GET /report/100%_final HTTP/1.1\r\nHost: wild.test\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nok",
    ));
    store.push(mk_entry(
        5,
        ("Proxy", "GET", "wild.test", "/report/100XYZfinal", "200 OK", "text/html"),
        (10, 10),
        "GET /report/100XYZfinal HTTP/1.1\r\nHost: wild.test\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\nok",
    ));
    store.flush();

    let cases: Vec<(&str, Vec<usize>)> = vec![
        // Exact vs substring
        ("host:=api.example.com", vec![1]),
        ("host:~api.example.com", vec![1, 2]),
        ("path:=/login", vec![1]),
        ("path:~user", vec![2, 3]),
        ("method:=POST", vec![2]),
        ("method:~O", vec![2]),
        ("mime:=application/json", vec![1]),
        ("mime:~application/json", vec![1, 2]),
        // Glob wildcards (* and ?)
        ("host:*.example.com", vec![1, 2]),
        ("path:/api/*/users", vec![2, 3]),
        ("path:/api/v?/users", vec![2, 3]),
        ("method:P*", vec![2, 3]),
        ("mime:text/*", vec![3, 4, 5]),
        // Literal `%` and `_` inside globs must be escaped and NOT act as SQL wildcards
        ("path:/report/100%_f*", vec![4]),
        // Negated exact and negated glob
        ("-host:=api.example.com", vec![2, 3, 4, 5]),
        ("-host:*.example.com", vec![3, 4, 5]),
        ("-path:/api/*/users", vec![1, 4, 5]),
        // Header operators (exact, substring, glob)
        ("header:x-env:=prod", vec![1]),
        ("header:x-env:~prod", vec![1, 2]),
        ("req.header:x-custom-*=val_100%_*", vec![1]),
        ("res.header:x-mode:=fast", vec![1]),
        ("res.header:x-mode=fast*", vec![1, 2]),
    ];

    assert_table!(cases, |idx, (src, want)| {
        assert_sql_valid(&store, src);
        assert_eq!(run_query(&store, src), want, "case #{idx}: `{src}`");
    });

    // Verify both Tier 0 (row-only) and SQL path agree for glob with literal `%` / `_`.
    let compiled = CompiledQuery::compile("path:/report/100%_f*", &[], &[]).unwrap();
    assert!(compiled.is_row_only());
    let plan = compiled.to_sql_plan(None);
    assert!(plan.where_sql.contains("ESCAPE '\\'"), "SQL must escape LIKE: {}", plan.where_sql);
    let path = store.path().unwrap();
    let conn = Connection::open(&path).unwrap();
    let mut st = conn.prepare(&format!("SELECT id FROM entries WHERE {} ORDER BY id", plan.where_sql)).unwrap();
    let sql_ids: Vec<usize> = st
        .query_map(rusqlite::params_from_iter(plan.params.iter()), |r| Ok(r.get::<_, i64>(0)? as usize))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(sql_ids, vec![4]);
}

#[test]
fn json_path_filtering_scalars_arrays_malformed_and_past_64kib() {
    let store = Store::temporary();

    // 1: Rich JSON response with nested object, array, number, bool, null
    store.push(mk_entry(
        1,
        ("Proxy", "GET", "api.test", "/profile", "200 OK", "application/json"),
        (120, 10),
        "GET /profile HTTP/1.1\r\nHost: api.test\r\n\r\n",
        r#"HTTP/1.1 200 OK
Content-Type: application/json

{"user":{"name":"Alice","role":"admin"},"count":42,"active":true,"deleted":null,"items":[{"name":"alpha","id":1},{"name":"beta","id":2}]}"#,
    ));

    // 2: JSON in request body (response is plain text)
    store.push(mk_entry(
        2,
        ("Proxy", "POST", "api.test", "/events", "200 OK", "text/plain"),
        (10, 10),
        "POST /events HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"role\":\"guest\"},\"count\":7,\"active\":false}",
        "HTTP/1.1 200 OK\r\n\r\naccepted",
    ));

    // 3: Non-JSON HTML body & malformed JSON body (must be safely skipped without error)
    store.push(mk_entry(
        3,
        ("Proxy", "GET", "api.test", "/html", "200 OK", "text/html"),
        (20, 10),
        "GET /html HTTP/1.1\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\n<html><body>hi</body></html>",
    ));
    store.push(mk_entry(
        4,
        ("Proxy", "GET", "api.test", "/broken", "200 OK", "application/json"),
        (20, 10),
        "GET /broken HTTP/1.1\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\n{\"user\":{broken",
    ));

    // 5: JSON body > 64 KiB with target key located past the FTS5 body cap
    let pad = "x".repeat(FTS_MAX_BODY_BYTES + 512);
    let huge_json = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"pad\":\"{pad}\",\"deep\":{{\"flag\":\"past64k_ok\"}}}}"
    );
    store.push(mk_entry(
        5,
        ("Proxy", "GET", "api.test", "/huge", "200 OK", "application/json"),
        (huge_json.len(), 30),
        "GET /huge HTTP/1.1\r\n\r\n",
        huge_json,
    ));
    store.flush();

    let cases: Vec<(&str, Vec<usize>)> = vec![
        // Existence
        ("json:user.role", vec![1, 2]),
        ("json:deep.flag", vec![5]),
        // Equality (= and :=) across string, number, bool, null
        ("json:user.role=admin", vec![1]),
        ("json:user.role:=admin", vec![1]),
        ("json:user.role=guest", vec![2]),
        ("json:count=42", vec![1]),
        ("json:active=true", vec![1]),
        ("json:active=false", vec![2]),
        ("json:deleted=null", vec![1]),
        // Inequality (!=)
        ("json:user.role!=admin", vec![2]),
        // Array indexing (dot-numeric and bracket syntax)
        ("json:items.0.name=alpha", vec![1]),
        ("json:items[1].id=2", vec![1]),
        // Past 64 KiB JSON body
        ("json:deep.flag=past64k_ok", vec![5]),
    ];

    assert_table!(cases, |idx, (src, want)| {
        assert_eq!(run_query(&store, src), want, "case #{idx}: `{src}`");
    });

    // Invalid json: syntax returns a structured error cleanly.
    assert!(CompiledQuery::compile("json:", &[], &[]).is_err());
    assert!(CompiledQuery::compile("json:items[abc]", &[], &[]).is_err());
}
