    use super::*;

    #[test]
    fn sandbox_halts_infinite_loop_via_operation_limit() {
        let mut s = UserScript::template(10, ScriptKind::TrafficHook);
        s.enabled = true;
        s.source = "fn on_request(req) { loop {} req }".into();
        let (_h, _b, msgs) = run_request_hooks(
            &[s],
            "https://example.test/",
            true,
            "GET",
            "/",
            "Host: example.test",
            "",
        );
        assert!(
            msgs.iter().any(|m| m.to_ascii_lowercase().contains("operations") || m.contains("error")),
            "infinite loop must terminate with an operations-limit error: {msgs:?}"
        );
    }

    #[test]
    fn permissions_gate_request_modification_and_reporting_and_network() {
        // 1. TrafficHook without modify_traffic must leave headers untouched.
        let mut hook = UserScript::template(1, ScriptKind::TrafficHook);
        hook.enabled = true;
        hook.permissions.modify_traffic = false;
        let (h, _, _) = run_request_hooks(&[hook], "https://a.test/", true, "GET", "/", "Host: a.test", "");
        assert_eq!(header_get(&h, "X-ForgeProxy-Trace"), "");

        // 2. PassiveCheck without report_findings must emit zero findings.
        let mut passive = UserScript::template(2, ScriptKind::PassiveCheck);
        passive.enabled = true;
        passive.permissions.report_findings = false;
        let (findings, _) = run_passive_checks(&[passive], "a.test", "/api/v1", true, &[], "", true);
        assert!(findings.is_empty());

        // 3. ActiveCheck without network_send must not invoke send_fn.
        let mut active = UserScript::template(3, ScriptKind::ActiveCheck);
        active.enabled = true;
        active.permissions.network_send = false;
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cb = Arc::clone(&called);
        let (findings, _) = run_active_checks(
            &[active],
            "https://a.test/api",
            "a.test",
            "/api",
            |_| true,
            move |_, _, _, _| {
                called_cb.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(ActiveResponse { status: 200, headers: "Allow: GET".into(), body: String::new() })
            },
        );
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst), "send_fn must not run without network_send");
        assert!(findings.is_empty());
    }

    #[test]
    fn active_check_enforces_scope_and_network_permission() {
        let mut active = UserScript::template(4, ScriptKind::ActiveCheck);
        active.enabled = true;
        active.permissions.network_send = true;
        active.source = r#"
            fn check_active(target) {
                let blocked = send_request("GET", "https://outside.test/x", "", "");
                if !blocked.ok {
                    log(blocked.error);
                }
                let allowed = send_request("OPTIONS", target.url, "", "");
                if allowed.ok && header_get(allowed.headers, "Allow") == "GET, OPTIONS" {
                    report_cwe(200, "Custom OPTIONS check", "Info", "Certain", "Found Allow header");
                }
            }
        "#
        .into();

        let (findings, logs) = run_active_checks(
            &[active],
            "https://inside.test/api",
            "inside.test",
            "/api",
            |u| u.starts_with("https://inside.test"),
            |_m, _u, _h, _b| {
                Ok(ActiveResponse {
                    status: 200,
                    headers: "Allow: GET, OPTIONS".into(),
                    body: String::new(),
                })
            },
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].cwe, 200);
        assert_eq!(findings[0].name, "Custom OPTIONS check");
        assert!(logs.iter().any(|l| l.contains("out of scope")), "out-of-scope request must be blocked: {logs:?}");
    }

    #[test]
    fn script_report_and_report_cwe_preserve_critical_severity() {
        let mut passive = UserScript::template(5, ScriptKind::PassiveCheck);
        passive.enabled = true;
        passive.permissions.report_findings = true;
        passive.source = r#"
            fn check_passive(exchange) {
                report("Critical leak", "critical", "Certain", "Found critical secret");
                report_cwe(89, "Critical SQLi", "CRITICAL", "Firm", "Found SQLi");
            }
        "#
        .into();

        let (findings, _) = run_passive_checks(
            &[passive],
            "inside.test",
            "/api",
            true,
            &[],
            "",
            true,
        );
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[1].severity, Severity::Critical);
    }

    #[test]
    fn all_five_starter_templates_work_end_to_end() {
        for (idx, kind) in ScriptKind::ALL.iter().enumerate() {
            let mut s = UserScript::template((idx + 1) as u64, *kind);
            if *kind == ScriptKind::ActiveCheck {
                s.permissions.network_send = true;
            }
            let outcome = test_script_dry_run(&s);
            assert!(outcome.ok, "template {:?} failed dry run: {}", kind, outcome.summary);
        }
    }

    #[test]
    fn traffic_hook_sanitizes_headers_and_helpers_work() {
        let mut s = UserScript::template(20, ScriptKind::TrafficHook);
        s.enabled = true;
        s.source = r#"
            fn on_request(req) {
                let parsed = json_parse(req.body);
                let token = base64_encode(parsed.user);
                req.headers = header_set(req.headers, "X-User-B64", token);
                req.headers = header_set(req.headers, "X-Sha", sha256("abc").sub_string(0, 8));
                req
            }
        "#
        .into();

        let (h, _b, msgs) = run_request_hooks(
            &[s],
            "https://example.test/api",
            true,
            "POST",
            "/api",
            "Host: example.test",
            "{\"user\":\"alice\"}",
        );
        assert!(msgs.is_empty(), "unexpected errors: {msgs:?}");
        assert_eq!(header_get(&h, "X-User-B64"), "YWxpY2U=");
        assert_eq!(header_get(&h, "X-Sha"), "ba7816bf");
    }

    #[test]
    fn input_generator_evaluates_lazily_by_index() {
        let mut s = UserScript::template(30, ScriptKind::InputGenerator);
        s.enabled = true;
        assert_eq!(run_input_generator_item(&s, 0, 1000).unwrap(), Some("vec-0001".into()));
        assert_eq!(run_input_generator_item(&s, 41, 1000).unwrap(), Some("vec-0042".into()));
        assert_eq!(run_input_generator_item(&s, 1000, 1000).unwrap(), None);
    }

    #[test]
    fn traffic_filter_matches_and_rejects_rows() {
        let mut s = UserScript::template(40, ScriptKind::TrafficFilter);
        s.enabled = true;
        s.in_scope_only = false;

        let api_json = EntryRow {
            path: "/api/users".into(),
            mime: "application/json".into(),
            ..Default::default()
        };
        let html_home = EntryRow {
            path: "/index.html".into(),
            mime: "text/html".into(),
            ..Default::default()
        };
        assert!(run_traffic_filters(&[s.clone()], &api_json, true));
        assert!(!run_traffic_filters(&[s], &html_home, true));
    }

    #[test]
    fn blank_scripts_are_minimal_valid_skeletons_for_every_kind() {
        for (idx, kind) in ScriptKind::ALL.iter().enumerate() {
            let blank = UserScript::blank((idx + 1) as u64, *kind);
            let example = UserScript::template((idx + 100) as u64, *kind);

            assert_eq!(blank.kind, *kind);
            assert!(!blank.enabled);
            assert_eq!(blank.permissions, ScriptPermissions::for_kind(*kind));
            assert!(blank.description.is_empty(), "blank script should not carry example prose");
            assert!(
                blank.source.lines().count() <= 6,
                "blank skeleton for {:?} should be minimal, got:\n{}",
                kind,
                blank.source
            );
            assert_ne!(blank.source, example.source, "blank skeleton must differ from example for {:?}", kind);

            let outcome = test_script_dry_run(&blank);
            assert!(outcome.ok, "blank {:?} failed dry run: {}", kind, outcome.summary);
        }
    }

    #[test]
    fn dry_run_against_captured_exchange_uses_real_entry_data() {
        use crate::http::{HttpEntry, Message};

        let make_entry = |id: usize, host: &str, path: &str, mime: &str, resp_headers: &str, resp_body: &str| HttpEntry {
            row: EntryRow {
                id,
                tool: "Proxy".into(),
                method: "POST".into(),
                host: host.into(),
                path: path.into(),
                url: format!("https://{host}{path}"),
                status: "200 OK".into(),
                length: resp_body.len(),
                mime: mime.into(),
                protocol: "HTTP/1.1".into(),
                ..Default::default()
            },
            request: Message::from(format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nX-Origin: captured\r\n\r\n{{\"id\":7}}"
            )),
            response: Message::from(format!("HTTP/1.1 200 OK\r\n{resp_headers}\r\n\r\n{resp_body}")),
        };

        // 1. TrafficHook sees captured request headers/body.
        let hook = UserScript::template(1, ScriptKind::TrafficHook);
        let entry = make_entry(42, "shop.test", "/api/orders", "application/json", "Content-Type: application/json", "{\"ok\":true}");
        let hook_out = test_script_dry_run_with_exchange(&hook, Some(&entry));
        assert!(hook_out.ok, "{}", hook_out.summary);
        assert!(hook_out.summary.contains("#42"), "summary should cite exchange id: {}", hook_out.summary);
        assert!(
            hook_out.preview_items.iter().any(|p| p.contains("X-Origin: captured") && p.contains("X-Body-SHA256:")),
            "hook dry run should preserve captured headers and add SHA-256 digest header: {:?}",
            hook_out.preview_items
        );

        // 2. PassiveCheck flags missing no-store on captured API exchange, but stays quiet when present.
        let passive = UserScript::template(2, ScriptKind::PassiveCheck);
        let missing_cc = test_script_dry_run_with_exchange(&passive, Some(&entry));
        assert!(missing_cc.ok);
        assert_eq!(missing_cc.findings.len(), 1);
        assert_eq!(missing_cc.findings[0].host, "shop.test");
        assert_eq!(missing_cc.findings[0].path, "/api/orders");

        let safe_entry = make_entry(
            43,
            "shop.test",
            "/api/orders",
            "application/json",
            "Content-Type: application/json\r\nCache-Control: no-store",
            "{\"ok\":true}",
        );
        let with_cc = test_script_dry_run_with_exchange(&passive, Some(&safe_entry));
        assert!(with_cc.ok);
        assert!(with_cc.findings.is_empty(), "no-store response should not trigger finding");

        // 3. ActiveCheck loopback uses recorded response headers.
        let mut active = UserScript::template(3, ScriptKind::ActiveCheck);
        active.permissions.network_send = true;
        let allow_entry = make_entry(44, "shop.test", "/api/orders", "application/json", "Allow: GET, POST", "");
        let active_out = test_script_dry_run_with_exchange(&active, Some(&allow_entry));
        assert!(active_out.ok);
        assert_eq!(active_out.findings.len(), 1);
        assert!(active_out.findings[0].detail.contains("GET, POST"));

        // 4. TrafficFilter evaluates against the captured row.
        let filter = UserScript::template(4, ScriptKind::TrafficFilter);
        let html_entry = make_entry(45, "shop.test", "/home", "text/html", "Content-Type: text/html", "<h1>Hi</h1>");
        let matched_out = test_script_dry_run_with_exchange(&filter, Some(&entry));
        let rejected_out = test_script_dry_run_with_exchange(&filter, Some(&html_entry));
        assert!(matched_out.summary.contains("matched = true"), "{}", matched_out.summary);
        assert!(rejected_out.summary.contains("matched = false"), "{}", rejected_out.summary);
    }

    #[test]
    fn rhai_export_and_import_round_trip_preserves_kind_and_enforces_safe_defaults() {
        for (idx, kind) in ScriptKind::ALL.iter().enumerate() {
            let mut original = UserScript::template((idx + 1) as u64, *kind);
            original.enabled = true;
            original.permissions = ScriptPermissions {
                read_traffic: true,
                modify_traffic: true,
                report_findings: true,
                network_send: true,
            };

            let exported = export_rhai_source(&original);
            assert!(exported.starts_with("// @kind "), "exported source should begin with metadata header:\n{exported}");

            let imported = import_rhai_source(99, "imported".into(), "from test".into(), &exported);
            assert_eq!(imported.script.kind, *kind, "kind must round-trip for {:?}", kind);
            assert!(!imported.script.enabled, "imported script must start disabled");
            assert_eq!(
                imported.script.permissions,
                ScriptPermissions::default(),
                "imported script must keep safe read-only default permissions"
            );
            assert!(imported.script.in_scope_only, "imported script must default to in_scope_only");
            assert_eq!(imported.requested_permissions, Some(original.permissions));
            assert_eq!(imported.script.source.trim(), original.source.trim());

            // Re-exporting the imported script must not duplicate @kind headers.
            let reexported = export_rhai_source(&imported.script);
            assert_eq!(reexported.matches("// @kind ").count(), 1, "re-export must not duplicate @kind header");
        }
    }

    #[test]
    fn detect_script_kind_infers_kind_from_entry_point_without_headers() {
        let cases = [
            ("fn on_request(req) { req }", Some(ScriptKind::TrafficHook)),
            ("fn on_response(resp) { resp }", Some(ScriptKind::TrafficHook)),
            ("fn check_passive(exchange) {}", Some(ScriptKind::PassiveCheck)),
            ("fn check_active(target) {}", Some(ScriptKind::ActiveCheck)),
            ("fn matches(row) { true }", Some(ScriptKind::TrafficFilter)),
            ("fn item_at(index) { index.to_string() }", Some(ScriptKind::InputGenerator)),
            ("fn generate(count) { [] }", Some(ScriptKind::InputGenerator)),
            ("// syntax error draft\nfn check_passive(exchange) { let = ; }", Some(ScriptKind::PassiveCheck)),
            ("fn helper(x) { x + 1 }", None),
        ];
        for (src, expected) in cases {
            assert_eq!(detect_script_kind(src), expected, "source: {src}");
        }
    }

    #[test]
    fn every_builtin_example_compiles_and_passes_dry_run_for_all_kinds() {
        for kind in ScriptKind::ALL {
            let examples: Vec<&ScriptExample> = ScriptExample::for_kind(kind).collect();
            assert!(
                examples.len() >= 2,
                "expected at least 2 built-in examples for {:?}, found {}",
                kind,
                examples.len()
            );
            for (idx, ex) in examples.iter().enumerate() {
                assert_eq!(ex.kind, kind);
                assert!(!ex.name.trim().is_empty());
                assert!(!ex.description.trim().is_empty());
                assert_eq!(
                    detect_script_kind(ex.source),
                    Some(kind),
                    "example '{}' should auto-detect as {:?}",
                    ex.name,
                    kind
                );

                let mut script = UserScript::from_example((idx + 1) as u64, ex);
                if kind == ScriptKind::ActiveCheck {
                    script.permissions.network_send = true;
                }
                let outcome = test_script_dry_run(&script);
                assert!(
                    outcome.ok,
                    "example '{}' ({:?}) failed dry run: {}",
                    ex.name,
                    kind,
                    outcome.summary
                );
                assert!(
                    !outcome.logs.iter().any(|l| l.contains("error:")),
                    "example '{}' ({:?}) logged runtime error: {:?}",
                    ex.name,
                    kind,
                    outcome.logs
                );
            }
        }
    }

    #[test]
    fn report_finding_map_populates_rich_fields_and_warns_once_at_cap() {
        let active_script = UserScript {
            id: 901,
            name: "Rich Active".into(),
            description: String::new(),
            kind: ScriptKind::ActiveCheck,
            enabled: true,
            in_scope_only: false,
            permissions: ScriptPermissions {
                read_traffic: true,
                report_findings: true,
                network_send: true,
                ..Default::default()
            },
            source: r#"
                fn check_active(target) {
                    let r = send_request("POST", target.url, "X-Test: 1", "probe=payloadX");
                    report_finding(#{
                        name: "Custom SSRF",
                        cwe: "CWE-918",
                        severity: "critical",
                        confidence: "certain",
                        scheme: "https",
                        method: "post",
                        point: "body field \"probe\"",
                        payload: "payloadX",
                        remediation: "Validate target URLs against an allowlist.",
                        detail: "Server fetched internal metadata.",
                        request: "POST /proxy HTTP/1.1\nHost: api.test\n\nprobe=payloadX",
                        response: "HTTP/1.1 200 OK\n\npayloadX"
                    });
                    report("Legacy Check", "low", "tentative", "backward-compat");
                }
            "#
            .into(),
        };
        let (found, msgs) = run_active_checks(
            &[active_script],
            "https://api.test/proxy",
            "api.test",
            "/proxy",
            |_| true,
            |_, _, _, _| {
                Ok(ActiveResponse {
                    status: 200,
                    headers: String::new(),
                    body: "payloadX".into(),
                })
            },
        );
        assert!(msgs.is_empty(), "unexpected msgs: {msgs:?}");
        assert_eq!(found.len(), 2);
        let rich = &found[0];
        assert_eq!(rich.name, "Custom SSRF");
        assert_eq!(rich.cwe, 918);
        assert_eq!(rich.severity, Severity::Critical);
        assert_eq!(rich.original_severity, Some(Severity::Critical));
        assert_eq!(rich.confidence, Confidence::Certain);
        assert_eq!(rich.scheme, "https");
        assert_eq!(rich.method, "POST");
        assert_eq!(rich.host, "api.test");
        assert_eq!(rich.path, "/proxy");
        assert_eq!(rich.point, "body field \"probe\"");
        assert_eq!(rich.payload, "payloadX");
        assert_eq!(rich.remediation, "Validate target URLs against an allowlist.");
        assert_eq!(rich.detail, "Server fetched internal metadata.");
        assert!(!rich.req_highlights.is_empty());
        assert!(!rich.resp_highlights.is_empty());
        assert_eq!(found[1].name, "Legacy Check");
        assert_eq!(found[1].severity, Severity::Low);

        // Exceeding MAX_SCRIPT_FINDINGS (32) drops extras and emits exactly one warning
        let flood_script = UserScript {
            id: 902,
            name: "Flood".into(),
            description: String::new(),
            kind: ScriptKind::PassiveCheck,
            enabled: true,
            in_scope_only: false,
            permissions: ScriptPermissions {
                read_traffic: true,
                report_findings: true,
                ..Default::default()
            },
            source: r#"
                fn check_passive(ex) {
                    for i in 0..40 {
                        report_finding(#{
                            name: "Finding #" + i,
                            cwe: 200,
                            severity: "info"
                        });
                    }
                }
            "#
            .into(),
        };
        let (capped, msgs) = run_passive_checks(&[flood_script], "api.test", "/", true, &[], "", true);
        assert_eq!(capped.len(), MAX_SCRIPT_FINDINGS);
        let cap_msgs: Vec<&String> = msgs
            .iter()
            .filter(|m| m.contains("Finding limit reached (32)"))
            .collect();
        assert_eq!(cap_msgs.len(), 1, "expected exactly one cap warning: {msgs:?}");
    }

    #[test]
    fn request_and_response_hooks_honor_method_path_and_status_mutations() {
        let mut hook = UserScript::template(910, ScriptKind::TrafficHook);
        hook.enabled = true;
        hook.in_scope_only = false;
        hook.source = r#"
            fn on_request(req) {
                req.method = "POST\r\nInjected";
                req.path = "/v2/items";
                req
            }
            fn on_response(resp) {
                resp.status = "418 Teapot\r\n";
                resp
            }
        "#
        .into();

        // Whitespace/CRLF-containing method is rejected; clean path and status are honored.
        let req_res = run_request_hooks_full(
            &[hook.clone()],
            "https://api.test/v1/items",
            true,
            "GET",
            "/v1/items",
            "Host: api.test",
            "",
        );
        assert_eq!(req_res.method, "GET", "invalid method with CRLF must be ignored");
        assert_eq!(req_res.path, "/v2/items");

        hook.source = r#"
            fn on_request(req) {
                req.method = "PUT";
                req.path = "/v2/items?a=1";
                req
            }
            fn on_response(resp) {
                resp.status = "201 Created";
                resp
            }
        "#
        .into();
        let req_res2 = run_request_hooks_full(
            &[hook.clone()],
            "https://api.test/v1/items",
            true,
            "GET",
            "/v1/items",
            "Host: api.test",
            "",
        );
        assert_eq!(req_res2.method, "PUT");
        assert_eq!(req_res2.path, "/v2/items?a=1");

        let resp_res = run_response_hooks_full(
            &[hook],
            "https://api.test/v2/items",
            true,
            "HTTP/1.1 200 OK",
            "Content-Type: text/plain",
            "ok",
        );
        assert_eq!(resp_res.status, "201 Created");
    }

    #[test]
    fn compiled_traffic_filters_surface_and_deduplicate_errors() {
        let mut bad_compile = UserScript::template(920, ScriptKind::TrafficFilter);
        bad_compile.enabled = true;
        bad_compile.name = "BadCompile".into();
        bad_compile.source = "fn matches(row) { let = ; }".into();

        let mut bad_runtime = UserScript::template(921, ScriptKind::TrafficFilter);
        bad_runtime.enabled = true;
        bad_runtime.in_scope_only = false;
        bad_runtime.name = "BadRuntime".into();
        bad_runtime.source = "fn matches(row) { throw \"boom\"; }".into();

        let row = EntryRow {
            id: 1,
            path: "/a".into(),
            ..Default::default()
        };
        let compiled = CompiledTrafficFilters::compile(&[bad_compile, bad_runtime]);
        assert!(!compiled.matches(&row, true));
        assert!(!compiled.matches(&row, true));
        let errs = compiled.errors();
        assert_eq!(errs.len(), 2, "expected 1 compile + 1 deduplicated runtime error: {errs:?}");
        assert!(errs.iter().any(|e| e.contains("BadCompile")));
        assert!(errs.iter().any(|e| e.contains("BadRuntime") && e.contains("boom")));
    }

    #[test]
    fn input_generator_caches_generate_fn_across_indices() {
        let mut s = UserScript::template(930, ScriptKind::InputGenerator);
        s.enabled = true;
        s.source = r#"
            fn generate(count) {
                let out = [];
                for i in 0..count {
                    out.push("g-" + i);
                }
                out
            }
        "#
        .into();

        let items = run_input_generator_preview(&s, 5).unwrap();
        assert_eq!(items, vec!["g-0", "g-1", "g-2", "g-3", "g-4"]);
        assert_eq!(run_input_generator_item(&s, 3, 5).unwrap(), Some("g-3".into()));
        let key = (s.id, source_hash(&s.source), 5);
        let cached = generator_cache().lock().unwrap();
        assert!(
            cached.iter().any(|c| c.key == key && c.items.len() == 5),
            "generate(count) output must be cached across index lookups"
        );
    }

    #[test]
    fn json_to_dynamic_enforces_max_string_size() {
        let big = "a".repeat(MAX_STRING_SIZE + 512);
        let val = serde_json::json!({ "big": big });
        let dyn_val = json_to_dynamic(val);
        let map = dyn_val.try_cast::<Map>().unwrap();
        let s = map.get("big").unwrap().clone().into_string().unwrap();
        assert_eq!(s.len(), MAX_STRING_SIZE);
    }

    #[test]
    fn rhai_helpers_json_stringify_hmac_sha256_and_regex_replace() {
        let mut s = UserScript::blank(1, ScriptKind::TrafficHook);
        s.enabled = true;
        s.source = r##"
            fn on_request(req) {
                let obj = json_parse(req.body);
                obj.sig = hmac_sha256("key", "The quick brown fox jumps over the lazy dog");
                obj.clean = regex_replace("\\d+", "a1b23c", "#");
                req.body = json_stringify(obj);
                req
            }
        "##
        .into();
        let (_headers, body, logs) = run_request_hooks(
            &[s],
            "https://example.test/api",
            true,
            "POST",
            "/api",
            "Content-Type: application/json",
            r#"{"n":1}"#,
        );
        assert!(logs.is_empty(), "unexpected logs: {logs:?}");
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["n"], 1);
        assert_eq!(
            parsed["sig"],
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        assert_eq!(parsed["clean"], "a#b#c");
    }
