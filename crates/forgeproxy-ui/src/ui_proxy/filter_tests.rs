    use super::*;

    #[test]
    fn browser_launch_warnings() {
        assert_eq!(launch_warning(true, true), None, "the default: intercepted, nothing to warn about");
        assert_eq!(launch_warning(false, false), Some("Browser launched with HTTPS interception disabled; HTTPS traffic will pass through uninspected."));
        assert_eq!(launch_warning(false, true), launch_warning(false, false), "the pin isn't used when interception is off");
        assert!(launch_warning(true, false).unwrap().contains("without a root CA"));
    }
    use crate::history::{status_class, HistoryFilter};
    use crate::http::{EntryRow, HttpEntry};

    fn entry(url: &str, status: &str) -> HttpEntry {
        let (host, path) = crate::http::split_url(url);
        HttpEntry {
            row: EntryRow { id: 0, tool: "Proxy".into(), method: "GET".into(), host, path, status: status.into(), length: 0,
                mime: "text/html".into(), url: url.into(), truncated: false, time: 0, elapsed_ms: 0, graphql: String::new(),
                ..Default::default()
            }, request: Default::default(), response: Default::default(),
        }
    }

    #[test]
    fn status_classes() {
        let class = |s: &str| status_class(&entry("http://a.test/", s));
        assert_eq!(class("200 OK"), Some(2));
        assert_eq!(class("404 Not Found"), Some(4));
        // CONNECT tunnels: the handshake answered 200 (and so did older recordings)
        assert_eq!(class("200 (Tunnel)"), Some(2));
        assert_eq!(class("Tunnel (encrypted)"), Some(2));
        // no response at all
        assert_eq!(class(crate::http::CONNECTION_FAILED), None);
        assert_eq!(class("— (transport error)"), None);
        assert_eq!(class(""), None);
    }

    #[test]
    fn connect_tunnels_are_2xx_responses() {
        let scope = crate::scope::TargetScope::default();
        let skip = crate::rules::default_skip_extensions();
        let tunnel = entry("https://a.test/", "200 (Tunnel)");
        let failed = entry("https://c.test/", crate::http::CONNECTION_FAILED);
        let hide_failed = HistoryFilter { hide_no_response: true, ..Default::default() };
        assert!(hide_failed.matches(&tunnel, &scope, &skip, &Default::default()));
        assert!(!hide_failed.matches(&failed, &scope, &skip, &Default::default()));
        let no_2xx = HistoryFilter { show_2xx: false, ..Default::default() };
        assert!(!no_2xx.matches(&tunnel, &scope, &skip, &Default::default()));
        assert!(no_2xx.matches(&failed, &scope, &skip, &Default::default()), "rows without a status aren't affected by the status pills");
    }
