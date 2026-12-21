use super::*;

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use super::*;
    use crate::test_utils::{assert_table, HttpFixture};

    /// Payloads handed out by earlier versions carried their label inside the identifier.
    /// Projects made then still hold them, so what is read back out of one has to keep
    /// working -- and anything that is not one of them has to be turned down rather than
    /// read as a label that was never there.
    #[test]
    fn a_payload_from_an_earlier_version_still_reads_matrix() {
        // one with a label and a server, one bare: both made by the generator of the time
        assert_eq!(decode("j73yo1chyy2pe7878x.interactor.example.com"), Some((7, "order42".to_string())));
        assert_eq!(decode("dz5jyw3ik0m"), Some((3, String::new())));
        assert_eq!(payload_id("j73yo1chyy2pe7878x.interactor.example.com"), "j73yo1chyy2pe7878x");

        let cases: [(&str, &str); 6] = [
            ("nothing at all", ""),
            ("too short to hold an identifier", "abc12345"),
            ("a tampered check character", "j73yo1cXyy2pe7878x"),
            ("the wrong case throughout", "J73YO1CHYY2PE7878X"),
            ("punctuation where the label should be", "j73yo1ch!invalid"),
            ("an identifier from a registered session, which carries no label", "k2m9qp4rt7wz0a8bc3xyabcdefghijklm"),
        ];
        assert_table!(cases, |idx, (what, payload)| {
            assert_eq!(decode(payload), None, "case #{idx} ({what}): {payload:?}");
        });
    }

    #[test]
    fn poll_url_matrix() {
        let cases = [
            (
                "bare domain defaults to https:// and /poll?id=",
                "example.com",
                "abc123token",
                "https://example.com/poll?id=abc123token",
            ),
            (
                "a bare loopback relay is polled over plain http",
                "127.0.0.1:9000",
                "t1",
                "http://127.0.0.1:9000/poll?id=t1",
            ),
            (
                "explicit https:// scheme preserved",
                "https://custom-interactor.net",
                "xyz987",
                "https://custom-interactor.net/poll?id=xyz987",
            ),
            (
                "trailing slash and custom port normalized",
                "http://10.0.0.5:8080/",
                "tok42",
                "http://10.0.0.5:8080/poll?id=tok42",
            ),
            (
                "surrounding whitespace and multiple trailing slashes stripped",
                "  https://relay.example.net///  ",
                "id7",
                "https://relay.example.net/poll?id=id7",
            ),
            (
                "custom endpoint path appends ?id= without duplicating /poll",
                "https://interactor.example.com/api/v1/events",
                "tok99",
                "https://interactor.example.com/api/v1/events?id=tok99",
            ),
            (
                "custom endpoint path with existing query parameter appends &id=",
                "https://interactor.example.com/poll?secret=1",
                "tok99",
                "https://interactor.example.com/poll?secret=1&id=tok99",
            ),
        ];

        assert_table!(cases, |(name, server, id, expected)| {
            assert_eq!(poll_url(server, id), expected, "{name}");
        });
    }

    #[test]
    fn interactor_interaction_parsing_matrix() {
        // a payload from an earlier version, whose label is read back out of it
        let tracked_payload = "j73yo1chyy2pe7878x.interactor.example.com".to_string();

        struct ParseSuccessCase {
            name: &'static str,
            body: &'static str,
            default_payload: String,
            expected: Vec<InteractorInteraction>,
        }

        let success_cases = [
            ParseSuccessCase {
                name: "OAST Interactor standard responses envelope (DNS, HTTP POST, SMTP)",
                body: r#"{
                    "responses": [
                        {
                            "interaction_type": "DNS",
                            "client_ip": "203.0.113.9",
                            "timestamp": "2026-11-06T18:50:00Z",
                            "protocol_details": "A query",
                            "comment": "Lookup from backend"
                        },
                        {
                            "interactionType": "http",
                            "clientIp": "203.0.113.10",
                            "timeStamp": "2026-11-06T18:50:05Z",
                            "protocolDetails": "POST /webhook HTTP/1.1",
                            "interactionId": "explicit.interactor.example.net"
                        },
                        {
                            "type": "smtp",
                            "client": "203.0.113.11",
                            "time": "2026-11-06T18:50:10Z",
                            "details": "MAIL FROM:<scanner@example.com>"
                        }
                    ]
                }"#,
                default_payload: tracked_payload.clone(),
                expected: vec![
                    InteractorInteraction {
                        interaction_type: "DNS".into(),
                        client_ip: "203.0.113.9".into(),
                        timestamp: "2026-11-06T18:50:00Z".into(),
                        protocol_details: "A query".into(),
                        comment: "Lookup from backend".into(),
                        payload: tracked_payload.clone(),
                        ..Default::default()
                    },
                    InteractorInteraction {
                        interaction_type: "HTTP".into(),
                        client_ip: "203.0.113.10".into(),
                        timestamp: "2026-11-06T18:50:05Z".into(),
                        protocol_details: "POST /webhook HTTP/1.1".into(),
                        comment: "POST /webhook HTTP/1.1 (Custom data: order42)".into(),
                        payload: "explicit.interactor.example.net".into(),
                        ..Default::default()
                    },
                    InteractorInteraction {
                        interaction_type: "SMTP".into(),
                        client_ip: "203.0.113.11".into(),
                        timestamp: "2026-11-06T18:50:10Z".into(),
                        protocol_details: "MAIL FROM:<scanner@example.com>".into(),
                        comment: "MAIL FROM:<scanner@example.com> (Custom data: order42)".into(),
                        payload: tracked_payload.clone(),
                        ..Default::default()
                    },
                ],
            },
            ParseSuccessCase {
                name: "relay data envelope with dns A/AAAA/TXT, http raw-request, and smtp",
                body: r#"{
                    "data": [
                        {
                            "protocol": "dns",
                            "remote-address": "198.51.100.1",
                            "timestamp": "18:51:00",
                            "q-type": "AAAA",
                            "full-id": "sub.relay.example.net"
                        },
                        {
                            "protocol": "http",
                            "remote-address": "198.51.100.42",
                            "timestamp": "18:51:12",
                            "raw-request": "R0VUIC9jYWxsYmFjayBIVFRQLzEuMQ==",
                            "full-id": "customid.interactor.example.net"
                        },
                        {
                            "protocol": "smtp",
                            "remote_address": "198.51.100.99",
                            "time_stamp": "18:52:00",
                            "raw_request": "RCPT TO:<root@relay.example.net>",
                            "unique-id": "smtp1.relay.example.net"
                        }
                    ]
                }"#,
                default_payload: "fallback.interactor.example.net".into(),
                // the query type, the request and the identifier now each land in a field
                // of their own, which is what the inspector under the table reads; the one
                // line the table shows is worked out from them
                expected: vec![
                    InteractorInteraction {
                        interaction_type: "DNS".into(),
                        client_ip: "198.51.100.1".into(),
                        timestamp: "18:51:00".into(),
                        protocol_details: "AAAA lookup".into(),
                        comment: "AAAA lookup".into(),
                        payload: "sub.relay.example.net".into(),
                        query_type: "AAAA".into(),
                        ..Default::default()
                    },
                    InteractorInteraction {
                        interaction_type: "HTTP".into(),
                        client_ip: "198.51.100.42".into(),
                        timestamp: "18:51:12".into(),
                        protocol_details: "R0VUIC9jYWxsYmFjayBIVFRQLzEuMQ==".into(),
                        comment: "R0VUIC9jYWxsYmFjayBIVFRQLzEuMQ==".into(),
                        payload: "customid.interactor.example.net".into(),
                        raw_request: "R0VUIC9jYWxsYmFjayBIVFRQLzEuMQ==".into(),
                        ..Default::default()
                    },
                    InteractorInteraction {
                        interaction_type: "SMTP".into(),
                        client_ip: "198.51.100.99".into(),
                        timestamp: "18:52:00".into(),
                        protocol_details: "RCPT TO:<root@relay.example.net>".into(),
                        comment: "RCPT TO:<root@relay.example.net>".into(),
                        payload: "smtp1.relay.example.net".into(),
                        raw_request: "RCPT TO:<root@relay.example.net>".into(),
                        unique_id: "smtp1.relay.example.net".into(),
                        ..Default::default()
                    },
                ],
            },
            ParseSuccessCase {
                name: "top-level JSON array with missing protocol defaults to DNS and decodes custom data",
                body: r#"[{"ip": "192.0.2.55", "time": "10:00:00"}]"#,
                default_payload: tracked_payload.clone(),
                expected: vec![InteractorInteraction {
                    interaction_type: "DNS".into(),
                    client_ip: "192.0.2.55".into(),
                    timestamp: "10:00:00".into(),
                    protocol_details: String::new(),
                    comment: "Custom data: order42".into(),
                    payload: tracked_payload.clone(),
                    ..Default::default()
                }],
            },
            ParseSuccessCase {
                name: "empty body or empty JSON object returns empty interaction list",
                body: "   ",
                default_payload: tracked_payload.clone(),
                expected: vec![],
            },
            ParseSuccessCase {
                name: "empty JSON object {} returns empty interaction list",
                body: "{}",
                default_payload: tracked_payload.clone(),
                expected: vec![],
            },
            ParseSuccessCase {
                name: "unknown object fields without interaction fields gracefully return empty list",
                body: r#"{"responses": "not-an-array"}"#,
                default_payload: tracked_payload,
                expected: vec![],
            },
        ];

        assert_table!(success_cases, |case| {
            let actual = parse_poll_response(case.body, &case.default_payload)
                .unwrap_or_else(|e| panic!("case '{}' failed: {e}", case.name));
            assert_eq!(actual, case.expected, "case '{}'", case.name);
        });

        // Malformed poll response bodies must return Err gracefully without panicking
        let malformed_bodies = [
            ("truncated JSON array", r#"{"responses": [{"interaction_type": "DNS""#),
            ("plain text error page", "502 Bad Gateway"),
            ("wrong field type in interaction object", r#"{"type": 123, "responses": "not-an-array"}"#),
            ("wrong field type inside interaction array", r#"[{"interaction_type": 999}]"#),
            ("numeric root JSON value", "42"),
            ("array of primitives instead of objects", "[1, 2, 3]"),
        ];

        assert_table!(malformed_bodies, |(name, bad_body)| {
            let res = parse_poll_response(bad_body, "fallback.relay.example.net");
            assert!(res.is_err(), "{name}: expected Err for {bad_body:?}, got {res:?}");
        });
    }

    #[test]
    fn poll_all_fetches_interactions_over_http() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"interactions":[{"type":"HTTP","client_ip":"10.0.0.5","time":"12:34:56","protocol_details":"GET /ssrftest","comment":"SSRF hit"}]}"#;
            let fixture = HttpFixture::get("127.0.0.1", "/poll").with_response("200 OK", body);
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                fixture.status,
                fixture.response_body.len(),
                fixture.response_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            req
        });
        let srv = format!("127.0.0.1:{}", addr.port());
        let payload = "k2m9qp4rt7wz0a8bc3xy.interactor.test".to_string();
        let expected_id = payload_id(&payload).to_string();
        let hits = poll_all(&srv, std::slice::from_ref(&payload), &crate::http::SendOptions::default()).unwrap();
        let req_line = handle.join().unwrap();
        assert!(req_line.starts_with(&format!("GET /poll?id={expected_id} HTTP/1.1")));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].interaction_type, "HTTP");
        assert_eq!(hits[0].client_ip, "10.0.0.5");
        assert_eq!(hits[0].comment, "SSRF hit");
        assert!(poll_all("   ", &[], &crate::http::SendOptions::default()).is_err());
    }

    // ---- the encrypted relay protocol ----

    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// A session with a key pair, ready to register. Generating one takes a moment, so a test
    /// that needs several interactions makes one session and uses it throughout.
    fn session_on(server: &str) -> OastSession {
        let mut s = OastSession::begin(server);
        s.prepare().expect("a session key");
        s
    }

    /// The relay's side of the exchange: seal an AES key to the session's public key, then
    /// encrypt each interaction under it with an initialisation vector of its own. This is
    /// what a relay does, written out here so the reading side can be tested against it.
    fn seal(session: &OastSession, interactions: &[String]) -> (String, Vec<String>) {
        use rand::RngExt;
        let pem = &session.private_key_pem;
        let private = <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_pem(pem).expect("the session key");
        let public = private.to_public_key();
        let mut aes_key = [0u8; 32];
        rand::rng().fill(&mut aes_key[..]);
        let sealed_key = public
            .encrypt(&mut rand::rng(), rsa::Oaep::<rsa::sha2::Sha256>::new(), &aes_key)
            .expect("the key seals to the session");
        let data = interactions
            .iter()
            .map(|text| {
                let mut iv = [0u8; 16];
                rand::rng().fill(&mut iv[..]);
                let mut body = text.as_bytes().to_vec();
                let mut cipher = <InteractionCipher as ctr::cipher::KeyIvInit>::new_from_slices(&aes_key, &iv).expect("a cipher");
                ctr::cipher::StreamCipher::apply_keystream(&mut cipher, &mut body);
                let mut whole = iv.to_vec();
                whole.extend_from_slice(&body);
                crate::codec::base64_encode(&whole, false, true)
            })
            .collect();
        (crate::codec::base64_encode(&sealed_key, false, true), data)
    }

    /// One interaction as a relay describes it, for a test to seal.
    fn interaction_json(protocol: &str, unique_id: &str, extra: &str) -> String {
        format!(
            r#"{{"protocol":"{protocol}","unique-id":"{unique_id}","full-id":"{unique_id}","remote-address":"203.0.113.7","timestamp":"2026-11-14T09:30:00Z"{extra}}}"#
        )
    }

    /// What a test relay was asked for, so the test can check it was asked properly.
    #[derive(Default)]
    struct RelayLog {
        register_body: String,
        poll_query: String,
        authorization: String,
    }

    /// A relay that registers one session and answers one poll with `data`, both over plain
    /// HTTP on this machine. `data` is handed the session as it was registered, so it can
    /// seal its answer to the key that was sent.
    fn test_relay(
        answers: impl Fn(&OastSession) -> String + Send + 'static,
        session: OastSession,
    ) -> (String, std::sync::Arc<std::sync::Mutex<RelayLog>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = std::sync::Arc::new(std::sync::Mutex::new(RelayLog::default()));
        let seen = log.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(4) {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut length = 0usize;
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) <= 2 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            length = v.trim().parse().unwrap_or(0);
                        }
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            auth = v.trim().to_string();
                        }
                    }
                }
                let mut body = vec![0u8; length];
                let _ = reader.read_exact(&mut body);
                let target = first.split_whitespace().nth(1).unwrap_or("").to_string();
                {
                    let mut log = seen.lock().unwrap();
                    if !auth.is_empty() {
                        log.authorization = auth;
                    }
                    if target.starts_with("/register") {
                        log.register_body = String::from_utf8_lossy(&body).into_owned();
                    } else {
                        log.poll_query = target.clone();
                    }
                }
                let answer = if target.starts_with("/register") {
                    "{}".to_string()
                } else {
                    answers(&session)
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                        answer.len()
                    )
                    .as_bytes(),
                );
            }
        });
        (format!("127.0.0.1:{port}"), log)
    }

    fn opts() -> crate::http::SendOptions {
        crate::http::SendOptions { timeout: std::time::Duration::from_secs(5), ..Default::default() }
    }

    /// What a relay sends back is readable by the session that registered and by nothing
    /// else: the key is sealed to the session's public key, and each interaction is
    /// encrypted under it with its own initialisation vector in front.
    #[test]
    fn a_sealed_answer_is_read_back_by_the_session_that_registered_matrix() {
        let session = session_on("relay.test");
        struct Case {
            name: &'static str,
            json: String,
            protocol: &'static str,
            summary: &'static str,
        }
        let cases = [
            Case {
                name: "a lookup",
                json: interaction_json("dns", "abcdefghij0123456789nonce1234", r#","q-type":"A","raw-request":";; opcode: QUERY\n;; QUESTION\nabc.relay.test. IN A","raw-response":";; ANSWER\nabc.relay.test. 60 IN A 203.0.113.1""#),
                protocol: "DNS",
                summary: "A lookup",
            },
            Case {
                name: "a request",
                json: interaction_json("http", "abcdefghij0123456789nonce5678", r#","raw-request":"GET /callback?x=1 HTTP/1.1\nHost: abc.relay.test\n\n","raw-response":"HTTP/1.1 200 OK\n\n<html></html>""#),
                protocol: "HTTP",
                summary: "GET /callback?x=1 HTTP/1.1",
            },
        ];
        assert_table!(cases, |idx, case| {
            let (key, data) = seal(&session, std::slice::from_ref(&case.json));
            let what = format!("case #{idx} ({})", case.name);

            // what the reading side gets back is the interaction, byte for byte
            let opened = decrypt_interactions(&session.private_key_pem, &key, &data).expect("it opens");
            assert_eq!(opened, vec![case.json.clone()], "{what}: the interaction comes back whole");

            // and read into a row of the table, with its message kept for the inspector
            let body = format!(r#"{{"data":{},"extra":[],"aes_key":"{key}"}}"#, serde_json::to_string(&data).unwrap());
            let hits = read_sealed(&session, &body).expect("it reads");
            assert_eq!(hits.len(), 1, "{what}");
            let hit = &hits[0];
            assert_eq!(hit.interaction_type, case.protocol, "{what}: the protocol");
            assert_eq!(hit.client_ip, "203.0.113.7", "{what}: who it came from");
            assert_eq!(hit.timestamp, "2026-11-14T09:30:00Z", "{what}: when");
            assert_eq!(hit.protocol_details, case.summary, "{what}: the line the table shows");
            assert!(hit.has_message(), "{what}: and the message is there to read");
            assert!(hit.raw_request.contains("relay.test") || hit.raw_request.contains("callback"), "{what}: {:?}", hit.raw_request);
            assert!(!hit.raw_response.trim().is_empty(), "{what}: with what was answered");
        });

        // another session cannot read the same answer, which is the point of sealing it
        let (key, data) = seal(&session, &[interaction_json("dns", "x", "")]);
        let stranger = session_on("relay.test");
        assert!(decrypt_interactions(&stranger.private_key_pem, &key, &data).is_err(), "a different session cannot open it");
    }

    /// A relay with nothing to report may write an empty sequence as `null` rather than `[]`.
    /// That has to read as "nothing came in", not as an answer that could not be read: a
    /// `null` alongside a full `data` would otherwise throw away every interaction in it.
    #[test]
    fn a_sealed_answer_tolerates_null_sequences_matrix() {
        let session = session_on("relay.test");
        let json = interaction_json("dns", "abcdefghij0123456789nonce1234", r#","q-type":"A""#);
        let (key, data) = seal(&session, std::slice::from_ref(&json));
        let full = serde_json::to_string(&data).expect("the sealed data");

        let cases: [(&str, String, usize); 6] = [
            ("an empty extra written as null, with interactions to read", format!(r#"{{"data":{full},"extra":null,"aes_key":"{key}"}}"#), 1),
            ("extra left out entirely", format!(r#"{{"data":{full},"aes_key":"{key}"}}"#), 1),
            ("nothing collected, data written as null", format!(r#"{{"data":null,"extra":[],"aes_key":"{key}"}}"#), 0),
            ("both sequences written as null", r#"{"data":null,"extra":null,"aes_key":"k"}"#.to_string(), 0),
            ("neither sequence sent at all", format!(r#"{{"aes_key":"{key}"}}"#), 0),
            ("a key written as null with nothing to open", r#"{"data":null,"extra":null,"aes_key":null}"#.to_string(), 0),
        ];
        assert_table!(cases, |idx, (what, body, want)| {
            let hits = read_sealed(&session, &body).unwrap_or_else(|e| panic!("case #{idx} ({what}) should read, but: {e}"));
            assert_eq!(hits.len(), want, "case #{idx} ({what})");
        });
    }

    /// A relay writes a field it has nothing for as `null`: a lookup carries no response
    /// body, a request carries no query type. One such field must not lose the interaction
    /// it belongs to, which is what dropping the row on a parse error used to do.
    #[test]
    fn a_null_field_inside_a_sealed_interaction_reads_as_empty_matrix() {
        let session = session_on("relay.test");
        let id = "abcdefghij0123456789nonce1234";
        let cases: [(&str, String, &str); 4] = [
            (
                "a lookup with neither request nor response recorded",
                format!(r#"{{"protocol":"dns","unique-id":"{id}","full-id":"{id}","remote-address":"203.0.113.7","timestamp":"2026-11-14T09:30:00Z","q-type":"A","raw-request":null,"raw-response":null}}"#),
                "DNS",
            ),
            (
                "a request with no query type and nothing answered",
                format!(r#"{{"protocol":"http","unique-id":"{id}","full-id":null,"remote-address":"203.0.113.7","timestamp":"2026-11-14T09:30:00Z","q-type":null,"raw-request":"GET /callback HTTP/1.1\nHost: a.relay.test\n\n","raw-response":null}}"#),
                "HTTP",
            ),
            (
                "every field a relay may leave open written as null",
                format!(r#"{{"protocol":null,"unique-id":"{id}","full-id":null,"remote-address":null,"timestamp":null,"q-type":null,"raw-request":null,"raw-response":null}}"#),
                "DNS",
            ),
            (
                "the session named by full-id alone, the rest null",
                format!(r#"{{"protocol":null,"unique-id":null,"full-id":"{id}","remote-address":null,"timestamp":null,"q-type":null,"raw-request":null,"raw-response":null}}"#),
                "DNS",
            ),
        ];
        assert_table!(cases, |idx, (what, json, protocol)| {
            let (key, data) = seal(&session, std::slice::from_ref(&json));
            let body = format!(r#"{{"data":{},"extra":null,"aes_key":"{key}"}}"#, serde_json::to_string(&data).expect("the sealed data"));
            let hits = read_sealed(&session, &body).unwrap_or_else(|e| panic!("case #{idx} ({what}) should read, but: {e}"));
            assert_eq!(hits.len(), 1, "case #{idx} ({what}): a null field must not lose the interaction");
            let hit = &hits[0];
            assert_eq!(hit.unique_id, id, "case #{idx} ({what}): still matched back to its session");
            assert_eq!(hit.interaction_type, protocol, "case #{idx} ({what}): the protocol");
        });
    }

    /// The same for a plain server, which is read without any unsealing: a `null` in place of
    /// a sequence or a string is read as empty rather than failing the whole poll.
    #[test]
    fn a_plain_answer_tolerates_null_fields_matrix() {
        let cases: [(&str, &str, usize); 5] = [
            ("an envelope whose data is null", r#"{"data":null}"#, 0),
            ("an envelope whose responses are null", r#"{"responses":null}"#, 0),
            ("an envelope whose events are null", r#"{"events":null}"#, 0),
            (
                "a row with null strings throughout",
                r#"[{"type":"dns","id":"abcdefghij0123456789nonce1234","q-type":"A","raw-request":null,"raw-response":null,"client":null,"time":null}]"#,
                1,
            ),
            (
                "an envelope of rows, each with null strings",
                r#"{"data":[{"type":null,"id":"abcdefghij0123456789nonce1234","q-type":null,"raw-request":null,"raw-response":null,"client":null,"time":null}]}"#,
                1,
            ),
        ];
        assert_table!(cases, |idx, (what, body, want)| {
            let hits = parse_poll_response(body, "abcdefghij0123456789nonce1234.relay.test")
                .unwrap_or_else(|e| panic!("case #{idx} ({what}) should read, but: {e}"));
            assert_eq!(hits.len(), want, "case #{idx} ({what})");
            for hit in &hits {
                assert_eq!(hit.interaction_type, "DNS", "case #{idx} ({what}): a null protocol falls back to a lookup");
                assert!(hit.raw_request.is_empty() && hit.raw_response.is_empty(), "case #{idx} ({what}): null strings read as empty");
            }
        });
    }

    /// Custom data goes into a hostname, so it has to be a hostname's worth of characters.
    #[test]
    fn custom_data_is_made_safe_for_a_hostname_matrix() {
        let cases: [(&str, &str, &str); 8] = [
            ("letters and digits are kept", "order42", "order42"),
            ("capitals come down", "Order42", "order42"),
            ("spaces become hyphens", "login flow", "login-flow"),
            ("so does anything else", "user@example.com", "user-example-com"),
            ("runs of them read as one", "a///b", "a-b"),
            ("and none is left at either end", "--edge--", "edge"),
            ("nothing usable leaves nothing", "!!!", ""),
            ("nothing at all stays nothing", "   ", ""),
        ];
        assert_table!(cases, |idx, (what, input, want)| {
            assert_eq!(sanitize_custom_data(input), want, "case #{idx} ({what})");
        });
    }

    /// A payload names the session it belongs to, and carries its label in front where a
    /// lookup will show it.
    #[test]
    fn a_payload_names_its_session_matrix() {
        let mut session = OastSession::begin("relay.test");
        let id = session.correlation_id.clone();
        assert_eq!(id.len(), 20, "the correlation id is the length the protocol fixes");
        assert!(id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()), "and is a hostname label: {id}");
        assert_eq!(session.secret_key.len(), 36, "the secret key is a version 4 identifier: {}", session.secret_key);

        let plain = session.new_payload("", true);
        assert_eq!(plain, format!("{}.relay.test", session.payloads[0].unique_id));
        assert!(plain.starts_with(&id), "it opens with the correlation id");
        assert_eq!(session.payloads[0].unique_id.len(), 33, "which the nonce follows");

        let labelled = session.new_payload("Login Flow", true);
        assert_eq!(labelled, format!("login-flow.{}.relay.test", session.payloads[1].unique_id));

        let bare = session.new_payload("", false);
        assert_eq!(bare, session.payloads[2].unique_id, "without the server, the identifier alone");

        // every payload is a session of its own moment: no two are the same
        let ids: std::collections::HashSet<&str> = session.payloads.iter().map(|p| p.unique_id.as_str()).collect();
        assert_eq!(ids.len(), 3, "each payload has a nonce of its own");
        assert!(session.payloads.iter().all(|p| p.unique_id.starts_with(&id)), "and all name the same session");
    }

    /// The whole of it against a relay on this machine: register a session, hand out a
    /// payload, poll, and match what comes back to the payload that caused it.
    #[test]
    fn a_session_registers_hands_out_a_payload_and_collects_what_it_catches() {
        let session = session_on("127.0.0.1");
        let answers = |s: &OastSession| {
            let unique = format!("{}nonce00000000", s.correlation_id);
            let json = interaction_json("http", &unique, r#","raw-request":"GET /hit HTTP/1.1\nHost: x\n\n","raw-response":"HTTP/1.1 200 OK\n\nok""#);
            let (key, data) = seal(s, &[json]);
            format!(r#"{{"data":{},"extra":[],"aes_key":"{key}"}}"#, serde_json::to_string(&data).unwrap())
        };
        let (server, log) = test_relay(answers, session.clone());

        let mut session = OastSession { server: server.clone(), ..session };
        let payload = session.new_payload("Login Flow", true);
        assert!(payload.starts_with("login-flow."), "the label leads the payload: {payload}");
        assert!(payload.ends_with(&server), "and the relay's address closes it: {payload}");

        register(&session, "s3cret", &opts()).expect("the relay takes the registration");
        session.registered = true;

        // the relay was told who to answer, and in the shape the protocol asks for
        let body: serde_json::Value = serde_json::from_str(&log.lock().unwrap().register_body).expect("the registration is JSON");
        assert_eq!(body["correlation-id"], session.correlation_id);
        assert_eq!(body["secret-key"], session.secret_key);
        let public_pem = String::from_utf8(crate::codec::base64_decode(body["public-key"].as_str().unwrap())).unwrap();
        assert!(public_pem.starts_with("-----BEGIN PUBLIC KEY-----"), "the public key goes as a PEM document: {public_pem:?}");
        assert!(!public_pem.contains("PRIVATE"), "and only the public half of it");
        assert_eq!(log.lock().unwrap().authorization, "Bearer s3cret", "a token is sent as it is asked for");

        // the payload that was handed out is on the session, so what comes back is matched
        // to it rather than left anonymous
        session.payloads[0].unique_id = format!("{}nonce00000000", session.correlation_id);
        let hits = poll_session(&session, "s3cret", &opts()).expect("the poll reads");
        let query = log.lock().unwrap().poll_query.clone();
        assert!(query.contains(&format!("id={}", session.correlation_id)), "the poll names the session: {query}");
        assert!(query.contains(&format!("secret={}", session.secret_key)), "and proves it is ours: {query}");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].interaction_type, "HTTP");
        assert_eq!(hits[0].comment, "Custom data: login-flow", "matched back to the payload that caused it");
        assert!(hits[0].raw_request.starts_with("GET /hit"), "with the request it carried");
    }

    /// A simple server that only answers `/poll?id=` is still polled the way it understands,
    /// and a relay that is not there at all is reported rather than waited on.
    #[test]
    fn a_plain_server_is_polled_the_plain_way_and_a_missing_one_is_reported() {
        // a server with no /register to offer, which answers a plain poll
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(4) {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut length = 0usize;
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 2 {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            length = v.trim().parse().unwrap_or(0);
                        }
                    }
                    line.clear();
                }
                if length > 0 {
                    let mut body = vec![0u8; length];
                    let _ = reader.read_exact(&mut body);
                }
                let target = first.split_whitespace().nth(1).unwrap_or("");
                let (code, answer) = if target.starts_with("/register") {
                    (404, "no such thing here".to_string())
                } else {
                    (200, r#"{"data":[{"protocol":"dns","remote-address":"198.51.100.5","timestamp":"09:00:00","q-type":"TXT"}]}"#.to_string())
                };
                let _ = stream.write_all(
                    format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).as_bytes(),
                );
                let _ = stream.flush();
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
                let mut drain = [0u8; 64];
                while matches!(stream.read(&mut drain), Ok(n) if n > 0) {}
            }
        });
        let server = format!("127.0.0.1:{port}");

        let run = run_poll(None, &server, "", &["abcdefghij0123456789nonce1234".to_string()], &opts()).expect("it falls back rather than failing");
        assert!(run.note.contains("does not offer an encrypted session"), "and says why: {}", run.note);
        let session = run.session.expect("a session is kept for the relay");
        assert!(!session.registered, "which is not a registered one");
        assert_eq!(run.hits.len(), 1, "the interactions came back all the same");
        assert_eq!(run.hits[0].interaction_type, "DNS");
        assert_eq!(run.hits[0].protocol_details, "TXT lookup");

        // and a relay that is not listening at all
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let err = run_poll(None, &format!("127.0.0.1:{dead}"), "", &[], &opts()).expect_err("there is nothing there");
        assert!(err.contains("could not be reached"), "{err}");
    }

    /// Which scheme a relay is reached over, and what its address is without the trimmings.
    #[test]
    fn a_relay_is_reached_over_the_right_scheme_matrix() {
        let cases: [(&str, &str, &str, &str); 7] = [
            ("a public relay", "relay.example.com", "https", "relay.example.com"),
            ("one written out in full", "https://relay.example.com/", "https", "relay.example.com"),
            ("plain asked for in so many words", "http://relay.test", "http", "relay.test"),
            ("this machine, where there is nothing to protect", "127.0.0.1:8080", "http", "127.0.0.1:8080"),
            ("and by name", "localhost:9000", "http", "localhost:9000"),
            ("a path is not part of the address", "relay.test/some/path", "https", "relay.test"),
            ("nor are stray dots", ".relay.test.", "https", "relay.test"),
        ];
        assert_table!(cases, |idx, (what, server, scheme, host)| {
            assert_eq!(server_scheme(server), scheme, "case #{idx} ({what})");
            assert_eq!(server_host(server), host, "case #{idx} ({what})");
        });
    }

    /// Three interactions with a different order in every column, and the session that handed
    /// out the payloads they fired on, so the label each one resolves to is a real one.
    fn table_fixture() -> (OastSession, Vec<InteractorInteraction>) {
        let mut session = OastSession::begin("relay.test");
        // the label is what the payload was handed out under; the table resolves it back
        // through the session rather than storing it on the interaction
        for custom in ["beta", "gamma", "alpha"] {
            session.new_payload(custom, false);
        }
        let ids: Vec<String> = session.payloads.iter().map(|p| p.unique_id.clone()).collect();
        let hits = vec![
            InteractorInteraction {
                id: 1,
                interaction_type: "DNS".into(),
                timestamp: "2026-11-14T09:30:00Z".into(),
                payload: "ccc.relay.test".into(),
                client_ip: "203.0.113.90".into(),
                comment: "zebra".into(),
                unique_id: ids[0].clone(),
                ..Default::default()
            },
            InteractorInteraction {
                id: 2,
                interaction_type: "LDAP".into(),
                timestamp: "2026-11-14T08:00:00Z".into(),
                payload: "aaa.relay.test".into(),
                client_ip: "203.0.113.10".into(),
                comment: "middle".into(),
                unique_id: ids[1].clone(),
                ..Default::default()
            },
            InteractorInteraction {
                id: 3,
                interaction_type: "HTTP".into(),
                timestamp: "2026-11-14T10:15:00Z".into(),
                payload: "bbb.relay.test".into(),
                client_ip: "203.0.113.50".into(),
                comment: "apple".into(),
                unique_id: ids[2].clone(),
                ..Default::default()
            },
        ];
        (session, hits)
    }

    /// The ids the table shows, in the order it shows them.
    fn shown(hits: &[InteractorInteraction], session: &OastSession, view: &InteractorView) -> Vec<usize> {
        rows(hits, Some(session), view).iter().map(|&i| hits[i].id).collect()
    }

    /// Every column sorts by what it shows, and clicking the same header again reverses it.
    #[test]
    fn every_column_sorts_by_what_it_shows_matrix() {
        let (session, hits) = table_fixture();
        let cases: [(&str, InteractorSortColumn, Vec<usize>); 7] = [
            ("the order they arrived in", InteractorSortColumn::Index, vec![1, 2, 3]),
            ("when each came in", InteractorSortColumn::Time, vec![2, 1, 3]),
            ("the protocol", InteractorSortColumn::Type, vec![1, 3, 2]),
            ("the payload that fired", InteractorSortColumn::Payload, vec![2, 3, 1]),
            ("the label the payload was handed out under", InteractorSortColumn::Label, vec![3, 1, 2]),
            ("who it came from", InteractorSortColumn::SourceIp, vec![2, 3, 1]),
            ("the comment", InteractorSortColumn::Comment, vec![3, 2, 1]),
        ];
        assert_table!(cases, |idx, (what, col, ascending)| {
            let mut view = InteractorView {
                sort_column: Some(col),
                sort_ascending: true,
                ..Default::default()
            };
            assert_eq!(shown(&hits, &session, &view), ascending, "case #{idx} ({what}): ascending");

            // the same header again turns it round, and nothing else about the view changes
            view.click_column(col);
            assert!(!view.sort_ascending, "case #{idx} ({what}): the same column flips the order");
            let mut reversed = ascending.clone();
            reversed.reverse();
            assert_eq!(shown(&hits, &session, &view), reversed, "case #{idx} ({what}): descending");

            // a different column sorts by that one, ascending again
            view.click_column(InteractorSortColumn::Index);
            assert_eq!(view.sort_column, Some(InteractorSortColumn::Index), "case #{idx} ({what})");
            assert!(view.sort_ascending, "case #{idx} ({what}): another column starts ascending");
        });
    }

    /// The label on a row is the custom data its payload was handed out under, found through
    /// the session by the identifier the relay reported. An interaction the session never
    /// handed out a payload for has no label rather than someone else's.
    #[test]
    fn a_label_is_resolved_through_the_session_that_handed_the_payload_out() {
        let (session, hits) = table_fixture();
        assert_eq!(label_of(Some(&session), &hits[0]), "beta");
        assert_eq!(label_of(Some(&session), &hits[1]), "gamma");
        assert_eq!(label_of(Some(&session), &hits[2]), "alpha");

        // an interaction for a payload this session never handed out
        let stranger = InteractorInteraction { id: 9, unique_id: "someoneelsescorrelation01".into(), ..Default::default() };
        assert_eq!(label_of(Some(&session), &stranger), "", "no label rather than another payload's");
        assert_eq!(label_of(None, &hits[0]), "", "and none at all without a session");
    }

    /// The filter bar is built from what came in: the known protocols in the order the bar
    /// offers them, then anything else a relay chose to send, alphabetically.
    #[test]
    fn the_protocols_offered_are_the_ones_that_came_in() {
        let kinds = ["http", "DNS", "ZZZ-CUSTOM", "SMB", "smtp", "LDAP", "DNS", "Anycast-Thing"];
        let hits: Vec<InteractorInteraction> = kinds
            .iter()
            .enumerate()
            .map(|(i, k)| InteractorInteraction { id: i + 1, interaction_type: normalize_protocol(k), ..Default::default() })
            .collect();
        assert_eq!(
            protocols(&hits),
            ["DNS", "HTTP", "SMTP", "LDAP", "SMB", "ANYCAST-THING", "ZZZ-CUSTOM"],
            "the known ones in the bar's own order, then whatever else came in"
        );
        assert_eq!(protocol_count(&hits, "DNS"), 2, "a protocol is counted once per interaction");
        assert_eq!(protocol_count(&hits, "ZZZ-CUSTOM"), 1);
        assert_eq!(protocol_count(&hits, "FTP"), 0, "and one that never came in counts none");
        assert!(protocols(&[]).is_empty(), "nothing collected offers nothing to filter by");
    }

    /// A protocol filter and the search box narrow the table together, and the search looks at
    /// everything a row shows.
    #[test]
    fn a_protocol_and_a_search_narrow_the_table_together_matrix() {
        let (session, hits) = table_fixture();
        let cases: [(&str, Option<&str>, &str, Vec<usize>); 8] = [
            ("nothing filtered", None, "", vec![1, 2, 3]),
            ("one protocol", Some("DNS"), "", vec![1]),
            ("a protocol a relay made up is filtered like any other", Some("LDAP"), "", vec![2]),
            ("a protocol nothing came in on", Some("SMB"), "", vec![]),
            ("searching the payload", None, "aaa", vec![2]),
            ("searching the label", None, "alpha", vec![3]),
            ("searching the address", None, "203.0.113.50", vec![3]),
            ("searching the comment", None, "zebra", vec![1]),
        ];
        assert_table!(cases, |idx, (what, protocol, search, want)| {
            let view = InteractorView {
                search: search.to_string(),
                protocol: protocol.map(normalize_protocol),
                ..InteractorView::default()
            };
            assert_eq!(shown(&hits, &session, &view), want, "case #{idx} ({what})");
            assert_eq!(view.is_filtering(), protocol.is_some() || !search.is_empty(), "case #{idx} ({what})");
        });

        // the two together narrow to what passes both, and to nothing when they disagree
        let both = InteractorView { search: "ccc".into(), protocol: Some("DNS".into()), ..InteractorView::default() };
        assert_eq!(shown(&hits, &session, &both), [1]);
        let disagree = InteractorView { search: "ccc".into(), protocol: Some("HTTP".into()), ..InteractorView::default() };
        assert!(shown(&hits, &session, &disagree).is_empty(), "a row has to pass both");
    }

    /// A filter whose protocol is no longer among the interactions is dropped: clearing the
    /// table, or removing the last interaction of a kind, must not leave the table filtered to
    /// a pill that is not there any more and so showing nothing at all.
    #[test]
    fn a_filter_for_a_protocol_that_is_gone_is_dropped() {
        let (_, hits) = table_fixture();
        let mut view = InteractorView { protocol: Some("DNS".into()), ..InteractorView::default() };
        view.reconcile(&hits);
        assert_eq!(view.protocol.as_deref(), Some("DNS"), "a protocol that is still here stays on");

        // the last DNS interaction goes
        let rest: Vec<InteractorInteraction> = hits.iter().filter(|h| h.interaction_type != "DNS").cloned().collect();
        view.reconcile(&rest);
        assert_eq!(view.protocol, None, "the pill it was on is gone, so the filter comes off");

        // and the table being cleared takes any filter with it
        let mut view = InteractorView { protocol: Some("HTTP".into()), ..InteractorView::default() };
        view.reconcile(&[]);
        assert_eq!(view.protocol, None);
    }

    /// Rows are addressed by an id that is never reused, and interactions read from a project
    /// saved before ids existed are given one on the way in.
    #[test]
    fn ids_are_handed_out_once_and_backfilled_for_an_older_project() {
        let (_, mut hits) = table_fixture();
        assert_eq!(next_interaction_id(&hits), 4, "one past the highest in use");
        assert_eq!(next_interaction_id(&[]), 1, "the first interaction is #1");

        // removing one never lets its id come round again
        hits.retain(|h| h.id != 3);
        assert_eq!(next_interaction_id(&hits), 3, "the highest still held is 2");

        // everything read back as 0: a project saved before interactions had ids
        let mut old: Vec<InteractorInteraction> = (0..3).map(|_| InteractorInteraction::default()).collect();
        renumber(&mut old);
        assert_eq!(old.iter().map(|h| h.id).collect::<Vec<_>>(), [1, 2, 3], "each is given one of its own");

        // ids that are already distinct are left exactly as they are
        let mut kept = vec![
            InteractorInteraction { id: 7, ..Default::default() },
            InteractorInteraction { id: 4, ..Default::default() },
        ];
        renumber(&mut kept);
        assert_eq!(kept.iter().map(|h| h.id).collect::<Vec<_>>(), [7, 4], "a project that already had them keeps them");
    }

    /// An interaction already taken in is recognised by what the relay said about it, not by
    /// the id this app gives it -- otherwise every poll would record the same ones again.
    #[test]
    fn the_same_interaction_polled_twice_is_recognised_whatever_id_it_was_given() {
        let (_, hits) = table_fixture();
        let same = InteractorInteraction { id: 0, ..hits[0].clone() };
        assert!(hits[0].is_same_event(&same), "the id is not part of what makes it the same event");
        assert!(same.is_same_event(&hits[0]), "whichever way round");

        let renumbered = InteractorInteraction { id: 999, ..hits[0].clone() };
        assert!(hits[0].is_same_event(&renumbered));

        // anything the relay actually said differently makes it another interaction
        let elsewhere = InteractorInteraction { client_ip: "203.0.113.1".into(), ..hits[0].clone() };
        assert!(!hits[0].is_same_event(&elsewhere), "a different address is a different event");
        assert!(!hits[0].is_same_event(&hits[1]));
    }

    /// Upstream `interactsh-server -token` compares the raw Authorization header without a
    /// `Bearer ` prefix: registration negotiates raw-token mode on HTTP 401, polls extra
    /// unencrypted interactions cleanly, and sends `POST /deregister` with the raw header.
    #[test]
    fn interactsh_raw_token_negotiation_extra_parsing_and_deregister() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let server = format!("127.0.0.1:{}", addr.port());
        let expected_token = "raw-interactsh-tok";
        let events: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let events_srv = Arc::clone(&events);

        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    continue;
                }
                let mut len = 0usize;
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            len = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("authorization") {
                            auth = v.trim().to_string();
                        }
                    }
                }
                let mut body = vec![0u8; len];
                let _ = reader.read_exact(&mut body);
                let target = first.split_whitespace().nth(1).unwrap_or("").to_string();
                events_srv.lock().unwrap().push((target.clone(), auth.clone()));

                let (status, resp_body) = if auth != expected_token {
                    ("401 Unauthorized", "unauthorized".to_string())
                } else if target.starts_with("/register") || target.starts_with("/deregister") {
                    ("200 OK", r#"{"message":"ok"}"#.to_string())
                } else {
                    let extra_item = serde_json::json!({
                        "protocol": "http",
                        "unique-id": "cid12345678901234567nonce00000001",
                        "full-id": "cid12345678901234567nonce00000001.oast.local",
                        "remote-address": "198.51.100.7",
                        "timestamp": "2026-12-03T00:00:00Z",
                        "raw-request": "GET /extra HTTP/1.1\r\nHost: oast.local\r\n\r\n"
                    })
                    .to_string();
                    (
                        "200 OK",
                        serde_json::json!({"data": [], "extra": [extra_item], "aes_key": ""}).to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let mut drain = [0u8; 16];
                let _ = stream.read(&mut drain);
            }
        });

        let mut session = OastSession::begin(&server);
        session.prepare().unwrap();
        register_negotiating(&mut session, expected_token, &opts()).expect("negotiates raw token");
        assert!(session.raw_auth, "raw_auth enabled after Bearer 401 retry");
        session.registered = true;

        let hits = poll_session(&session, expected_token, &opts()).expect("poll succeeds with raw auth");
        assert_eq!(hits.len(), 1, "extra interaction parsed even when data is empty");
        assert_eq!(hits[0].interaction_type, "HTTP");
        assert_eq!(hits[0].client_ip, "198.51.100.7");

        deregister(&session, expected_token, &opts()).expect("deregister succeeds");
        let log = events.lock().unwrap();
        assert_eq!(log.len(), 4);
        assert_eq!(log[0].1, format!("Bearer {expected_token}"));
        assert_eq!(log[1].1, expected_token);
        assert_eq!(log[2].1, expected_token);
        assert!(log[3].0.starts_with("/deregister") && log[3].1 == expected_token);
    }

    #[test]
    fn self_host_helpers_and_candidate_server_list() {
        assert_eq!(candidate_servers(" oast.pro , oast.live , "), vec!["oast.pro", "oast.live"]);
        let tok = generate_server_token();
        assert_eq!(tok.len(), 32);
        let (bin, docker) = self_host_commands("https://oast.corp.test/", &tok);
        assert_eq!(bin, format!("interactsh-server -domain oast.corp.test -token {tok}"));
        assert!(docker.contains("projectdiscovery/interactsh-server") && docker.contains(&tok));
    }

    #[test]
    fn relay_opts_respects_configured_verify_tls() {
        let mut o = opts();
        o.net.verify_tls = false;
        assert!(!relay_opts(&o).net.verify_tls, "relay_opts must allow self-signed LAN relays when verify_tls is false");

        o.net.verify_tls = true;
        assert!(relay_opts(&o).net.verify_tls, "relay_opts must keep verify_tls enabled when configured");
    }

    #[test]
    fn session_payloads_are_bounded_and_preserved_across_merge() {
        let mut old_session = OastSession::begin("relay.test");
        for i in 0..(MAX_SESSION_PAYLOADS + 10) {
            old_session.new_payload(&format!("label-{i}"), true);
        }
        assert_eq!(
            old_session.payloads.len(),
            MAX_SESSION_PAYLOADS,
            "payloads must be capped at MAX_SESSION_PAYLOADS"
        );
        assert_eq!(
            old_session.payloads.first().unwrap().custom_data,
            "label-10",
            "oldest payloads should be evicted first"
        );
        assert_eq!(
            old_session.payloads.last().unwrap().custom_data,
            format!("label-{}", MAX_SESSION_PAYLOADS + 9)
        );

        let mut new_session = OastSession::begin("relay.test");
        new_session.new_payload("fresh", true);
        new_session.merge_payloads(&old_session);
        assert_eq!(new_session.payloads.len(), MAX_SESSION_PAYLOADS);
        assert_eq!(new_session.payloads.last().unwrap().custom_data, "fresh");
        assert!(
            new_session.payloads.iter().any(|p| p.custom_data == "label-11"),
            "prior payload correlations should survive merge"
        );
    }
}
