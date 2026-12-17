//! Issue definitions: the issues ForgeProxy's scanner can actually report, each classified by
//! its CWE number (https://cwe.mitre.org). The listing is the scanner's own table, so a new
//! check shows up here as soon as it is added to `findings::ALL_CHECKS`.

use crate::findings::{self, IssueDef, Severity};

pub const ISSUE_DEFS: &[IssueDef] = findings::ALL_CHECKS;

/// The severity a finding of this kind is normally reported at, for undoing "false positive".
/// A finding the scanner did not raise (one a program reported, say) has no definition here and
/// goes back to informational.
pub fn typical_severity(cwe: u32, name: &str) -> Severity {
    ISSUE_DEFS
        .iter()
        .find(|d| d.0 == cwe && d.1 == name)
        .map_or(Severity::Info, |d| d.2)
}

/// The public MITRE page for a CWE number.
pub fn cwe_url(cwe: u32) -> Option<String> {
    (cwe != findings::NO_CWE).then(|| format!("https://cwe.mitre.org/data/definitions/{cwe}.html"))
}

/// Standards and risk metadata mapped from a finding's CWE and severity:
/// CVSS 3.1 base score/vector, OWASP Top 10 (2021), OWASP ASVS 4.0, and root-cause remediation group.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct IssueStandards {
    pub cvss_score: f32,
    pub cvss_vector: &'static str,
    pub owasp_top10: &'static str,
    pub asvs: &'static str,
    pub root_cause: &'static str,
}

/// Map a CWE number (with `severity` as a fallback for unmapped or overridden findings) to CVSS 3.1,
/// OWASP Top 10 (2021), OWASP ASVS 4.0, and a root-cause remediation group.
pub fn standards(cwe: u32, severity: Severity) -> IssueStandards {
    if severity == Severity::FalsePositive {
        return IssueStandards {
            cvss_score: 0.0,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            owasp_top10: "N/A (False positive)",
            asvs: "N/A",
            root_cause: "Dismissed / False Positives",
        };
    }
    match cwe {
        89 => IssueStandards {
            cvss_score: 9.8,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp_top10: "A03:2021 Injection",
            asvs: "V5.3.4",
            root_cause: "Parameterized Queries & Data Layer Separation",
        },
        78 => IssueStandards {
            cvss_score: 9.8,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            owasp_top10: "A03:2021 Injection",
            asvs: "V5.3.8",
            root_cause: "Command & Interpreter Isolation",
        },
        1336 => IssueStandards {
            cvss_score: 9.1,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            owasp_top10: "A03:2021 Injection",
            asvs: "V5.2.5",
            root_cause: "Template & Expression Sandboxing",
        },
        79 => IssueStandards {
            cvss_score: if severity == Severity::High { 6.1 } else { 4.3 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            owasp_top10: "A03:2021 Injection",
            asvs: "V5.3.3",
            root_cause: "Context-Aware Output Encoding",
        },
        22 => IssueStandards {
            cvss_score: 7.5,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            owasp_top10: "A01:2021 Broken Access Control",
            asvs: "V12.3.1",
            root_cause: "File Path Canonicalization & Sandboxing",
        },
        113 | 644 => IssueStandards {
            cvss_score: if severity == Severity::High { 7.4 } else { 5.4 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            owasp_top10: "A03:2021 Injection",
            asvs: "V14.4.1",
            root_cause: "HTTP Header & Routing Validation",
        },
        90 | 643 => IssueStandards {
            cvss_score: 8.6,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L",
            owasp_top10: "A03:2021 Injection",
            asvs: "V5.3.7",
            root_cause: "Parameterized Queries & Data Layer Separation",
        },
        918 => IssueStandards {
            cvss_score: 8.6,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
            owasp_top10: "A10:2021 Server-Side Request Forgery",
            asvs: "V12.6.1",
            root_cause: "Outbound Request & Parser Hardening",
        },
        611 => IssueStandards {
            cvss_score: 8.2,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
            owasp_top10: "A05:2021 Security Misconfiguration",
            asvs: "V5.5.2",
            root_cause: "Outbound Request & Parser Hardening",
        },
        601 => IssueStandards {
            cvss_score: 6.1,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            owasp_top10: "A01:2021 Broken Access Control",
            asvs: "V5.1.5",
            root_cause: "HTTP Header & Routing Validation",
        },
        1321 => IssueStandards {
            cvss_score: 6.5,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            owasp_top10: "A08:2021 Software and Data Integrity Failures",
            asvs: "V5.1.3",
            root_cause: "Input Validation & Object Schema Enforcement",
        },
        352 | 1385 => IssueStandards {
            cvss_score: 6.5,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
            owasp_top10: "A01:2021 Broken Access Control",
            asvs: "V4.2.2",
            root_cause: "Cross-Origin & Request Origin Verification",
        },
        639 => IssueStandards {
            cvss_score: if severity == Severity::High { 8.1 } else { 5.3 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            owasp_top10: "A01:2021 Broken Access Control",
            asvs: "V4.1.3",
            root_cause: "Access Control & Authorization Enforcement",
        },
        862 => IssueStandards {
            cvss_score: if severity == Severity::High { 8.2 } else { 5.3 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            owasp_top10: "A01:2021 Broken Access Control",
            asvs: "V4.2.1",
            root_cause: "Access Control & Authorization Enforcement",
        },
        346 | 942 | 345 => IssueStandards {
            cvss_score: if severity == Severity::High { 7.5 } else if severity == Severity::Medium { 5.3 } else { 3.1 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
            owasp_top10: "A05:2021 Security Misconfiguration",
            asvs: "V14.5.3",
            root_cause: "Cross-Origin & Request Origin Verification",
        },
        384 | 614 | 1004 | 1275 => IssueStandards {
            cvss_score: if severity == Severity::Medium { 5.3 } else if severity == Severity::Low { 3.7 } else { 0.0 },
            cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            owasp_top10: "A07:2021 Identification and Authentication Failures",
            asvs: "V3.4.1",
            root_cause: "Cookie Security & Session Management",
        },
        311 | 319 | 522 | 523 | 525 | 598 => IssueStandards {
            cvss_score: if severity == Severity::High { 7.4 } else if severity == Severity::Medium { 5.3 } else if severity == Severity::Low { 3.7 } else { 0.0 },
            cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            owasp_top10: "A02:2021 Cryptographic Failures",
            asvs: "V9.1.1",
            root_cause: "Transport Layer & Credential Protection",
        },
        327 | 347 => IssueStandards {
            cvss_score: if severity == Severity::Medium { 6.5 } else { 3.7 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            owasp_top10: "A02:2021 Cryptographic Failures",
            asvs: "V3.5.3",
            root_cause: "Token & Cryptographic Verification",
        },
        16 | 693 | 1021 => IssueStandards {
            cvss_score: if severity == Severity::Medium { 5.3 } else if severity == Severity::Low { 3.7 } else { 0.0 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            owasp_top10: "A05:2021 Security Misconfiguration",
            asvs: "V14.4.3",
            root_cause: "HTTP Security Headers & Browser Hardening",
        },
        353 | 829 => IssueStandards {
            cvss_score: if severity == Severity::Medium { 5.4 } else { 3.7 },
            cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
            owasp_top10: "A06:2021 Vulnerable and Outdated Components",
            asvs: "V14.2.3",
            root_cause: "Third-Party Scripts & Client-Side Dependencies",
        },
        200 | 209 | 497 | 538 | 540 | 548 | 798 => IssueStandards {
            cvss_score: if severity == Severity::Medium { 6.5 } else if severity == Severity::Low { 3.7 } else { 0.0 },
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            owasp_top10: "A05:2021 Security Misconfiguration",
            asvs: "V14.3.3",
            root_cause: "Sensitive Data & Artifact Exposure",
        },
        400 => IssueStandards {
            cvss_score: 5.3,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            owasp_top10: "A04:2021 Insecure Design",
            asvs: "V13.1.5",
            root_cause: "API Resource & Rate Controls",
        },
        20 => IssueStandards {
            cvss_score: 0.0,
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            owasp_top10: "A03:2021 Injection",
            asvs: "V5.1.1",
            root_cause: "Context-Aware Output Encoding",
        },
        _ => match severity {
            Severity::Critical => IssueStandards {
                cvss_score: 9.8,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V1.1.1",
                root_cause: "General Application Hardening",
            },
            Severity::High => IssueStandards {
                cvss_score: 7.5,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V1.1.1",
                root_cause: "General Application Hardening",
            },
            Severity::Medium => IssueStandards {
                cvss_score: 5.3,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V1.1.1",
                root_cause: "General Application Hardening",
            },
            Severity::Low => IssueStandards {
                cvss_score: 3.7,
                cvss_vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V1.1.1",
                root_cause: "General Application Hardening",
            },
            Severity::Info | Severity::FalsePositive => IssueStandards {
                cvss_score: 0.0,
                cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V1.1.1",
                root_cause: "General Application Hardening",
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assert_table;

    #[test]
    fn issue_catalogue_integrity_matrix() {
        assert!(!ISSUE_DEFS.is_empty());
        assert_table!(ISSUE_DEFS, |(cwe, name, severity)| {
            assert!(*cwe != findings::NO_CWE && *cwe < 0x1_0000, "issue '{name}' must carry a real CWE number, not {cwe}");
            assert!(!name.trim().is_empty(), "CWE-{cwe} issue must have a name");
            assert_ne!(*severity, Severity::FalsePositive, "'{name}' cannot be a false positive by default");
        });
        // a CWE may be shared, but (CWE, name) is how findings are keyed, so it must be unique
        let mut seen = std::collections::HashSet::new();
        for (cwe, name, _) in ISSUE_DEFS {
            assert!(seen.insert((cwe, name)), "CWE-{cwe} '{name}' is listed twice");
        }
    }

    #[test]
    fn every_old_type_index_maps_to_its_cwe() {
        assert_table!(
            [
                (0x0010_0200, findings::SQL_INJECTION),
                (0x0050_0600, findings::COOKIE_NO_HTTPONLY),
                (0x0100_0300, findings::HSTS_NOT_ENFORCED),
                (0x0010_0300, findings::BLIND_SSRF),
                (0x0010_0120, findings::OOB_COMMAND_INJECTION),
            ],
            |(old, def)| {
                assert_eq!(findings::cwe_from_legacy(old), def.0, "{old:#x} should become CWE-{}", def.0);
            }
        );
        assert_eq!(findings::cwe_from_legacy(0x0080_0000), findings::NO_CWE, "the old imported default has no CWE");
        assert_eq!(findings::cwe_from_legacy(79), 79, "a CWE number is kept as it is");
    }

    #[test]
    fn a_finding_saved_with_an_old_type_index_loads_with_its_cwe() {
        let old = r#"{"type_index":5244416,"name":"Cookie without HttpOnly flag set","severity":"Low",
                      "confidence":"Firm","host":"shop.test","path":"/","detail":""}"#;
        let f: findings::Finding = serde_json::from_str(old).expect("an old finding still loads");
        assert_eq!(f.cwe, 1004);
        let saved = serde_json::to_string(&f).expect("it saves");
        assert!(saved.contains("\"cwe\":1004") && !saved.contains("type_index"), "{saved}");
    }

    #[test]
    fn undoing_a_false_positive_restores_the_checks_own_severity() {
        assert_eq!(typical_severity(findings::TLS_COOKIE_NO_SECURE.0, findings::TLS_COOKIE_NO_SECURE.1), Severity::Medium);
        assert_eq!(typical_severity(findings::CLEARTEXT_PASSWORD.0, findings::CLEARTEXT_PASSWORD.1), Severity::High);
        // one CWE shared by several checks: each keeps its own severity, told apart by name
        assert_eq!(typical_severity(200, findings::EMAIL_DISCLOSED.1), Severity::Info);
        assert_eq!(typical_severity(200, findings::VERSION_BANNER.1), Severity::Info);
        assert_eq!(typical_severity(findings::NO_CWE, "Something a program reported"), Severity::Info);
    }

    #[test]
    fn every_scanner_check_maps_to_cvss_owasp_asvs_and_root_cause() {
        for &(cwe, name, sev) in ISSUE_DEFS {
            let st = standards(cwe, sev);
            assert!(st.cvss_vector.starts_with("CVSS:3.1/"), "{name}: {}", st.cvss_vector);
            assert!(st.owasp_top10.starts_with('A'), "{name}: {}", st.owasp_top10);
            assert!(st.asvs.starts_with('V'), "{name}: {}", st.asvs);
            assert!(!st.root_cause.is_empty(), "{name} has a root cause group");
        }
        assert_eq!(standards(89, Severity::FalsePositive).cvss_score, 0.0);
    }
}
