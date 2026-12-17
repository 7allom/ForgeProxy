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

const INFO_CVSS_VECTOR: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N";

/// Compute the FIRST.org CVSS v3.1 Base Score for a `CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...` vector.
pub fn cvss_v31_base_score(vector: &str) -> Option<f32> {
    let rest = vector.strip_prefix("CVSS:3.1/")?;
    let mut parts = rest.split('/');
    let av = match parts.next()? {
        "AV:N" => 0.85_f64,
        "AV:A" => 0.62,
        "AV:L" => 0.55,
        "AV:P" => 0.20,
        _ => return None,
    };
    let ac = match parts.next()? {
        "AC:L" => 0.77_f64,
        "AC:H" => 0.44,
        _ => return None,
    };
    let pr_seg = parts.next()?;
    let ui = match parts.next()? {
        "UI:N" => 0.85_f64,
        "UI:R" => 0.62,
        _ => return None,
    };
    let scope_changed = match parts.next()? {
        "S:U" => false,
        "S:C" => true,
        _ => return None,
    };
    let pr = match pr_seg {
        "PR:N" => 0.85_f64,
        "PR:L" => if scope_changed { 0.68 } else { 0.62 },
        "PR:H" => if scope_changed { 0.50 } else { 0.27 },
        _ => return None,
    };
    let metric = |seg: &str, prefix: &str| -> Option<f64> {
        match seg.strip_prefix(prefix)? {
            "N" => Some(0.0),
            "L" => Some(0.22),
            "H" => Some(0.56),
            _ => None,
        }
    };
    let c = metric(parts.next()?, "C:")?;
    let i = metric(parts.next()?, "I:")?;
    let a = metric(parts.next()?, "A:")?;
    if parts.next().is_some() {
        return None;
    }

    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    let int_input = (raw * 100_000.0).round() as i64;
    let rounded = if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.0
    };
    Some(rounded as f32)
}

fn by_severity(
    severity: Severity,
    low: (f32, &'static str),
    med: (f32, &'static str),
    high: (f32, &'static str),
    crit: (f32, &'static str),
) -> (f32, &'static str) {
    match severity {
        Severity::FalsePositive | Severity::Info => (0.0, INFO_CVSS_VECTOR),
        Severity::Low => low,
        Severity::Medium => med,
        Severity::High => high,
        Severity::Critical => crit,
    }
}

/// Map a CWE number (with `severity` as a fallback for unmapped or overridden findings) to CVSS 3.1,
/// OWASP Top 10 (2021), OWASP ASVS 4.0, and a root-cause remediation group.
pub fn standards(cwe: u32, severity: Severity) -> IssueStandards {
    if severity == Severity::FalsePositive {
        return IssueStandards {
            cvss_score: 0.0,
            cvss_vector: INFO_CVSS_VECTOR,
            owasp_top10: "N/A (False positive)",
            asvs: "N/A",
            root_cause: "Dismissed / False Positives",
        };
    }
    match cwe {
        89 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.3, "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N"),
                (5.5, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:N"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                (10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V5.3.4",
                root_cause: "Parameterized Queries & Data Layer Separation",
            }
        }
        78 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.3, "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N"),
                (5.5, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:L/A:N"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                (10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V5.3.8",
                root_cause: "Command & Interpreter Isolation",
            }
        }
        1336 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.3, "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V5.2.5",
                root_cause: "Template & Expression Sandboxing",
            }
        }
        79 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"),
                (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                (9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V5.3.3",
                root_cause: "Context-Aware Output Encoding",
            }
        }
        22 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A01:2021 Broken Access Control",
                asvs: "V12.3.1",
                root_cause: "File Path Canonicalization & Sandboxing",
            }
        }
        113 | 644 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"),
                (9.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V14.4.1",
                root_cause: "HTTP Header & Routing Validation",
            }
        }
        90 | 643 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"),
                (8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V5.3.7",
                root_cause: "Parameterized Queries & Data Layer Separation",
            }
        }
        918 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N"),
                (8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"),
                (10.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A10:2021 Server-Side Request Forgery",
                asvs: "V12.6.1",
                root_cause: "Outbound Request & Parser Hardening",
            }
        }
        611 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L"),
                (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V5.5.2",
                root_cause: "Outbound Request & Parser Hardening",
            }
        }
        601 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                (6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"),
                (9.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A01:2021 Broken Access Control",
                asvs: "V5.1.5",
                root_cause: "HTTP Header & Routing Validation",
            }
        }
        1321 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"),
                (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                (8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A08:2021 Software and Data Integrity Failures",
                asvs: "V5.1.3",
                root_cause: "Input Validation & Object Schema Enforcement",
            }
        }
        352 | 1385 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
                (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
                (9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A01:2021 Broken Access Control",
                asvs: "V4.2.2",
                root_cause: "Cross-Origin & Request Origin Verification",
            }
        }
        639 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"),
                (8.1, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A01:2021 Broken Access Control",
                asvs: "V4.1.3",
                root_cause: "Access Control & Authorization Enforcement",
            }
        }
        862 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A01:2021 Broken Access Control",
                asvs: "V4.2.1",
                root_cause: "Access Control & Authorization Enforcement",
            }
        }
        346 | 942 | 345 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
                (9.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V14.5.3",
                root_cause: "Cross-Origin & Request Origin Verification",
            }
        }
        384 | 614 | 1004 | 1275 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A07:2021 Identification and Authentication Failures",
                asvs: "V3.4.1",
                root_cause: "Cookie Security & Session Management",
            }
        }
        311 | 319 | 522 | 523 | 525 | 598 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.9, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                (7.4, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A02:2021 Cryptographic Failures",
                asvs: "V9.1.1",
                root_cause: "Transport Layer & Credential Protection",
            }
        }
        327 | 347 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A02:2021 Cryptographic Failures",
                asvs: "V3.5.3",
                root_cause: "Token & Cryptographic Verification",
            }
        }
        16 | 693 | 1021 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"),
                (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V14.4.3",
                root_cause: "HTTP Security Headers & Browser Hardening",
            }
        }
        353 | 829 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                (5.4, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
                (9.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A06:2021 Vulnerable and Outdated Components",
                asvs: "V14.2.3",
                root_cause: "Third-Party Scripts & Client-Side Dependencies",
            }
        }
        200 | 209 | 497 | 538 | 540 | 548 | 798 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                (9.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V14.3.3",
                root_cause: "Sensitive Data & Artifact Exposure",
            }
        }
        400 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"),
                (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
                (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
                (8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A04:2021 Insecure Design",
                asvs: "V13.1.5",
                root_cause: "API Resource & Rate Controls",
            }
        }
        20 => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (6.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                (8.2, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A03:2021 Injection",
                asvs: "V5.1.1",
                root_cause: "Context-Aware Output Encoding",
            }
        }
        _ => {
            let (cvss_score, cvss_vector) = by_severity(
                severity,
                (3.7, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                (7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            );
            IssueStandards {
                cvss_score,
                cvss_vector,
                owasp_top10: "A05:2021 Security Misconfiguration",
                asvs: "V1.1.1",
                root_cause: "General Application Hardening",
            }
        }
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

    #[test]
    fn cvss_v31_base_score_matches_first_org_vectors() {
        assert_eq!(cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
        assert_eq!(cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss_v31_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), None);
        assert_eq!(cvss_v31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"), None);
        assert_eq!(cvss_v31_base_score("CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H"), None);
        assert_eq!(cvss_v31_base_score("not-a-vector"), None);
    }

    #[test]
    fn all_checks_cvss_vectors_match_scores_and_are_monotonic_across_severities() {
        let severities = [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];
        for &(cwe, name, _) in ISSUE_DEFS {
            let mut prev = 0.0_f32;
            for sev in severities {
                let st = standards(cwe, sev);
                let computed = cvss_v31_base_score(st.cvss_vector)
                    .unwrap_or_else(|| panic!("{name} (CWE-{cwe}, {sev:?}) has invalid vector: {}", st.cvss_vector));
                assert!(
                    (computed - st.cvss_score).abs() < 1e-4,
                    "{name} (CWE-{cwe}, {sev:?}): vector {} evaluates to {computed}, but cvss_score is {}",
                    st.cvss_vector,
                    st.cvss_score
                );
                assert!(
                    st.cvss_score >= prev,
                    "{name} (CWE-{cwe}, {sev:?}): score {} decreased below previous {prev}",
                    st.cvss_score
                );
                prev = st.cvss_score;
            }
        }
        // Fallback / unmapped CWEs also remain consistent and monotonic
        for cwe in [findings::NO_CWE, 99_999] {
            let mut prev = 0.0_f32;
            for sev in severities {
                let st = standards(cwe, sev);
                let computed = cvss_v31_base_score(st.cvss_vector).expect("valid fallback vector");
                assert!((computed - st.cvss_score).abs() < 1e-4);
                assert!(st.cvss_score >= prev);
                prev = st.cvss_score;
            }
        }
        // Regression checks for high-severity JWT and upgraded passive/config findings
        assert!(standards(findings::JWT_SIG_NOT_VERIFIED.0, Severity::High).cvss_score >= 7.0);
        assert!(standards(findings::JWT_WEAK_SECRET.0, Severity::High).cvss_score >= 7.0);
        for def in [
            findings::SECRET_IN_RESPONSE,
            findings::EXPOSED_FILE,
            findings::TLS_COOKIE_NO_SECURE,
            findings::CSP_NOT_ENFORCED,
            findings::OUTDATED_LIBRARY,
        ] {
            assert!(
                standards(def.0, Severity::High).cvss_score >= 7.0,
                "{} upgraded to High should score >= 7.0",
                def.1
            );
        }
    }
}
