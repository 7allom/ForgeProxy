//! GraphQL endpoint checks: whether the schema can be read by introspection, and whether the
//! endpoint runs a batch of queries in one request (which removes a natural rate limit). Both
//! only run when the target looks like a GraphQL endpoint, so no other endpoint is POSTed to.

use crate::checks::active::Sender;
use crate::insertion::PreparedRequest;
use crate::scan::{Confidence, Finding, GRAPHQL_BATCHING, GRAPHQL_INTROSPECTION};

/// A JSON POST to the endpoint with the given body.
fn post_json(url: &str, body: String, send: &mut Sender) -> crate::http::SendResult {
    send(
        &PreparedRequest {
            method: "POST".into(),
            url: url.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        },
        true,
    )
}

/// Whether a URL looks like a GraphQL endpoint: "graphql" anywhere in its path, or a path
/// segment named `gql`. Anything else is left alone, so no other endpoint is POSTed to.
fn looks_like_graphql(url: &str) -> bool {
    let path = crate::http::split_url(url).1.to_ascii_lowercase();
    let path = path.split(['?', '#']).next().unwrap_or("");
    path.contains("graphql") || path.split('/').any(|seg| seg == "gql")
}

/// The schema's type list from an introspection answer, when the answer really carries one:
/// `data.__schema.types` as a non-empty array. An error that merely names `__schema` (the
/// message many servers send when introspection is turned off) does not count.
fn introspected_types(body: &str) -> usize {
    serde_json::from_str::<serde_json::Value>(body.trim())
        .ok()
        .and_then(|v| v.pointer("/data/__schema/types").and_then(|t| t.as_array()).map(Vec::len))
        .unwrap_or(0)
}

/// How many operations of a batch answer actually ran: elements of a JSON array that carry
/// `data.__typename`. An array of errors that quote the field name is not a batch that ran.
fn batch_results(body: &str) -> usize {
    match serde_json::from_str::<serde_json::Value>(body.trim()) {
        Ok(serde_json::Value::Array(items)) => {
            items.iter().filter(|i| i.pointer("/data/__typename").is_some_and(|t| t.is_string())).count()
        }
        _ => 0,
    }
}

/// When `start` looks like a GraphQL endpoint, test introspection and query batching.
pub fn graphql(start: &str, send: &mut Sender) -> Vec<Finding> {
    if !looks_like_graphql(start) {
        return Vec::new();
    }
    let (host, path) = crate::http::split_url(start);
    let mut out = Vec::new();

    // Introspection: the standard schema query. If the schema types come back, it is open.
    let introspection = r#"{"query":"{__schema{types{name}}}"}"#.to_string();
    let r = post_json(start, introspection, send);
    let types = introspected_types(&r.body);
    if types > 0 {
        let mut f = Finding::new(
            GRAPHQL_INTROSPECTION,
            Confidence::Firm,
            &host,
            &path,
            &format!(
                "The GraphQL endpoint answered an introspection query with its schema ({types} types). \
                 Introspection hands an attacker the full type system; disable it in production unless \
                 it is needed."
            ),
        );
        f.point = "GraphQL introspection".to_string();
        out.push(f);
    }

    // Batching: a JSON array of two queries. If both run, a single request can be amplified.
    let batch = r#"[{"query":"{__typename}"},{"query":"{__typename}"}]"#.to_string();
    let r = post_json(start, batch, send);
    if batch_results(&r.body) >= 2 {
        let mut f = Finding::new(
            GRAPHQL_BATCHING,
            Confidence::Tentative,
            &host,
            &path,
            "The GraphQL endpoint ran a batch of queries sent in one request. Unbounded batching (and \
             query aliasing) lets one request do the work of many, which can be used to brute-force or \
             to exhaust resources. Cap the batch size and query cost.",
        );
        f.point = "GraphQL batching".to_string();
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disabled_introspection_error_is_not_an_open_schema() {
        let disabled = r#"{"errors":[{"message":"GraphQL introspection is not allowed, but the query contained __schema or __type"}]}"#;
        assert_eq!(introspected_types(disabled), 0);
        assert_eq!(introspected_types(r#"{"data":{"__schema":{"types":[{"name":"Query"}]}}}"#), 1);
    }

    #[test]
    fn an_array_of_errors_is_not_a_batch_that_ran() {
        let errors = r#"[{"errors":[{"message":"Cannot query field __typename"}]},{"errors":[{"message":"__typename"}]}]"#;
        assert_eq!(batch_results(errors), 0);
        assert_eq!(batch_results(r#"[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]"#), 2);
    }

    #[test]
    fn graphql_endpoints_are_recognised_by_path() {
        assert!(looks_like_graphql("https://a.test/graphql"));
        assert!(looks_like_graphql("https://a.test/api/gql"));
        assert!(!looks_like_graphql("https://a.test/api/users?q=graphql"));
    }
}
