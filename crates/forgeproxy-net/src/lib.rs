//! Wire protocols, TLS/CA, auth, upstream routing, HTTP/1.1, HTTP/2, WebSocket, connection
//! pooling, codecs, insertion points, API import, and OAST relay client for ForgeProxy.

pub(crate) use forgeproxy_core::{codec, highlights, paths, regex_cache};

pub mod api_import;
pub mod auth;
pub mod autodecode;
pub mod ca;
pub mod decoder_ops;
pub mod h2;
pub mod http;
pub mod insertion;
pub mod interactor;
pub mod jwt;
pub mod pool;
pub mod upstream;
pub mod websocket;
pub(crate) mod yaml;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
pub(crate) mod test_utils {
    pub use crate::test_support::*;
    pub use forgeproxy_core::assert_table;
}
