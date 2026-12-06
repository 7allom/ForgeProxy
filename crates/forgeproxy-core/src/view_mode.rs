//! Message display mode enum shared between persisted models and UI viewers.

use serde::Deserialize;

/// How a read-only message is shown.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum MessageViewMode {
    #[default]
    Raw,
    Pretty,
    Hex,
    /// A GraphQL request as it reads: the document re-indented, the variables under it.
    GraphQl,
}

impl MessageViewMode {
    pub const ALL: [MessageViewMode; 4] = [
        MessageViewMode::Raw,
        MessageViewMode::Pretty,
        MessageViewMode::Hex,
        MessageViewMode::GraphQl,
    ];
    pub fn label(self) -> &'static str {
        match self {
            MessageViewMode::Raw => "Raw",
            MessageViewMode::Pretty => "Pretty",
            MessageViewMode::Hex => "Hex",
            MessageViewMode::GraphQl => "GraphQL",
        }
    }
}

/// A view mode from a settings or project file, falling back to the default rather than
/// failing the whole file when it names one this build does not have.
pub fn de_view_mode<'de, D: serde::Deserializer<'de>>(d: D) -> Result<MessageViewMode, D::Error> {
    Ok(MessageViewMode::deserialize(d).unwrap_or_default())
}
