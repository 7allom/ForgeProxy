//! Highlight colour slot definitions shared between non-UI models and the theme palette.

/// The interface theme the whole app is painted in. Two readings of one design: the same
/// surface ladder, geometry and accent family, once on dark slate and once on cool daylight
/// grey. `DarkWorkstation` is the default.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    DarkWorkstation,
    /// The daylight reading. `classic98` is accepted when reading older settings files, which
    /// is what this slot used to hold.
    #[serde(alias = "classic98")]
    LightWorkstation,
}

impl ThemeMode {
    pub const ALL: [ThemeMode; 2] = [ThemeMode::DarkWorkstation, ThemeMode::LightWorkstation];

    /// The name shown in the Settings theme selector.
    pub fn label(&self) -> &'static str {
        match self {
            ThemeMode::DarkWorkstation => "Dark Workstation",
            ThemeMode::LightWorkstation => "Light Workstation",
        }
    }

    /// Whether this theme paints on dark surfaces.
    pub fn is_dark(&self) -> bool {
        matches!(self, ThemeMode::DarkWorkstation)
    }
}

/// Highlight colour names and RGB tuples (`ui.highlight.0..8`, shared across dark and light themes).
pub const HIGHLIGHT_DEFS: [(&str, (u8, u8, u8)); 9] = [
    ("Red", (0xFF, 0x64, 0x64)),
    ("Orange", (0xFF, 0xC8, 0x64)),
    ("Yellow", (0xFF, 0xFF, 0x64)),
    ("Green", (0x64, 0xFF, 0x64)),
    ("Cyan", (0x64, 0xFF, 0xFF)),
    ("Blue", (0x64, 0x64, 0xFF)),
    ("Pink", (0xFF, 0xC8, 0xC8)),
    ("Magenta", (0xFF, 0x64, 0xFF)),
    ("Gray", (0xB4, 0xB4, 0xB4)),
];

/// Number of available highlight colour slots.
pub const HIGHLIGHT_COUNT: usize = HIGHLIGHT_DEFS.len();

/// Display name for a highlight slot index, if in range.
pub fn highlight_name(index: usize) -> Option<&'static str> {
    HIGHLIGHT_DEFS.get(index).map(|(name, _)| *name)
}
