//! Pure shell-free argument tokenizer and external program definition model.

/// What the tool is given on its standard input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStdinMode {
    /// Nothing: the tool works from its arguments alone.
    #[default]
    None,
    /// The request exactly as it went out.
    RawRequest,
    /// The response exactly as it came back.
    RawResponse,
    /// One JSON object describing the exchange, for a script that would rather not parse HTTP.
    JsonEnvelope,
}

impl ToolStdinMode {
    pub const ALL: [ToolStdinMode; 4] = [
        ToolStdinMode::None,
        ToolStdinMode::RawRequest,
        ToolStdinMode::RawResponse,
        ToolStdinMode::JsonEnvelope,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ToolStdinMode::None => "Nothing",
            ToolStdinMode::RawRequest => "Raw request",
            ToolStdinMode::RawResponse => "Raw response",
            ToolStdinMode::JsonEnvelope => "JSON envelope",
        }
    }
}

/// How long a program is given before it is stopped, unless the entry says otherwise.
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// What a timeout may be set to. A second is the shortest worth offering; an hour is longer
/// than any single program on one message has business taking.
pub const TIMEOUT_RANGE: std::ops::RangeInclusive<u64> = 1..=3600;

/// The default for a flag that is on unless a settings file says otherwise. A field-level
/// `serde(default = ...)` needs a function to call, so this is one.
fn default_true() -> bool {
    true
}

/// A program the user has registered, as it appears in the Automation tab and on the
/// "Send to" menus.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ExternalTool {
    /// What the menu item says.
    pub name: String,
    /// The program to run. Looked up on the path, or an absolute path to a script.
    pub command: String,
    /// The arguments, as a template. Split on whitespace, with quoted runs kept together.
    pub args: String,
    pub stdin_mode: ToolStdinMode,
    /// How long it is given before it is stopped, in seconds.
    pub timeout_secs: u64,
    /// Read its standard output as a findings document and take what it reports into the
    /// issue store.
    pub import_findings: bool,
    /// Offer this program on the right-click menus. A helper only ever meant to run as a
    /// pipeline step can be kept off them without being unregistered. Settings files written
    /// before this existed have no such field, and every program in them was on the menus, so
    /// a missing one reads as on.
    #[serde(default = "default_true")]
    pub show_in_menu: bool,
    /// What this program is for, in the author's own words. Carried in a bundle so whoever
    /// receives one can see what they are being offered before they register it.
    #[serde(default)]
    pub description: String,
    /// Launch this program in the user's native system terminal instead of the embedded
    /// console (for interactive TUIs, prompts, or long-running sessions).
    #[serde(default)]
    pub interactive: bool,
}

impl Default for ExternalTool {
    fn default() -> Self {
        ExternalTool {
            name: String::new(),
            command: String::new(),
            args: String::new(),
            stdin_mode: ToolStdinMode::None,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            import_findings: false,
            show_in_menu: true,
            description: String::new(),
            interactive: false,
        }
    }
}

impl ExternalTool {
    /// Is this entry worth offering? A tool with no name or no program cannot be run, and an
    /// unfinished row in the registry should not appear on a menu.
    pub fn is_runnable(&self) -> bool {
        !self.name.trim().is_empty() && !self.command.trim().is_empty()
    }

    /// Is this entry offered on the right-click menus? It has to be runnable, and not one the
    /// user has kept off them.
    pub fn on_menus(&self) -> bool {
        self.is_runnable() && self.show_in_menu
    }

    /// The timeout in force. A settings file is hand-editable and can hold anything, so the
    /// figure is brought into range here as well as on load.
    pub fn timeout(&self) -> std::time::Duration {
        let secs = self
            .timeout_secs
            .clamp(*TIMEOUT_RANGE.start(), *TIMEOUT_RANGE.end());
        std::time::Duration::from_secs(secs)
    }

    /// The name to show for an entry, including one still being filled in.
    pub fn display_name(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() {
            "Unnamed program".to_string()
        } else {
            name.to_string()
        }
    }
}

/// Split an argument template into separate arguments.
///
/// Whitespace separates, and a run inside single or double quotes is kept together so a
/// template can pass an argument that has a space in it. Nothing else is interpreted: no
/// variables, no globbing, no command substitution, because nothing here is a shell.
pub fn tokenize(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    for ch in template.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                // an empty quoted run is still an argument
                started = true;
            }
            None if ch.is_whitespace() => {
                if started || !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            None => current.push(ch),
        }
    }
    if started || !current.is_empty() {
        out.push(current);
    }
    out
}
