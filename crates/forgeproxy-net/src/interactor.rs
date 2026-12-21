//! Out-of-band Application Security Testing (OAST) payload generator and polling client.
//! Generates unique tracking tokens using prefix hashing and keystream masking
//! to correlate external callbacks to active testing sessions.

const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
pub const PREFIX_LEN: usize = 8; // the length of the identifier earlier versions put in front
pub const CUSTOM_DATA_MAX: usize = 16;

fn idx(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u8)
}

fn check_char(a: u8, b: u8) -> u8 {
    ALPHABET[(idx(a).unwrap_or(0) as usize * 7 + idx(b).unwrap_or(0) as usize) % 36]
}

fn keystream(prefix: &[u8], i: usize) -> u8 {
    let p = prefix[i % prefix.len()];
    (idx(p).unwrap_or(0) as usize * 11 + i * 5) as u8 % 36
}

/// Read (counter, custom data) back from a payload's id, for the payloads earlier versions
/// handed out: they carried their label inside the identifier, where this reads it from, and
/// a project made then still holds them. A payload from a registered session carries no such
/// label -- the session remembers it instead -- and does not decode.
pub fn decode(payload: &str) -> Option<(u64, String)> {
    let id = payload.split('.').find(|part| part.len() > PREFIX_LEN + 1 && part.bytes().all(|b| idx(b).is_some()))?;
    let b = id.as_bytes();
    let prefix = &b[..PREFIX_LEN];
    if b[PREFIX_LEN] != check_char(prefix[0], prefix[1]) {
        return None;
    }
    let plain: String = b[PREFIX_LEN + 1..]
        .iter()
        .enumerate()
        .map(|(i, &c)| idx(c).map(|v| ALPHABET[(v as usize + 36 - keystream(prefix, i) as usize) % 36] as char))
        .collect::<Option<String>>()?;
    let (n, custom) = plain.split_once('y')?;
    Some((n.parse().ok()?, custom.to_string()))
}

/// Extract the bare payload identifier from a Interactor payload (stripping server domain/IP).
pub fn payload_id(payload: &str) -> &str {
    let trimmed = payload.trim();
    trimmed
        .split('.')
        .find(|part| part.len() > PREFIX_LEN + 1 && part.bytes().all(|b| idx(b).is_some()))
        .unwrap_or_else(|| trimmed.split('.').next().unwrap_or(trimmed))
}

/// Read a field a relay may send as an explicit JSON `null` where it could have left the
/// field out instead. `#[serde(default)]` alone covers only a field that is absent: a `null`
/// in its place is a type error that aborts the whole answer, so an empty sequence sent as
/// `null` would otherwise lose every interaction that came alongside it.
fn null_to_default<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(de)?.unwrap_or_default())
}

/// One out-of-band interaction returned by a relay polling endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InteractorInteraction {
    /// The number this interaction is addressed by for as long as it is kept: row selection,
    /// sorting, filtering and the arrow keys all name an interaction by this, so none of them
    /// can come to mean a different one when the table is re-sorted or narrowed. Assigned when
    /// the interaction is taken in; an interaction read from a project saved before ids
    /// existed reads back as 0 and is given one by [`renumber`].
    ///
    /// Written to a project under a name of its own: a relay's `id` is the payload an
    /// interaction fired on, which is what `payload` below reads, not this.
    #[serde(default, rename = "row_id", deserialize_with = "null_to_default")]
    pub id: usize,
    /// Interaction protocol/type ("DNS", "HTTP", "HTTPS", "SMTP").
    #[serde(default, deserialize_with = "null_to_default", alias = "type", alias = "protocol", alias = "interactionType")]
    pub interaction_type: String,
    /// Client IP address that initiated the interaction.
    #[serde(
        default,
        deserialize_with = "null_to_default",
        alias = "client",
        alias = "remote-address",
        alias = "remote_address",
        alias = "source_ip",
        alias = "clientIp",
        alias = "ip"
    )]
    pub client_ip: String,
    /// Interaction timestamp (ISO-8601 / RFC-3339 or server time string).
    #[serde(default, deserialize_with = "null_to_default", alias = "time", alias = "time_stamp", alias = "timeStamp")]
    pub timestamp: String,
    /// Protocol-specific details, as one line for the table: the query type of a lookup, or
    /// the first line of a request. Worked out from the fields below when the server does not
    /// send one of its own.
    #[serde(default, deserialize_with = "null_to_default", alias = "details", alias = "protocolDetails", alias = "query")]
    pub protocol_details: String,
    /// Comment or decoded custom data annotation.
    #[serde(default, deserialize_with = "null_to_default", alias = "custom_data", alias = "customData", alias = "note")]
    pub comment: String,
    /// The payload that was triggered: the whole hostname when the server reports one, and
    /// the identifier alone otherwise. `unique_id` below is the session part of it, which is
    /// what a payload handed out here is matched back by.
    #[serde(default, deserialize_with = "null_to_default", alias = "id", alias = "interaction_id", alias = "interactionId", alias = "full-id", alias = "full_id")]
    pub payload: String,
    /// What a lookup asked for: "A", "AAAA", "TXT". Empty for an interaction that was not one.
    #[serde(default, deserialize_with = "null_to_default", alias = "q-type", alias = "q_type", alias = "queryType")]
    pub query_type: String,
    /// The request as it arrived, whole: the lookup, the HTTP request, the conversation.
    #[serde(default, deserialize_with = "null_to_default", alias = "raw-request", alias = "raw_request", alias = "rawRequest")]
    pub raw_request: String,
    /// What the relay answered it with.
    #[serde(default, deserialize_with = "null_to_default", alias = "raw-response", alias = "raw_response", alias = "rawResponse")]
    pub raw_response: String,
    /// The identifier the relay reported the interaction under, which is the correlation id
    /// and the payload's nonce together.
    #[serde(default, deserialize_with = "null_to_default", alias = "unique-id", alias = "unique_id", alias = "uniqueId")]
    pub unique_id: String,
}

impl InteractorInteraction {
    /// The one line the table shows about what happened: what a lookup asked for, or the
    /// first line of the request that came in.
    pub fn summary(&self) -> String {
        if !self.protocol_details.trim().is_empty() {
            return self.protocol_details.trim().to_string();
        }
        if !self.query_type.trim().is_empty() {
            return format!("{} lookup", self.query_type.trim());
        }
        self.raw_request.lines().next().unwrap_or("").trim().to_string()
    }

    /// Is there a message to show in the inspector below the table?
    pub fn has_message(&self) -> bool {
        !self.raw_request.trim().is_empty() || !self.raw_response.trim().is_empty()
    }

    /// Is this the same interaction a relay has already reported? Everything it said is
    /// compared, leaving out the id this app assigns on ingestion -- a freshly polled
    /// interaction has not been given one yet, so comparing that too would let every poll
    /// record the same interactions again.
    pub fn is_same_event(&self, other: &Self) -> bool {
        let (mut a, mut b) = (self.clone(), other.clone());
        a.id = 0;
        b.id = 0;
        a == b
    }
}

/// The protocols a relay is known to report, in the order the filter bar offers them. A relay
/// is free to send anything at all, so this is an ordering and a colour key, never a limit:
/// [`protocols`] lists whatever actually came in, and an unknown protocol sorts after these.
pub const KNOWN_PROTOCOLS: [&str; 9] = ["DNS", "HTTP", "HTTPS", "SMTP", "SMTPS", "LDAP", "FTP", "FTPS", "SMB"];

/// A protocol as the table and the filter bar spell it: trimmed and upper case, so the one
/// pill stands for a relay that says "dns" and a relay that says "DNS". Empty stays empty.
pub fn normalize_protocol(raw: &str) -> String {
    raw.trim().to_ascii_uppercase()
}

/// The id to give the next interaction, one past the highest in use. Ids are never reused, so
/// a selection cannot come to mean a different interaction after a removal.
pub fn next_interaction_id(hits: &[InteractorInteraction]) -> usize {
    hits.iter().map(|h| h.id).max().unwrap_or(0) + 1
}

/// Give every interaction an id of its own, for interactions read from a project saved before
/// they had one (they all read back as 0). Interactions that already have distinct ids are
/// left as they are.
pub fn renumber(hits: &mut [InteractorInteraction]) {
    let mut seen = std::collections::HashSet::new();
    if hits.iter().all(|h| h.id != 0 && seen.insert(h.id)) {
        return;
    }
    for (i, h) in hits.iter_mut().enumerate() {
        h.id = i + 1;
    }
}

/// The distinct protocols among these interactions, the known ones in the order
/// [`KNOWN_PROTOCOLS`] gives and anything else after them in alphabetical order. This is what
/// the filter bar is built from, so a relay reporting something new gets a pill of its own
/// without a line of code changing.
pub fn protocols(hits: &[InteractorInteraction]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for hit in hits {
        let name = normalize_protocol(&hit.interaction_type);
        if !name.is_empty() && !found.contains(&name) {
            found.push(name);
        }
    }
    let rank = |name: &str| KNOWN_PROTOCOLS.iter().position(|k| *k == name).unwrap_or(KNOWN_PROTOCOLS.len());
    found.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.cmp(b)));
    found
}

/// How many of these interactions are of this protocol.
pub fn protocol_count(hits: &[InteractorInteraction], protocol: &str) -> usize {
    hits.iter().filter(|h| normalize_protocol(&h.interaction_type) == protocol).count()
}

/// The label the payload behind this interaction was handed out under, or empty when the
/// session never handed out a payload matching it -- an interaction collected by an earlier
/// session, or one for a payload generated without a label.
pub fn label_of(session: Option<&OastSession>, hit: &InteractorInteraction) -> String {
    session
        .and_then(|s| s.label_for(&hit.unique_id))
        .map(|p| p.custom_data.clone())
        .unwrap_or_default()
}

/// Which column the interactions table is sorted by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InteractorSortColumn {
    Index,
    Time,
    Type,
    Payload,
    Label,
    SourceIp,
    Comment,
}

/// What the interactions table shows: the protocol pill that is on, the search box, and the
/// column it is sorted by.
#[derive(Clone, Debug, PartialEq)]
pub struct InteractorView {
    /// Matched against an interaction's payload, label, address and comment, ignoring case.
    pub search: String,
    /// The one protocol being shown, or `None` for all of them.
    pub protocol: Option<String>,
    pub sort_column: Option<InteractorSortColumn>,
    pub sort_ascending: bool,
}

impl Default for InteractorView {
    fn default() -> Self {
        Self {
            search: String::new(),
            protocol: None,
            // the order interactions arrived in, which is what an untouched table shows
            sort_column: Some(InteractorSortColumn::Index),
            sort_ascending: true,
        }
    }
}

impl InteractorView {
    /// Click on a column header: the same column flips the order, another one sorts by it
    /// ascending. The same rule the traffic tables follow.
    pub fn click_column(&mut self, col: InteractorSortColumn) {
        if self.sort_column == Some(col) {
            self.sort_ascending = !self.sort_ascending;
        } else {
            self.sort_column = Some(col);
            self.sort_ascending = true;
        }
    }

    /// Is any filter narrowing what is shown?
    pub fn is_filtering(&self) -> bool {
        !self.search.trim().is_empty() || self.protocol.is_some()
    }

    /// Does this interaction pass the filters?
    pub fn matches(&self, session: Option<&OastSession>, hit: &InteractorInteraction) -> bool {
        if let Some(want) = &self.protocol {
            if normalize_protocol(&hit.interaction_type) != *want {
                return false;
            }
        }
        let q = self.search.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        let label = label_of(session, hit);
        format!("{} {} {} {} {}", hit.payload, label, hit.client_ip, hit.comment, hit.unique_id).to_lowercase().contains(&q)
    }

    /// Drop a protocol filter whose protocol is no longer among the interactions, so that
    /// clearing the table (or removing the last interaction of a kind) cannot leave the table
    /// filtered to a pill that is not on screen any more and so showing nothing at all.
    pub fn reconcile(&mut self, hits: &[InteractorInteraction]) {
        if let Some(want) = &self.protocol {
            if !hits.iter().any(|h| normalize_protocol(&h.interaction_type) == *want) {
                self.protocol = None;
            }
        }
    }
}

/// The rows the table shows, as indices into `hits`: the ones that pass the filters, in the
/// order the sort asks for.
///
/// Every row the table draws comes from here, and a row stands for `hits[index]` however the
/// table is sorted or filtered -- which is what keeps a click on a row, the arrow keys and the
/// detail pane under it all pointing at the same interaction.
pub fn rows(hits: &[InteractorInteraction], session: Option<&OastSession>, view: &InteractorView) -> Vec<usize> {
    let mut rows: Vec<usize> = hits.iter().enumerate().filter(|(_, h)| view.matches(session, h)).map(|(i, _)| i).collect();
    if let Some(col) = view.sort_column {
        sort_rows(hits, session, &mut rows, col, view.sort_ascending);
    }
    rows
}

/// Sort row indices by `col`, falling back to the order the interactions arrived in so that
/// equal values keep a fixed order whichever way the column is sorted.
fn sort_rows(hits: &[InteractorInteraction], session: Option<&OastSession>, rows: &mut [usize], col: InteractorSortColumn, ascending: bool) {
    let text = |a: &str, b: &str| a.to_lowercase().cmp(&b.to_lowercase());
    rows.sort_by(|&x, &y| {
        let (a, b) = (&hits[x], &hits[y]);
        let primary = match col {
            InteractorSortColumn::Index => a.id.cmp(&b.id),
            InteractorSortColumn::Time => text(&a.timestamp, &b.timestamp),
            InteractorSortColumn::Type => text(&a.interaction_type, &b.interaction_type),
            InteractorSortColumn::Payload => text(&a.payload, &b.payload),
            InteractorSortColumn::Label => text(&label_of(session, a), &label_of(session, b)),
            InteractorSortColumn::SourceIp => text(&a.client_ip, &b.client_ip),
            InteractorSortColumn::Comment => text(&a.comment, &b.comment),
        };
        let primary = if ascending { primary } else { primary.reverse() };
        primary.then(x.cmp(&y))
    });
}

/// Envelope returned by a relay JSON polling endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InteractorPollResponse {
    #[serde(default, deserialize_with = "null_to_default", alias = "responses", alias = "data", alias = "events")]
    pub interactions: Vec<InteractorInteraction>,
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
enum PollWireFormat {
    Envelope(InteractorPollResponse),
    List(Vec<InteractorInteraction>),
    Single(InteractorInteraction),
}

/// Build the generic OAST polling URL `https://{server}/poll?id={id}` (or a custom path when
/// specified). A relay given without a scheme is polled over HTTPS, like the encrypted sessions,
/// unless it is on this machine.
pub fn poll_url(server: &str, id: &str) -> String {
    let srv = server.trim().trim_end_matches('/');
    let low = srv.to_ascii_lowercase();
    let base = if low.starts_with("http://") || low.starts_with("https://") {
        srv.to_string()
    } else {
        format!("{}://{srv}", server_scheme(srv))
    };
    let enc_id = crate::codec::url_encode(id, false);
    let after_scheme = base.split_once("://").map(|(_, rest)| rest).unwrap_or(&base);
    if after_scheme.contains('/') {
        let sep = if base.contains('?') { '&' } else { '?' };
        format!("{base}{sep}id={enc_id}")
    } else {
        format!("{base}/poll?id={enc_id}")
    }
}

/// Parse a JSON poll response body into normalized [`InteractorInteraction`] records.
pub fn parse_poll_response(body: &str, default_payload: &str) -> Result<Vec<InteractorInteraction>, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let wire: PollWireFormat =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid Interactor poll JSON: {e}"))?;
    let raw_list = match wire {
        PollWireFormat::Envelope(env) => env.interactions,
        PollWireFormat::List(list) => list,
        PollWireFormat::Single(item) => {
            if item.interaction_type.is_empty() && item.client_ip.is_empty() && item.timestamp.is_empty() {
                Vec::new()
            } else {
                vec![item]
            }
        }
    };
    Ok(raw_list
        .into_iter()
        .map(|mut hit| {
            if hit.interaction_type.trim().is_empty() {
                hit.interaction_type = "DNS".into();
            } else {
                hit.interaction_type = hit.interaction_type.trim().to_ascii_uppercase();
            }
            // a server that reports only the session part of the payload still names the
            // payload that was triggered, as far as it knows one
            if hit.payload.trim().is_empty() && !hit.unique_id.trim().is_empty() {
                hit.payload = hit.unique_id.clone();
            }
            if hit.payload.trim().is_empty() {
                hit.payload = default_payload.to_string();
            }
            if hit.protocol_details.trim().is_empty() {
                hit.protocol_details = hit.summary();
            }
            if hit.comment.trim().is_empty() {
                let custom = decode(&hit.payload)
                    .or_else(|| decode(default_payload))
                    .map(|(_, c)| c)
                    .filter(|c| !c.is_empty());
                hit.comment = match (hit.protocol_details.trim().is_empty(), custom) {
                    (false, Some(c)) => format!("{} (Custom data: {c})", hit.protocol_details.trim()),
                    (false, None) => hit.protocol_details.trim().to_string(),
                    (true, Some(c)) => format!("Custom data: {c}"),
                    (true, None) => String::new(),
                };
            }
            hit
        })
        .collect())
}

/// Build transport options for Interactor relay traffic, respecting the configured
/// TLS verification setting so self-signed internal/LAN relays work when opted out.
fn relay_opts(opts: &crate::http::SendOptions) -> crate::http::SendOptions {
    opts.clone()
}

/// Poll the Interactor server for a single payload using `ureq`.
pub fn poll_payload(
    agent: &ureq::Agent,
    server: &str,
    payload: &str,
) -> Result<Vec<InteractorInteraction>, String> {
    let id = payload_id(payload);
    let url = poll_url(server, id);
    #[allow(clippy::result_large_err)]
    let resp = match crate::http::call_ureq(|| agent.get(&url).set("Accept", "application/json").call()) {
        Ok(r) => r,
        Err(note) => return Err(format!("Could not read Interactor response from {server}: {note}")),
    };
    match resp {
        Ok(r) => {
            let raw = crate::http::read_body(move || r.into_reader(), crate::http::MAX_BODY).map_err(|e| match e {
                crate::http::BodyError::Lost(note) => format!("Could not read Interactor response from {server}: {note}"),
                crate::http::BodyError::Partial(_) => format!("Could not read Interactor response from {server}: it ended early"),
            })?;
            let text = String::from_utf8_lossy(&raw);
            parse_poll_response(&text, payload)
        }
        Err(ureq::Error::Status(code, r)) => Err(format!(
            "Interactor server {server} returned HTTP {code} {}",
            r.status_text()
        )),
        Err(ureq::Error::Transport(e)) => {
            Err(format!("Interactor server {server} is unreachable: {e}"))
        }
    }
}

/// Poll the Interactor server for all generated payloads (or a server probe if no payloads exist yet).
pub fn poll_all(
    server: &str,
    payloads: &[String],
    opts: &crate::http::SendOptions,
) -> Result<Vec<InteractorInteraction>, String> {
    let srv = server.trim();
    if srv.is_empty() {
        return Err("No Interactor server set.".into());
    }
    let agent = crate::http::agent_for_url(false, &relay_opts(opts), &relay_url(srv, "/"))?;
    if payloads.is_empty() {
        return poll_payload(&agent, srv, "");
    }
    let mut out = Vec::new();
    for payload in payloads {
        let mut hits = poll_payload(&agent, srv, payload)?;
        out.append(&mut hits);
    }
    Ok(out)
}


// ---- The encrypted relay protocol ---------------------------------------
//
// A public relay hands out one correlation id per session and keeps the interactions it
// sees under it. What it sends back is encrypted to a key only this session holds: the
// session registers an RSA public key, the relay answers each poll with an AES key sealed
// to it, and every interaction is encrypted under that AES key. A relay operator passing
// traffic for other people therefore cannot read what was collected for this one.

/// The relay a new project starts on: empty until the user names one.
pub const DEFAULT_SERVER: &str = "";

/// Public Interactsh servers offered as opt-in presets in the Interactor tab.
pub const PUBLIC_SERVERS: [&str; 6] = [
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
];

/// Comma-separated fallback list for public Interactsh relays.
pub const PUBLIC_FALLBACK_LIST: &str = "oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me";

/// The size of the session key pair. The relay protocol fixes this.
const KEY_BITS: usize = 2048;

/// How long a correlation id is, and how long the nonce that follows it in a payload. Both
/// are fixed by the protocol: the relay reads the first 20 characters of a hostname's label
/// as the session it belongs to.
const CORRELATION_LEN: usize = 20;
const NONCE_LEN: usize = 13;

/// Maximum number of generated payload correlation records retained per [`OastSession`].
pub const MAX_SESSION_PAYLOADS: usize = 4_096;

/// AES-256 in counter mode, as the relay encrypts each interaction.
type InteractionCipher = ctr::Ctr128BE<aes::Aes256>;

/// A session with a relay: who we are to it, and what it is allowed to tell us.
///
/// The private key never leaves this, and the relay is given only the public half, so the
/// interactions it holds can be read by this session and nothing else. It is kept in a
/// project file so that reopening a project can go on collecting against payloads that are
/// already out in the world.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct OastSession {
    /// The relay's address, as the user wrote it.
    pub server: String,
    /// 20 lowercase letters and digits: the label the relay reads a hostname's session from.
    pub correlation_id: String,
    /// Proves to the relay that this is the session that registered the correlation id.
    pub secret_key: String,
    /// The session's private key, PKCS#8 PEM. Empty until it has been generated, which
    /// happens off the thread that draws, since it takes a noticeable moment.
    #[serde(default)]
    pub private_key_pem: String,
    /// Payloads handed out under this session, so an interaction can be matched back to the
    /// one that caused it.
    #[serde(default)]
    pub payloads: Vec<GeneratedPayload>,
    /// The relay answered a registration: it speaks the encrypted protocol. A relay that
    /// does not is polled in the plain way instead.
    #[serde(default)]
    pub registered: bool,
    /// Upstream `interactsh-server -token` compares the raw `Authorization` header (without a
    /// `Bearer ` prefix). Set automatically when registration succeeds on a raw-token retry.
    #[serde(default)]
    pub raw_auth: bool,
}

/// One payload handed out, and what it was labelled with.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GeneratedPayload {
    /// Correlation id and nonce together: what the relay reports an interaction under.
    pub unique_id: String,
    /// The whole thing as it was copied, host and all.
    pub payload: String,
    /// The custom data that was put in front of it, sanitized.
    #[serde(default)]
    pub custom_data: String,
}

/// Lowercase letters and digits, `n` of them.
fn random_label(n: usize) -> String {
    use rand::RngExt;
    let mut rng = rand::rng();
    (0..n).map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char).collect()
}

/// A version 4 identifier, as the relay expects a secret key to look.
fn random_secret() -> String {
    use rand::RngExt;
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes[..]);
    // the version and variant bits a version 4 identifier carries
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
}

/// The address of a relay without its scheme or any trailing path.
pub fn server_host(server: &str) -> &str {
    let trimmed = server.trim().trim_end_matches('/');
    let rest = if let Some(i) = trimmed.find("://") {
        let scheme = &trimmed[..i];
        if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
            &trimmed[i + 3..]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    rest.split('/').next().unwrap_or("").trim_matches('.')
}

/// Which scheme to talk to a relay over: the encrypted one, unless the address says
/// otherwise in so many words or names this machine, where there is nothing to protect the
/// traffic from and a certificate would have to be invented.
pub fn server_scheme(server: &str) -> &'static str {
    let trimmed = server.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        return "http";
    }
    let host = server_host(trimmed);
    let bare = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or(host)
    } else if host.matches(':').count() > 1 {
        host
    } else {
        host.split(':').next().unwrap_or(host)
    };
    if bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1" {
        "http"
    } else {
        "https"
    }
}

/// `path` on this relay, with the scheme it is reached over.
fn relay_url(server: &str, path: &str) -> String {
    format!("{}://{}{path}", server_scheme(server), server_host(server))
}

/// Custom data as it can go in a hostname: lowercase letters, digits and hyphens, with
/// nothing else kept and no hyphen left at either end. Empty when there is nothing usable in
/// it, in which case the payload carries no label at all rather than an empty one.
pub fn sanitize_custom_data(s: &str) -> String {
    let kept: String = s
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    // runs of hyphens left by the characters that were dropped read as one
    let mut out = String::new();
    for c in kept.chars() {
        if c == '-' && out.ends_with('-') {
            continue;
        }
        out.push(c);
    }
    let trimmed = out.trim_matches('-');
    // RFC 1035 caps any single DNS label at 63 bytes.
    let capped = if trimmed.len() > 63 { &trimmed[..63] } else { trimmed };
    capped.trim_end_matches('-').to_string()
}

impl OastSession {
    /// Begin a session: the ids are made here and at once, because a payload can be copied
    /// the moment the tab is open and a payload is nothing without its correlation id. The
    /// key pair and the registration that needs it follow in [`OastSession::prepare`].
    pub fn begin(server: &str) -> Self {
        Self {
            server: server.trim().to_string(),
            correlation_id: random_label(CORRELATION_LEN),
            secret_key: random_secret(),
            private_key_pem: String::new(),
            payloads: Vec::new(),
            registered: false,
            raw_auth: false,
        }
    }

    /// Generate the session's key pair. Slow enough to be worth keeping off the drawing
    /// thread -- a few hundred milliseconds, sometimes more.
    pub fn prepare(&mut self) -> Result<(), String> {
        if !self.private_key_pem.is_empty() {
            return Ok(());
        }
        let mut rng = rand::rng();
        let key = rsa::PrivateKey::new(&mut rng, KEY_BITS).map_err(|e| format!("Could not make a session key: {e}"))?;
        self.private_key_pem = rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(&key, rsa::pkcs8::LineEnding::LF)
            .map_err(|e| format!("Could not store the session key: {e}"))?
            .to_string();
        Ok(())
    }

    /// The session's private key, read back from what is stored.
    fn private_key(&self) -> Result<rsa::PrivateKey, String> {
        if self.private_key_pem.is_empty() {
            return Err("This session has no key yet.".into());
        }
        <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_pem(&self.private_key_pem)
            .map_err(|e| format!("The session key could not be read: {e}"))
    }

    /// The public half, as the relay is given it: a PEM document, base64 again on top.
    fn public_key_field(&self) -> Result<String, String> {
        let key = self.private_key()?;
        let pem = rsa::pkcs8::EncodePublicKey::to_public_key_pem(&key.to_public_key(), rsa::pkcs8::LineEnding::LF)
            .map_err(|e| format!("The session key could not be shared: {e}"))?;
        Ok(crate::codec::base64_encode(pem.as_bytes(), false, true))
    }

    /// A payload to put in a request, and the record of having handed it out.
    ///
    /// `with_server` off leaves the bare identifier, for pasting somewhere that supplies the
    /// relay's address itself.
    pub fn new_payload(&mut self, custom: &str, with_server: bool) -> String {
        let unique_id = format!("{}{}", self.correlation_id, random_label(NONCE_LEN));
        let custom_data = sanitize_custom_data(custom);
        let host = server_host(&self.server);
        let payload = match (custom_data.is_empty(), with_server && !host.is_empty()) {
            (false, true) => format!("{custom_data}.{unique_id}.{host}"),
            (false, false) => format!("{custom_data}.{unique_id}"),
            (true, true) => format!("{unique_id}.{host}"),
            (true, false) => unique_id.clone(),
        };
        self.payloads.push(GeneratedPayload { unique_id, payload: payload.clone(), custom_data });
        self.trim_payloads();
        payload
    }

    /// Preserve payload-to-label correlation mappings from a previous (e.g. expired) session
    /// without duplicating entries and keeping the total bounded to [`MAX_SESSION_PAYLOADS`].
    pub fn merge_payloads(&mut self, previous: &OastSession) {
        if previous.payloads.is_empty() {
            return;
        }
        let mut seen: std::collections::HashSet<String> =
            self.payloads.iter().map(|p| p.unique_id.to_ascii_lowercase()).collect();
        let mut merged: Vec<GeneratedPayload> = Vec::with_capacity(
            (previous.payloads.len() + self.payloads.len()).min(MAX_SESSION_PAYLOADS),
        );
        for p in &previous.payloads {
            let key = p.unique_id.to_ascii_lowercase();
            if seen.insert(key) {
                merged.push(p.clone());
            }
        }
        merged.append(&mut self.payloads);
        self.payloads = merged;
        self.trim_payloads();
    }

    fn trim_payloads(&mut self) {
        if self.payloads.len() > MAX_SESSION_PAYLOADS {
            let excess = self.payloads.len() - MAX_SESSION_PAYLOADS;
            self.payloads.drain(..excess);
        }
    }

    /// What this session called the payload an interaction came in on.
    fn label_for(&self, unique_id: &str) -> Option<&GeneratedPayload> {
        let low = unique_id.to_ascii_lowercase();
        self.payloads
            .iter()
            .find(|p| !p.unique_id.is_empty() && low.contains(&p.unique_id.to_ascii_lowercase()))
    }
}

/// Why a session could not be registered.
#[derive(Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// The relay answered, but not as one that speaks this protocol: an older or simpler
    /// server, which is polled in the plain way instead.
    NotSupported(String),
    /// The relay rejected the Authorization header (HTTP 401/403).
    Unauthorized(String),
    /// It could not be reached, or it refused the registration.
    Failed(String),
}

impl RegisterError {
    pub fn message(&self) -> &str {
        match self {
            Self::NotSupported(m) | Self::Unauthorized(m) | Self::Failed(m) => m,
        }
    }
}

/// Register a session with its relay: the public key it may answer to, under the correlation
/// id it will see in hostnames.
pub fn register(session: &OastSession, token: &str, opts: &crate::http::SendOptions) -> Result<(), RegisterError> {
    let body = serde_json::json!({
        "public-key": session.public_key_field().map_err(RegisterError::Failed)?,
        "secret-key": session.secret_key,
        "correlation-id": session.correlation_id,
    })
    .to_string();
    let url = relay_url(&session.server, "/register");
    let agent = crate::http::agent_for_url(false, &relay_opts(opts), &url).map_err(RegisterError::Failed)?;
    let mut req = agent.post(&url).set("Content-Type", "application/json");
    if let Some(auth) = authorization_for(token, session.raw_auth) {
        req = req.set("Authorization", &auth);
    }
    #[allow(clippy::result_large_err)]
    let resp = match crate::http::call_ureq(|| req.send_string(&body)) {
        Ok(r) => r,
        Err(note) => {
            return Err(RegisterError::Failed(format!(
                "{} could not be reached: {note}",
                server_host(&session.server)
            )));
        }
    };
    match resp {
        Ok(_) => Ok(()),
        // a relay that has no registration to offer is one of the plain ones
        Err(ureq::Error::Status(404 | 405 | 501, _)) => Err(RegisterError::NotSupported(format!(
            "{} does not offer an encrypted session; polling it in the plain way.",
            server_host(&session.server)
        ))),
        Err(ureq::Error::Status(401 | 403, _)) => Err(RegisterError::Unauthorized(format!(
            "{} refused the session. Check the server token.",
            server_host(&session.server)
        ))),
        Err(ureq::Error::Status(code, r)) => Err(RegisterError::Failed(format!(
            "{} answered HTTP {code} {} to the registration.",
            server_host(&session.server),
            r.status_text()
        ))),
        Err(ureq::Error::Transport(e)) => Err(RegisterError::Failed(format!(
            "{} could not be reached: {e}",
            server_host(&session.server)
        ))),
    }
}

/// Register a session, automatically retrying with a raw `Authorization: <token>` header if a
/// `Bearer <token>` header gets HTTP 401/403 (matching upstream `interactsh-server -token`).
pub fn register_negotiating(
    session: &mut OastSession,
    token: &str,
    opts: &crate::http::SendOptions,
) -> Result<(), RegisterError> {
    match register(session, token, opts) {
        Ok(()) => Ok(()),
        Err(RegisterError::Unauthorized(msg))
            if !session.raw_auth && !token.trim().is_empty() && !has_auth_scheme(token) =>
        {
            session.raw_auth = true;
            match register(session, token, opts) {
                Ok(()) => Ok(()),
                Err(e) => {
                    session.raw_auth = false;
                    let _ = msg;
                    Err(e)
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// Politely deregister a session on an Interactsh relay (`POST /deregister`).
pub fn deregister(session: &OastSession, token: &str, opts: &crate::http::SendOptions) -> Result<(), String> {
    if !session.registered || session.server.trim().is_empty() {
        return Ok(());
    }
    let body = serde_json::json!({
        "correlation-id": session.correlation_id,
        "secret-key": session.secret_key,
    })
    .to_string();
    let url = relay_url(&session.server, "/deregister");
    let agent = crate::http::agent_for_url(false, &relay_opts(opts), &url)?;
    let mut req = agent.post(&url).set("Content-Type", "application/json");
    if let Some(auth) = authorization_for(token, session.raw_auth) {
        req = req.set("Authorization", &auth);
    }
    #[allow(clippy::result_large_err)]
    match crate::http::call_ureq(|| req.send_string(&body)) {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(ureq::Error::Status(code, r))) => {
            Err(format!("{} answered HTTP {code} {} to deregister.", server_host(&session.server), r.status_text()))
        }
        Ok(Err(ureq::Error::Transport(e))) => Err(format!("{} could not be reached: {e}", server_host(&session.server))),
        Err(note) => Err(format!("{} could not be reached: {note}", server_host(&session.server))),
    }
}

/// Split a server field that may list comma-separated fallback relays (`oast.pro,oast.live`).
pub fn candidate_servers(server: &str) -> Vec<String> {
    server
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// True when `token` already specifies an HTTP Authorization scheme (`Bearer `, `Basic `, etc.).
fn has_auth_scheme(token: &str) -> bool {
    let first = token.split_whitespace().next().unwrap_or("");
    first.eq_ignore_ascii_case("bearer") || first.eq_ignore_ascii_case("basic") || first.ends_with(':')
}

/// The Authorization header for a relay that wants one, or none at all. A token already
/// carrying its scheme is sent as it was written; when `raw_auth` is true, plain tokens are
/// sent verbatim (as upstream `interactsh-server -token` expects).
fn authorization_for(token: &str, raw_auth: bool) -> Option<String> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    if raw_auth || has_auth_scheme(token) {
        Some(token.to_string())
    } else {
        Some(format!("Bearer {token}"))
    }
}

/// What a poll could not do.
#[derive(Debug, PartialEq, Eq)]
pub enum PollError {
    /// The relay has no such session any more: they do not last forever, and one made in a
    /// project opened weeks later will be long gone. A fresh one is registered instead.
    Expired,
    Failed(String),
}

/// The body a relay answers a poll with.
#[derive(serde::Deserialize)]
struct SealedPoll {
    #[serde(default, deserialize_with = "null_to_default")]
    data: Vec<String>,
    #[serde(default, deserialize_with = "null_to_default")]
    extra: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "null_to_default", rename = "aes_key")]
    aes_key: String,
}

/// Unseal what a relay answered: the AES key is sealed to the session's public key, and each
/// interaction is encrypted under that key with its own initialisation vector in front of it.
pub fn decrypt_interactions(private_key_pem: &str, aes_key_b64: &str, data: &[String]) -> Result<Vec<String>, String> {
    let key = <rsa::PrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("The session key could not be read: {e}"))?;
    let sealed = crate::codec::base64_decode(aes_key_b64);
    let aes_key = key
        .decrypt(rsa::Oaep::<rsa::sha2::Sha256>::new(), &sealed)
        .map_err(|e| format!("The key the server sent could not be opened: {e}"))?;
    if aes_key.len() != 32 {
        return Err(format!("The server sent a {}-byte key, not a 256-bit one.", aes_key.len()));
    }
    let mut out = Vec::with_capacity(data.len());
    for entry in data {
        let raw = crate::codec::base64_decode(entry);
        if raw.len() <= 16 {
            continue;
        }
        // the first block is the initialisation vector, the rest is the interaction
        let (iv, body) = raw.split_at(16);
        let mut plain = body.to_vec();
        let Ok(mut cipher) = <InteractionCipher as ctr::cipher::KeyIvInit>::new_from_slices(&aes_key, iv) else {
            continue;
        };
        ctr::cipher::StreamCipher::apply_keystream(&mut cipher, &mut plain);
        out.push(String::from_utf8_lossy(&plain).into_owned());
    }
    if out.is_empty() && !data.is_empty() {
        return Err("No interactions in the relay response could be decrypted.".to_string());
    }
    Ok(out)
}

/// One interaction as a relay describes it.
#[derive(serde::Deserialize)]
struct SealedInteraction {
    #[serde(default, deserialize_with = "null_to_default")]
    protocol: String,
    #[serde(default, deserialize_with = "null_to_default", rename = "unique-id")]
    unique_id: String,
    #[serde(default, deserialize_with = "null_to_default", rename = "full-id")]
    full_id: String,
    #[serde(default, deserialize_with = "null_to_default", rename = "q-type")]
    q_type: String,
    #[serde(default, deserialize_with = "null_to_default", rename = "remote-address")]
    remote_address: String,
    #[serde(default, deserialize_with = "null_to_default")]
    timestamp: String,
    #[serde(default, deserialize_with = "null_to_default", rename = "raw-request")]
    raw_request: String,
    #[serde(default, deserialize_with = "null_to_default", rename = "raw-response")]
    raw_response: String,
}

fn sealed_to_interaction(session: &OastSession, hit: SealedInteraction) -> InteractorInteraction {
    let unique = if hit.unique_id.is_empty() { hit.full_id.clone() } else { hit.unique_id.clone() };
    let mut out = InteractorInteraction {
        // given one when it is taken in, by `App::apply_interactor_poll`
        id: 0,
        interaction_type: if hit.protocol.trim().is_empty() { "DNS".into() } else { hit.protocol.trim().to_ascii_uppercase() },
        client_ip: hit.remote_address,
        timestamp: hit.timestamp,
        protocol_details: String::new(),
        comment: String::new(),
        payload: if hit.full_id.is_empty() { unique.clone() } else { hit.full_id.clone() },
        query_type: hit.q_type,
        raw_request: hit.raw_request,
        raw_response: hit.raw_response,
        unique_id: unique.clone(),
    };
    out.protocol_details = out.summary();
    if let Some(p) = session.label_for(&unique) {
        if !p.custom_data.is_empty() {
            out.comment = format!("Custom data: {}", p.custom_data);
        }
    }
    out
}

/// Read the interactions out of what a relay sent, in the order it sent them.
/// Covers both AES-CTR sealed `data` entries and unencrypted `extra` entries from Interactsh.
fn read_sealed(session: &OastSession, body: &str) -> Result<Vec<InteractorInteraction>, String> {
    let sealed: SealedPoll = serde_json::from_str(body.trim()).map_err(|e| format!("The server's answer could not be read: {e}"))?;
    if sealed.data.is_empty() && sealed.extra.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    if !sealed.data.is_empty() {
        let opened = decrypt_interactions(&session.private_key_pem, &sealed.aes_key, &sealed.data)?;
        for text in &opened {
            if let Ok(hit) = serde_json::from_str::<SealedInteraction>(text) {
                out.push(sealed_to_interaction(session, hit));
            }
        }
    }
    for entry in sealed.extra {
        let parsed = match entry {
            serde_json::Value::String(s) => serde_json::from_str::<SealedInteraction>(&s).ok(),
            other => serde_json::from_value::<SealedInteraction>(other).ok(),
        };
        if let Some(hit) = parsed {
            out.push(sealed_to_interaction(session, hit));
        }
    }
    Ok(out)
}

/// Ask a relay what has come in for this session.
pub fn poll_session(session: &OastSession, token: &str, opts: &crate::http::SendOptions) -> Result<Vec<InteractorInteraction>, PollError> {
    let url = format!(
        "{}?id={}&secret={}",
        relay_url(&session.server, "/poll"),
        session.correlation_id,
        session.secret_key
    );
    let agent = crate::http::agent_for_url(false, &relay_opts(opts), &url).map_err(PollError::Failed)?;
    let mut req = agent.get(&url).set("Accept", "application/json");
    if let Some(auth) = authorization_for(token, session.raw_auth) {
        req = req.set("Authorization", &auth);
    }
    #[allow(clippy::result_large_err)]
    let resp = match crate::http::call_ureq(|| req.call()) {
        Ok(r) => r,
        Err(note) => {
            return Err(PollError::Failed(format!(
                "Could not read response from {}: {note}",
                server_host(&session.server)
            )));
        }
    };
    match resp {
        Ok(r) => {
            let raw = crate::http::read_body(move || r.into_reader(), opts.max_body).map_err(|e| {
                let why = match e {
                    crate::http::BodyError::Lost(note) => note,
                    crate::http::BodyError::Partial(_) => "it ended early".to_string(),
                };
                PollError::Failed(format!("Could not read response from {}: {why}", server_host(&session.server)))
            })?;
            let text = String::from_utf8_lossy(&raw).into_owned();
            read_sealed(session, &text).map_err(PollError::Failed)
        }
        // the relay knows nothing of this session: it has expired, or it was registered with
        // a server that has since been restarted
        Err(ureq::Error::Status(400, _)) => Err(PollError::Expired),
        Err(ureq::Error::Status(code, r)) => Err(PollError::Failed(format!(
            "{} answered HTTP {code} {}.",
            server_host(&session.server),
            r.status_text()
        ))),
        Err(ureq::Error::Transport(e)) => Err(PollError::Failed(format!("{} could not be reached: {e}", server_host(&session.server)))),
    }
}

/// What one run of "Poll now" did.
#[derive(Debug)]
pub struct PollRun {
    /// The session it used, when that is not the one it was given: a session registered
    /// because there was none, or because the one there was had expired.
    pub session: Option<OastSession>,
    pub hits: Vec<InteractorInteraction>,
    /// Something worth saying about the run that is not a failure -- a relay that turned out
    /// not to speak the encrypted protocol, say.
    pub note: String,
}

/// Try registering a session across one or more comma-separated Interactsh servers in order.
pub fn register_first_available(
    existing: Option<OastSession>,
    server_list: &str,
    token: &str,
    opts: &crate::http::SendOptions,
) -> Result<(OastSession, String), String> {
    let candidates = candidate_servers(server_list);
    if candidates.is_empty() {
        return Err("No Interactor server set.".into());
    }
    let mut last_err = String::new();
    for (idx, srv) in candidates.iter().enumerate() {
        let mut session = if idx == 0 {
            existing
                .clone()
                .filter(|s| server_host(&s.server) == server_host(srv))
                .unwrap_or_else(|| OastSession::begin(srv))
        } else {
            OastSession::begin(srv)
        };
        session.prepare()?;
        match register_negotiating(&mut session, token, opts) {
            Ok(()) => {
                session.registered = true;
                let note = if idx > 0 {
                    format!("Connected to fallback relay {}.", server_host(srv))
                } else {
                    String::new()
                };
                return Ok((session, note));
            }
            Err(RegisterError::NotSupported(m)) if candidates.len() == 1 => {
                return Ok((session, m));
            }
            Err(e) => {
                last_err = e.message().to_string();
            }
        }
    }
    Err(last_err)
}

/// Collect what has come in: register a session if there is none for this relay, poll it,
/// and register again if the relay has forgotten it. A relay that does not offer sessions at
/// all is polled the plain way, one payload at a time. Supports comma-separated fallback relays.
pub fn run_poll(
    session: Option<OastSession>,
    server: &str,
    token: &str,
    payloads: &[String],
    opts: &crate::http::SendOptions,
) -> Result<PollRun, String> {
    let candidates = candidate_servers(server);
    if candidates.is_empty() {
        return Err("No Interactor server set.".into());
    }
    // a session belongs to one of the configured relays
    let current = session.filter(|s| {
        let sh = server_host(&s.server);
        candidates.iter().any(|c| server_host(c) == sh)
    });
    let (session, note) = match current {
        Some(s) if s.registered => (s, String::new()),
        other => register_first_available(other, server, token, opts)?,
    };
    if !session.registered {
        // a plain relay: the old way, which has no session to keep
        let hits = poll_all(&session.server, payloads, opts)?;
        return Ok(PollRun { session: Some(session), hits, note });
    }
    match poll_session(&session, token, opts) {
        Ok(hits) => Ok(PollRun { session: Some(session), hits, note }),
        Err(PollError::Failed(m)) => Err(m),
        Err(PollError::Expired) => {
            // Re-register under a new correlation id while preserving prior payload-to-label
            // correlation mappings so already-collected interactions keep their labels.
            let (mut next, _) = register_first_available(None, server, token, opts)?;
            next.merge_payloads(&session);
            let hits = poll_session(&next, token, opts).map_err(|e| match e {
                PollError::Failed(m) => m,
                PollError::Expired => "The server would not keep a session.".to_string(),
            })?;
            Ok(PollRun {
                session: Some(next),
                hits,
                note: "The previous session had expired; a new one was registered.".into(),
            })
        }
    }
}

// ---- Self-hosted interactsh-server helpers ------------------------------

/// Generate a URL-safe random token suitable for `interactsh-server -token`.
pub fn generate_server_token() -> String {
    random_label(32)
}

/// Ready-to-run `(binary_command, docker_command)` for self-hosting upstream `interactsh-server`.
pub fn self_host_commands(domain: &str, token: &str) -> (String, String) {
    let d = if domain.trim().is_empty() { "oast.example.com" } else { server_host(domain) };
    let tok = token.trim();
    let token_flag = if tok.is_empty() { String::new() } else { format!(" -token {tok}") };
    let bin_cmd = format!("interactsh-server -domain {d}{token_flag}");
    let docker_cmd = format!(
        "docker run --rm -p 53:53/udp -p 53:53/tcp -p 80:80 -p 443:443 -p 25:25 -p 587:587 \
         projectdiscovery/interactsh-server -domain {d}{token_flag}"
    );
    (bin_cmd, docker_cmd)
}

/// Locate an installed `interactsh-server` binary on `PATH` or common Go/Homebrew bin directories.
pub fn find_interactsh_server() -> Option<std::path::PathBuf> {
    let exe = if cfg!(windows) { "interactsh-server.exe" } else { "interactsh-server" };
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(exe);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let mut extras = Vec::new();
    if let Some(home) = dirs::home_dir() {
        extras.push(home.join("go").join("bin").join(exe));
        extras.push(home.join(".local").join("bin").join(exe));
    }
    if cfg!(target_os = "macos") {
        extras.push(std::path::PathBuf::from("/opt/homebrew/bin").join(exe));
    }
    if !cfg!(windows) {
        extras.push(std::path::PathBuf::from("/usr/local/bin").join(exe));
    }
    extras.into_iter().find(|p| p.is_file())
}


#[cfg(test)]
mod tests;
