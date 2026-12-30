//! API keys: the OS keychain first, then a clearly labelled owner-only fallback file, then the
//! usual environment variables. Keys are never logged or written to project files.

use crate::{BackendEntry, BackendKind, anthropic, openai};
use craft_anything_engine::tools::asset_tools::AssetKeys;
use craft_anything_engines::assets::{AssetProvider, AssetProviders};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::sync::Mutex;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// Service name in the OS keychain.
pub const SERVICE: &str = "ai.storyteller.craft-anything";
/// Set to `1` to skip the OS keychain (tests, headless servers).
pub const NO_KEYCHAIN_ENV: &str = "CRAFT_ANYTHING_NO_KEYCHAIN";
/// The keychain can block (a locked desktop keyring); never wait longer than this.
const KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(3);

const FILE_HEADER: &str = "# Craft Anything AI keys: FALLBACK STORE.\n# These keys are here because no OS keychain was available when they were saved.\n# This file is readable only by you (0600). Delete a line to forget a key.\n";

/// Serializes every fallback-file read-modify-write, across backend names: two saves for different
/// backends must not read the file together and overwrite each other's entry.
static FILE_LOCK: Mutex<()> = Mutex::new(());

/// Where the fal.ai key for generated game assets is stored.
pub const FAL_KEY: &str = "assets:fal";

/// Where an asset provider's key is stored (`assets:<provider id>`).
pub fn asset_key_name(provider: &str) -> String {
    format!("assets:{provider}")
}

/// An asset provider's key: stored, else the provider's own environment variable.
pub fn asset_key(store: &KeyStore, provider: &dyn AssetProvider) -> Option<String> {
    store.get(&asset_key_name(provider.id())).or_else(|| provider.key_env().and_then(|v| std::env::var(v).ok())).filter(|k| !k.trim().is_empty())
}

/// Every provider's key that is set up, for the builder's tool server.
pub fn asset_keys(store: &KeyStore, providers: &AssetProviders) -> AssetKeys {
    AssetKeys(
        providers.ids().into_iter().filter_map(|id| providers.get(id)).filter_map(|p| asset_key(store, p.as_ref()).map(|k| (p.id().to_string(), k))).collect(),
    )
}

/// After a key changed: keys a run already loaded follow, in `session` (`engine`'s) at once and in
/// every engine beside it at its next tool call, so a removed one stops being spent. With none
/// loaded, none appear. Reads the keychain, so call it off the UI thread; a tool passes the session
/// it holds, because locking it again would wait forever.
pub fn refresh_loaded(session: &mut craft_anything_engine::Session, engine: &craft_anything_engine::Engine, store: &KeyStore) {
    if session.ext.get::<AssetKeys>().is_some() || engine.asset_keys_loaded() {
        let providers = session.ext.get::<AssetProviders>().map(|p| p.as_ref().clone()).unwrap_or_default();
        engine.load_asset_keys(session, || asset_keys(store, &providers));
    }
}

/// The fal.ai key for game assets: stored, else fal's environment variable.
pub fn fal_key(store: &KeyStore) -> Option<String> {
    asset_key(store, &craft_anything_engines::assets::fal::Fal::default())
}

/// The environment variable conventionally holding a key for this kind.
pub fn env_var(kind: BackendKind) -> Option<&'static str> {
    match kind {
        BackendKind::Anthropic => Some("ANTHROPIC_API_KEY"),
        BackendKind::Openai => Some("OPENAI_API_KEY"),
        BackendKind::Openrouter => Some("OPENROUTER_API_KEY"),
        BackendKind::Gemini => Some("GEMINI_API_KEY"),
        BackendKind::OpenaiCompatible | BackendKind::AgentCli => None,
    }
}

/// What a keychain delete told us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeychainDelete {
    /// The entry was removed, or was already missing.
    Confirmed,
    /// There is no keychain on this computer to hold a key, so the fallback file is all there is.
    NoKeychain,
    /// A platform failure: the keychain exists but the delete didn't get through. A read-back
    /// settles whether the key is still there.
    Unreachable,
    /// The keychain is there but locked, denied or timed out: the key may still be in it.
    Unconfirmed,
}

/// What a keychain read found. `Unavailable` is not `Missing`: the key may still be there.
/// `NoKeychain` is a computer with no keychain to hold a key, so the fallback file is all there is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeychainGet {
    Found(String),
    Missing,
    NoKeychain,
    Unavailable,
}

/// The destination a backend's key is sent to: its provider, the address it goes to (normalized, so
/// one place always gives one text) and the SSH host it is reached through. A coding agent's key
/// goes to a program, not an address, so its destination also names the agent (`model`), the program
/// (`command`, empty for the usual one) and its extra arguments. For an agent this names the
/// configured program text; a key is saved and handed out for [`key_destination`], which names the
/// executable that runs. A saved key is recorded with the destination it was entered for, and only
/// that destination ever gets it.
pub fn destination_of(entry: &BackendEntry) -> String {
    let program = entry.options.command.as_deref().map(str::trim).unwrap_or_default();
    destination_with_program(entry, program)
}

/// The destination a backend's key is saved and handed out for. For every kind but a local coding
/// agent it is [`destination_of`]. A local agent's destination names the files that will run for
/// it (see `cli_agents::key_program`), so the empty program, the usual name and the full path of
/// the same file are one destination, and a different file, a symlink pointing somewhere else, or
/// a Windows shim retargeted at another script or executable is another. `None` when those files
/// aren't on this computer: nothing is saved for it and a saved key is never handed out. An SSH
/// agent keeps its configured program text, since its program can't be resolved here.
pub fn key_destination(entry: &BackendEntry) -> Option<String> {
    key_destination_with(entry, craft_anything_platform::which::search_path())
}

/// [`key_destination`] looking the agent's program up on `search`, so tests can choose the search path.
fn key_destination_with(entry: &BackendEntry, search: Option<std::ffi::OsString>) -> Option<String> {
    let config = &entry.config;
    let local = config.ssh_host.as_deref().is_none_or(|h| h.trim().is_empty());
    if config.kind != BackendKind::AgentCli || !local {
        return Some(destination_of(entry));
    }
    let program = crate::cli_agents::key_program(config, &entry.options, search)?;
    Some(destination_with_program(entry, &program))
}

/// [`destination_of`] with a coding agent's program named as `program`, the text its key is bound to.
/// An API backend's destination doesn't depend on `program`.
fn destination_with_program(entry: &BackendEntry, program: &str) -> String {
    let config = &entry.config;
    let base = config.base_url.as_deref().map(str::trim).filter(|b| !b.is_empty()).unwrap_or_else(|| default_address(config.kind));
    // Kept as typed: OpenSSH matches a `Host` block against the alias case-sensitively, so `Studio`
    // and `studio` can reach different machines and must not share a key.
    let host = config.ssh_host.as_deref().map(str::trim).unwrap_or_default();
    let mut destination = format!("{}|{}|{host}", kind_name(config.kind), normalize_address(base));
    if config.kind == BackendKind::AgentCli {
        // Length-prefixed, so a name, program or argument containing the separator can't spell
        // another destination. The arguments are their JSON list, which can't spell one either.
        let agent = config.model.trim();
        let args = serde_json::to_string(&entry.options.args).unwrap_or_default();
        destination.push_str(&format!("|{}:{agent}|{}:{program}|{}:{args}", agent.len(), program.len(), args.len()));
    }
    destination
}

/// The address a kind uses when none is saved.
fn default_address(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::Anthropic => anthropic::DEFAULT_BASE,
        BackendKind::Openai => openai::OPENAI_BASE,
        BackendKind::Openrouter => openai::OPENROUTER_BASE,
        BackendKind::Gemini => openai::GEMINI_BASE,
        BackendKind::OpenaiCompatible => "http://127.0.0.1:11434/v1",
        BackendKind::AgentCli => "",
    }
}

/// The kind's name in a destination; fixed text, so a saved destination doesn't change with the code.
fn kind_name(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::Anthropic => "anthropic",
        BackendKind::Openai => "openai",
        BackendKind::Openrouter => "openrouter",
        BackendKind::Gemini => "gemini",
        BackendKind::OpenaiCompatible => "openai_compatible",
        BackendKind::AgentCli => "agent_cli",
    }
}

/// An address with the parts that don't change where it goes made the same: the scheme and host in
/// lower case, the default port dropped, trailing slashes and any fragment removed. The scheme, host,
/// port and path otherwise stay as they are, so a different one is a different destination.
fn normalize_address(address: &str) -> String {
    let address = address.trim();
    let (scheme, rest) = match address.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => (String::new(), address),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => (host, Some(port)),
        _ => (hostport, None),
    };
    let default_port = matches!((scheme.as_str(), port), ("https", Some("443")) | ("http", Some("80")));
    let tail = tail.split('#').next().unwrap_or_default();
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (tail, None),
    };
    let mut out = String::new();
    if !scheme.is_empty() {
        out.push_str(&scheme);
        out.push_str("://");
    }
    if let Some(userinfo) = userinfo {
        out.push_str(userinfo);
        out.push('@');
    }
    out.push_str(&host.to_ascii_lowercase());
    if let Some(port) = port.filter(|_| !default_port) {
        out.push(':');
        out.push_str(port);
    }
    out.push_str(path.trim_end_matches('/'));
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    out
}

/// A key saved for a backend, and the destination it was saved for. `None`: saved before
/// destinations were recorded, so it isn't known where it was meant to go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub key: String,
    pub destination: Option<String>,
}

/// What was saved under a backend before a change, as far as it could be told. Only `Absent` is a
/// confirmed absence; `Unknown` is a read that failed (the keychain didn't answer, or the fallback
/// file couldn't be read), so the key may still be there and a rollback must not delete it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prior {
    Saved(Saved),
    Absent,
    Unknown,
}

/// A saved key a request must not send, and why. The person is told which, so a held key is
/// never reported as rejected by a service that never saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldKey {
    /// Saved before destinations were recorded, so where it was meant to go isn't known.
    Legacy,
    /// Saved for another destination: another address, provider, agent or program.
    OtherDestination,
    /// Whether a key is saved couldn't be read (the keychain didn't answer, or the key file
    /// can't be read), so no saved key can be sent.
    Unreadable,
}

/// What is saved under a backend for one destination (see [`KeyStore::lookup_for`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyLookup {
    /// The key saved for this destination.
    Usable(String),
    /// A saved key that must not be sent to this destination.
    Held(HeldKey),
    /// Nothing saved.
    Absent,
}

/// The refusal for a request whose saved key is held back: it says the key wasn't sent and what
/// entering it again does, instead of letting the request fail as if the key were rejected.
/// `agent`: the destination is an agent and its program, not an address.
pub fn held_key_error(name: &str, held: HeldKey, agent: bool) -> ToolError {
    let (message, fix) = match held {
        HeldKey::Legacy => (
            format!(
                "The saved key for {name} needs re-entry for this destination: it was saved before Craft Anything recorded where a saved key belongs, so it wasn't sent."
            ),
            if agent {
                "Enter the key again in Settings → AI for this backend, then try again; it will be saved for this agent and program only."
            } else {
                "Enter the key again in Settings → AI, then try again; it will be saved for this address only."
            },
        ),
        HeldKey::OtherDestination => (
            format!(
                "The saved key for {name} needs re-entry for this destination: it was saved for {}, so it wasn't sent.",
                if agent { "another agent or program" } else { "another address" }
            ),
            if agent {
                "If this is the agent and program you mean, enter the key again in Settings → AI for this backend, then try again."
            } else {
                "If this address is the one you mean, enter the key again in Settings → AI, then try again."
            },
        ),
        HeldKey::Unreadable => (
            format!("Whether {name} has a saved key couldn't be read, so no saved key was sent."),
            "Unlock the system keychain, or fix the key file it names, then try again. Entering the key again in Settings → AI also works once the keychain answers.",
        ),
    };
    ToolError::new(ErrorCode::BadSettings, message).with_remediation(fix)
}

/// The prior record from the keychain's read and the fallback file's read. An answering keychain
/// decides, as it does for reads, and an unanswered one is `Unknown` even when the file has an
/// entry, since that entry may be stale. A missing keychain entry falls to the file, and only a file
/// that was read and has no entry is a confirmed absence.
fn prior_from(keychain: KeychainGet, file: Result<toml::Table, ToolError>, backend: &str) -> Prior {
    match keychain {
        KeychainGet::Found(text) => Prior::Saved(from_keychain_text(&text)),
        KeychainGet::Unavailable => Prior::Unknown,
        KeychainGet::Missing | KeychainGet::NoKeychain => match file {
            Err(_) => Prior::Unknown,
            Ok(table) => match table.get(backend) {
                None => Prior::Absent,
                Some(value) => from_toml(value).map_or(Prior::Unknown, Prior::Saved),
            },
        },
    }
}

/// The record saved under a backend, from the keychain's read and the fallback file's entry. A
/// keychain that didn't answer gives none, and its fallback copy is not used: the key may be in the
/// keychain, and the copy may be the stale one a rotation left behind (see [`prior_from`]). Only a
/// missing keychain entry, or no keychain, leaves the fallback file as the record.
fn record_from(keychain: KeychainGet, file: Option<Saved>) -> Option<Saved> {
    match keychain {
        KeychainGet::Found(text) => Some(from_keychain_text(&text)),
        KeychainGet::Unavailable => None,
        KeychainGet::Missing | KeychainGet::NoKeychain => file,
    }
}

/// The keychain's text for a destination-bound key. A key with no destination stays the bare key.
#[derive(Serialize, Deserialize)]
struct KeychainEnvelope {
    destination: String,
    key: String,
}

fn keychain_text(saved: &Saved) -> String {
    match &saved.destination {
        Some(destination) => serde_json::to_string(&KeychainEnvelope { destination: destination.clone(), key: saved.key.clone() }).unwrap_or_default(),
        None => saved.key.clone(),
    }
}

fn from_keychain_text(text: &str) -> Saved {
    if text.starts_with('{')
        && let Ok(envelope) = serde_json::from_str::<KeychainEnvelope>(text)
    {
        return Saved { key: envelope.key, destination: Some(envelope.destination) };
    }
    Saved { key: text.to_string(), destination: None }
}

/// The fallback file's value for a backend: a bare string for a key with no destination, else a
/// table with both.
fn to_toml(saved: &Saved) -> toml::Value {
    match &saved.destination {
        Some(destination) => {
            let mut t = toml::Table::new();
            t.insert("key".into(), toml::Value::String(saved.key.clone()));
            t.insert("destination".into(), toml::Value::String(destination.clone()));
            toml::Value::Table(t)
        }
        None => toml::Value::String(saved.key.clone()),
    }
}

fn from_toml(value: &toml::Value) -> Option<Saved> {
    match value {
        toml::Value::String(key) => Some(Saved { key: key.clone(), destination: None }),
        toml::Value::Table(t) => Some(Saved { key: t.get("key")?.as_str()?.to_string(), destination: Some(t.get("destination")?.as_str()?.to_string()) }),
        _ => None,
    }
}

/// Where keys live.
#[derive(Debug, Clone)]
pub struct KeyStore {
    file: PathBuf,
    use_keychain: bool,
    use_env: bool,
}

impl KeyStore {
    /// The default store: keychain + `<config dir>/ai-keys.toml`.
    pub fn system() -> Self {
        let no_chain = std::env::var(NO_KEYCHAIN_ENV).is_ok_and(|v| v == "1");
        KeyStore { file: craft_anything_engine::settings::config_dir().join("ai-keys.toml"), use_keychain: !no_chain, use_env: true }
    }

    /// The store for `session`: the system store for the person's own session, and a file in
    /// its own config folder for a session kept apart from this computer's setup, so such a
    /// session neither reads nor deletes the person's saved keys (and, on a headless machine,
    /// is not refused for a keychain it was never meant to use).
    pub fn for_session(session: &craft_anything_engine::Session) -> Self {
        match session.own_config_dir() {
            Some(dir) => KeyStore::file_only(dir.join("ai-keys.toml")),
            None => KeyStore::system(),
        }
    }

    /// A file-only store (tests).
    pub fn file_only(file: PathBuf) -> Self {
        KeyStore { file, use_keychain: false, use_env: true }
    }

    /// A file-only store that also ignores the environment, so a test that needs a backend to
    /// have no key doesn't depend on the machine's variables.
    #[cfg(test)]
    pub(crate) fn file_only_without_env(file: PathBuf) -> Self {
        KeyStore { file, use_keychain: false, use_env: false }
    }

    fn read_file(&self) -> toml::Table {
        std::fs::read_to_string(&self.file).ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default()
    }

    /// The file's keys before changing them: none when it doesn't exist, an error when it can't be
    /// read, so a save never replaces a file it couldn't read and drops the other keys (#262).
    fn read_file_to_change(&self) -> Result<toml::Table, ToolError> {
        let unreadable = |why: String| {
            ToolError::new(ErrorCode::FileError, format!("Couldn't read the key file {}: {why}", self.file.display()))
                .with_remediation("Fix or move that file (it was left untouched), then save the key again.")
        };
        match std::fs::read(&self.file) {
            Ok(b) => {
                let text = String::from_utf8(b).map_err(|_| unreadable("it isn't valid UTF-8".into()))?;
                toml::from_str(&text).map_err(|e| unreadable(e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
            Err(e) => Err(unreadable(e.to_string())),
        }
    }

    fn write_file(&self, t: &toml::Table) -> Result<(), ToolError> {
        let body = toml::to_string(t).map_err(|e| ToolError::internal(e.to_string()))?;
        craft_anything_platform::write_atomic_private(&self.file, format!("{FILE_HEADER}{body}").as_bytes())
    }

    /// What is saved under `backend` before a change, and whether that could be told (see [`Prior`]).
    pub fn prior(&self, backend: &str) -> Prior {
        let chain = if self.use_keychain { keychain::get_result(backend) } else { KeychainGet::Missing };
        prior_from(chain, self.read_file_to_change(), backend)
    }

    /// What is saved under `backend` (keychain, then fallback file), whatever it was saved for.
    pub fn record(&self, backend: &str) -> Option<Saved> {
        let chain = if self.use_keychain { keychain::get_result(backend) } else { KeychainGet::Missing };
        record_from(chain, self.read_file().get(backend).and_then(from_toml))
    }

    /// The key saved under `backend`, whatever it was saved for. Only for keys with no provider
    /// behind them (asset keys); a backend's key goes out only through [`Self::get_for`].
    pub fn get(&self, backend: &str) -> Option<String> {
        self.record(backend).map(|s| s.key).filter(|k| !k.is_empty())
    }

    /// The key saved under `backend`, only when it was saved for `destination`. A key saved for
    /// another destination, or with none recorded (an older version), is not returned: it is never
    /// sent to an address it wasn't entered for.
    pub fn get_for(&self, backend: &str, destination: &str) -> Option<String> {
        self.record(backend).filter(|s| s.destination.as_deref() == Some(destination)).map(|s| s.key).filter(|k| !k.is_empty())
    }

    /// What a request for `destination` (`None`: there is no program for a key to be bound to)
    /// finds saved under `backend`: the key saved for that destination, a saved key held back
    /// from it, or nothing saved. A record that couldn't be read is held back as
    /// [`HeldKey::Unreadable`]: it may hold a key, so a request must not go out without one and
    /// then blame the key for the refusal. There is no safe migration for a held key: nothing
    /// recorded where a legacy key was meant to go, so only entering it again binds it.
    pub fn lookup_for(&self, backend: &str, destination: Option<&str>) -> KeyLookup {
        match self.prior(backend) {
            Prior::Saved(saved) if saved.key.trim().is_empty() => KeyLookup::Absent,
            Prior::Saved(saved) if saved.destination.as_deref() == destination && destination.is_some() => KeyLookup::Usable(saved.key),
            Prior::Saved(saved) => KeyLookup::Held(if saved.destination.is_none() { HeldKey::Legacy } else { HeldKey::OtherDestination }),
            Prior::Absent => KeyLookup::Absent,
            Prior::Unknown => KeyLookup::Held(HeldKey::Unreadable),
        }
    }

    /// The kind's environment key for a backend, when this store reads the environment and only
    /// for the kind's own address.
    pub fn env_key_for(&self, entry: &BackendEntry) -> Option<String> {
        if self.use_env { crate::kind_env_key(entry.config.kind, entry.config.base_url.as_deref()) } else { None }
    }

    /// The key to use for a backend: the one saved for its destination, else the kind's environment
    /// variable (when this store reads it, and only for the kind's own address).
    pub fn resolve_for(&self, backend: &str, entry: &BackendEntry) -> Option<String> {
        self.resolve_for_with(backend, entry, |v| std::env::var(v).ok())
    }

    /// [`Self::resolve_for`] using a caller-supplied environment lookup, so tests can check precedence
    /// without mutating process environment variables.
    pub fn resolve_for_with(&self, backend: &str, entry: &BackendEntry, env: impl Fn(&str) -> Option<String>) -> Option<String> {
        let config = &entry.config;
        let from_env = if self.use_env { crate::kind_env_key_with(config.kind, config.base_url.as_deref(), env) } else { None };
        let stored = key_destination(entry).and_then(|destination| self.get_for(backend, &destination));
        stored.or(from_env)
    }

    /// Save a key with no destination, for a key nothing sends to a provider (asset keys). Returns
    /// where it went: `"keychain"` or `"file"`.
    pub fn set(&self, backend: &str, key: &str) -> Result<&'static str, ToolError> {
        self.write(backend, &Saved { key: key.to_string(), destination: None })
    }

    /// Save a backend's key for `destination` (see [`destination_of`]), replacing what was saved.
    /// Returns where it went: `"keychain"` or `"file"`.
    pub fn set_for(&self, backend: &str, key: &str, destination: &str) -> Result<&'static str, ToolError> {
        self.write(backend, &Saved { key: key.to_string(), destination: Some(destination.to_string()) })
    }

    /// Put back what was saved under `backend` before a change that failed: that record again, or
    /// nothing when its absence was confirmed. When the earlier record couldn't be read, the key is
    /// left as it is and an error says so: deleting it could remove a key that was there. A failure
    /// to put it back leaves the new key bound to the new destination, which the config doesn't
    /// name, so nothing is sent with it. The put-back counts only when the record that is active
    /// afterwards is the earlier one: a keychain that still answers with the new key wins over the
    /// fallback file, and then the earlier key is not in use.
    pub fn restore(&self, backend: &str, previous: Prior) -> Result<(), ToolError> {
        match previous {
            Prior::Saved(saved) => {
                self.write(backend, &saved)?;
                restore_outcome(&saved, self.active(backend)?)
            }
            Prior::Absent => self.delete(backend),
            Prior::Unknown => Err(ToolError::new(
                ErrorCode::FileError,
                "The earlier key couldn't be read, so the new key was kept rather than deleting a key that may be there.",
            )),
        }
    }

    /// Put back `previous` after a save or delete that failed part way: one copy may have changed
    /// before the other failed. Nothing is written when the record already is `previous`, so a
    /// failure that changed nothing isn't followed by a write. An earlier record that couldn't be read
    /// is never restored: [`Self::restore`] reports that as its error.
    pub fn put_back(&self, backend: &str, previous: Prior) -> Result<(), ToolError> {
        if previous != Prior::Unknown && self.prior(backend) == previous {
            return Ok(());
        }
        self.restore(backend, previous)
    }

    /// The record that is in use for `backend` right now, as a put-back has to see it (see
    /// [`active_from`]). The keychain is read only when this store uses one.
    fn active(&self, backend: &str) -> Result<Option<Saved>, ToolError> {
        let chain = if self.use_keychain { keychain::get_result(backend) } else { KeychainGet::Missing };
        let file = self.read_file().get(backend).and_then(from_toml);
        active_from(chain, file)
    }

    fn write(&self, backend: &str, saved: &Saved) -> Result<&'static str, ToolError> {
        self.write_with(backend, saved, |backend, text| self.use_keychain && keychain::set(backend, text))
    }

    /// [`Self::write`] with the keychain write passed in, so tests can stand in for the keychain.
    fn write_with(&self, backend: &str, saved: &Saved, set_keychain: impl FnOnce(&str, &str) -> bool) -> Result<&'static str, ToolError> {
        if saved.key.trim().is_empty() {
            return Err(ToolError::invalid("The key is empty."));
        }
        // The fallback file is read before the keychain is touched, as in `delete`: a file that
        // can't be read fails here with both copies untouched. Read only after a keychain write, it
        // would fail a change whose keychain copy had already been replaced, and the put-back of
        // the earlier record would fail the same way after restoring the keychain, so it would be
        // reported as failed when the earlier key was in fact back in use.
        self.read_file_to_change()?;
        if set_keychain(backend, &keychain_text(saved)) {
            // Don't leave a stale copy in the fallback file (the keychain's copy is read first).
            let _file = FILE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut t = self.read_file_to_change()?;
            if t.remove(backend).is_some() {
                self.write_file(&t)?;
            }
            return Ok("keychain");
        }
        let _file = FILE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut t = self.read_file_to_change()?;
        t.insert(backend.to_string(), to_toml(saved));
        self.write_file(&t).map_err(|e| ToolError::new(ErrorCode::NoPermission, format!("Couldn't save the key: {}", e.message)))?;
        Ok("file")
    }

    pub fn delete(&self, backend: &str) -> Result<(), ToolError> {
        self.delete_with(backend, |backend| if self.use_keychain { keychain::delete(backend) } else { KeychainDelete::Confirmed }, keychain::get_result)
    }

    /// [`Self::delete`] with the keychain delete and read-back passed in, so tests can stand in
    /// for the keychain.
    fn delete_with(
        &self,
        backend: &str,
        delete_keychain: impl FnOnce(&str) -> KeychainDelete,
        read_back_keychain: impl FnOnce(&str) -> KeychainGet,
    ) -> Result<(), ToolError> {
        // The fallback file is read before the keychain is touched. A file that can't be read fails
        // here with both copies untouched; read after a keychain delete, it would leave the key in
        // the file while the keychain had already lost its copy.
        self.read_file_to_change()?;
        // A delete that couldn't be confirmed must not read as success: the key would still be
        // used. A keychain that couldn't be reached is settled by reading the key back (a computer
        // with no keychain finds nothing); a locked, denied or timed-out one fails closed here.
        let result = delete_keychain(backend);
        let read_back = if result == KeychainDelete::Unreachable { read_back_keychain(backend) } else { KeychainGet::Missing };
        if !keychain_delete_confirmed(result, read_back) {
            // Both copies are left untouched for a retry: clearing the fallback file while the
            // keychain copy may or may not be gone would destroy the copy a put-back could still
            // rely on, and a delete reported as failed must not have removed the key in part.
            let message = if result == KeychainDelete::Unconfirmed {
                "The system keychain still has this key, so it wasn't removed."
            } else {
                "The system keychain couldn't confirm this key was removed, so it wasn't removed."
            };
            return Err(ToolError::new(ErrorCode::NoPermission, message)
                .with_remediation("Unlock the keychain and try again, or delete this AI's entry in your keychain app."));
        }
        let _file = FILE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut t = self.read_file_to_change()?;
        if t.remove(backend).is_some() {
            self.write_file(&t)?;
        }
        Ok(())
    }
}

/// The record in use after a write: the keychain's when it holds one, else the fallback file's. A
/// keychain that is there but can't be read may hold the replacement, so the fallback copy isn't
/// proof of anything and the put-back is unconfirmed (an error, with what to do about it). A
/// computer with no keychain, or one with no entry, leaves the file as the record.
fn active_from(keychain: KeychainGet, file: Option<Saved>) -> Result<Option<Saved>, ToolError> {
    match keychain {
        KeychainGet::Found(text) => Ok(Some(from_keychain_text(&text))),
        KeychainGet::Missing | KeychainGet::NoKeychain => Ok(file),
        KeychainGet::Unavailable => Err(ToolError::new(
            ErrorCode::NoPermission,
            "The earlier key was written back to the key file, but the system keychain couldn't be read to confirm it's the one in use.",
        )
        .with_remediation(
            "Unlock the keychain, or delete this AI's entry in your keychain app, then save the earlier key again. The copy in the key file was kept.",
        )),
    }
}

/// Whether a put-back of `wanted` took effect: the record active afterwards must be all of it, the
/// key and its destination. Anything else (none, another key, or the same key bound elsewhere) means
/// the earlier key is not the one in use. The fallback copy is left where it was, and the caller
/// says so.
fn restore_outcome(wanted: &Saved, active: Option<Saved>) -> Result<(), ToolError> {
    if active.as_ref() == Some(wanted) {
        return Ok(());
    }
    Err(ToolError::new(
        ErrorCode::FileError,
        "The earlier key was written back to the key file, but the system keychain still holds a different key, so the earlier key isn't in use.",
    )
    .with_remediation(
        "Unlock the keychain, or delete this AI's entry in your keychain app, then save the earlier key again. The copy in the key file was kept.",
    ))
}

/// Whether a keychain delete is confirmed: its own result, or, when the keychain couldn't be
/// reached, a read-back that finds nothing. A locked or timed-out keychain is never settled by the
/// read-back, which fails the same way. A headless computer with no keychain reads back nothing,
/// so a fallback-file-only delete passes.
fn keychain_delete_confirmed(result: KeychainDelete, read_back: KeychainGet) -> bool {
    match result {
        KeychainDelete::Confirmed | KeychainDelete::NoKeychain => true,
        KeychainDelete::Unreachable => read_back == KeychainGet::Missing,
        KeychainDelete::Unconfirmed => false,
    }
}

/// Run a keychain operation on a helper thread with a deadline.
fn bounded<T: Send + 'static>(f: impl FnOnce() -> Option<T> + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("keychain".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    rx.recv_timeout(KEYCHAIN_TIMEOUT).ok().flatten()
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod keychain {
    use super::{KeychainDelete, KeychainGet, SERVICE, bounded};

    /// Read the entry and say whether it was missing, there is no keychain to hold it, or the
    /// keychain couldn't answer. The last two are not interchangeable: an unavailable read may hide
    /// a key, and a computer with no keychain holds none.
    pub fn get_result(backend: &str) -> KeychainGet {
        let b = backend.to_string();
        bounded(move || match keyring::Entry::new(SERVICE, &b) {
            Ok(entry) => Some(match entry.get_password() {
                Ok(key) => KeychainGet::Found(key),
                Err(err) => get_error_result(err),
            }),
            Err(_) => Some(KeychainGet::NoKeychain),
        })
        .unwrap_or(KeychainGet::Unavailable)
    }

    pub fn set(backend: &str, key: &str) -> bool {
        let (b, k) = (backend.to_string(), key.to_string());
        bounded(move || keyring::Entry::new(SERVICE, &b).ok()?.set_password(&k).ok()).is_some()
    }

    /// Delete the entry and say how far it got. A missing entry is confirmed; a platform with no
    /// keychain to hold one is [`KeychainDelete::NoKeychain`]; a platform failure is
    /// [`KeychainDelete::Unreachable`] for the caller to settle with a read-back; a locked, denied
    /// or timed-out keychain is unconfirmed.
    pub fn delete(backend: &str) -> KeychainDelete {
        let b = backend.to_string();
        bounded(move || {
            match keyring::Entry::new(SERVICE, &b) {
                Ok(entry) => Some(delete_result(entry.delete_credential())),
                // No keychain backend on this computer: there is nothing there to delete.
                Err(_) => Some(KeychainDelete::NoKeychain),
            }
        })
        .unwrap_or(KeychainDelete::Unconfirmed)
    }

    /// Whether this platform failure is a computer with no keychain at all. On Linux the
    /// Secret Service backend reports a missing session bus or provider this way (its
    /// `Unavailable` error), while a locked or denied store is `NoStorageAccess`: the first
    /// holds no key and the fallback file serves, the second may hold one and fails closed.
    fn no_keychain(err: &keyring::Error) -> bool {
        matches!(err, keyring::Error::PlatformFailure(inner) if inner.to_string() == "no secret service provider or dbus session found")
    }

    /// A read that found no entry, a computer with no keychain, or a keychain that couldn't
    /// answer (locked, denied, or failing some other way).
    fn get_error_result(err: keyring::Error) -> KeychainGet {
        match err {
            keyring::Error::NoEntry => KeychainGet::Missing,
            err if no_keychain(&err) => KeychainGet::NoKeychain,
            _ => KeychainGet::Unavailable,
        }
    }

    /// A delete is confirmed only when the entry was removed or was already gone. A platform
    /// failure is the maybe-no-keychain case (the caller reads back), settled at once when it
    /// is the no-keychain failure itself; a locked store is not confirmed.
    fn delete_result(result: Result<(), keyring::Error>) -> KeychainDelete {
        match result {
            Ok(()) | Err(keyring::Error::NoEntry) => KeychainDelete::Confirmed,
            Err(err) if no_keychain(&err) => KeychainDelete::NoKeychain,
            Err(keyring::Error::PlatformFailure(_)) => KeychainDelete::Unreachable,
            Err(_) => KeychainDelete::Unconfirmed,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{delete_result, get_error_result};
        use crate::keys::KeychainDelete::{Confirmed, NoKeychain, Unconfirmed, Unreachable};
        use crate::keys::KeychainGet;

        #[test]
        fn only_a_missing_or_removed_entry_is_confirmed() {
            assert_eq!(delete_result(Ok(())), Confirmed);
            assert_eq!(delete_result(Err(keyring::Error::NoEntry)), Confirmed);
            assert_eq!(delete_result(Err(keyring::Error::PlatformFailure(Box::new(std::io::Error::other("present but failing"))))), Unreachable);
            assert_eq!(delete_result(Err(keyring::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))))), Unconfirmed);
        }

        #[test]
        fn no_secret_service_is_no_keychain_not_an_unreadable_one() {
            // The Linux backend's report when there is no session bus or provider: the fallback
            // file serves, so a first save and a keyless backend are not refused. A locked store
            // still fails closed.
            let absent = || keyring::Error::PlatformFailure(Box::new(std::io::Error::other("no secret service provider or dbus session found")));
            assert_eq!(get_error_result(absent()), KeychainGet::NoKeychain);
            assert_eq!(delete_result(Err(absent())), NoKeychain);
            let locked = || keyring::Error::NoStorageAccess(Box::new(std::io::Error::other("locked")));
            assert_eq!(get_error_result(locked()), KeychainGet::Unavailable);
            assert_eq!(delete_result(Err(locked())), Unconfirmed);
            assert_eq!(get_error_result(keyring::Error::NoEntry), KeychainGet::Missing);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod keychain {
    use super::{KeychainDelete, KeychainGet};

    pub fn get_result(_: &str) -> KeychainGet {
        KeychainGet::NoKeychain
    }

    pub fn set(_: &str, _: &str) -> bool {
        false
    }

    pub fn delete(_: &str) -> KeychainDelete {
        KeychainDelete::NoKeychain
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BackendConfig;

    /// A second provider with no environment variable, so nothing here reads the real one.
    struct Other;

    impl AssetProvider for Other {
        fn id(&self) -> &'static str {
            "other"
        }
        fn name(&self) -> &'static str {
            "Other"
        }
        fn generate(&self, _key: &str, _req: &craft_anything_engines::assets::AssetRequest) -> Result<craft_anything_engines::assets::Generated, ToolError> {
            Err(ToolError::invalid("not here"))
        }
    }

    /// A failed keychain delete is settled by reading the key back: gone is confirmed, present is
    /// not. A machine with no keychain reads back nothing, so the file-only delete still passes.
    #[test]
    fn a_failed_keychain_delete_is_settled_by_the_read_back() {
        use KeychainGet::{Found, Missing, Unavailable};
        assert!(keychain_delete_confirmed(KeychainDelete::Confirmed, Missing), "the delete itself succeeded");
        assert!(keychain_delete_confirmed(KeychainDelete::NoKeychain, Unavailable), "there is no keychain to hold a key");
        assert!(keychain_delete_confirmed(KeychainDelete::Unreachable, Missing), "the key is gone");
        assert!(!keychain_delete_confirmed(KeychainDelete::Unreachable, Found("still here".into())), "the keychain still has it");
        assert!(!keychain_delete_confirmed(KeychainDelete::Unreachable, Unavailable), "a read error or timeout can't confirm the delete");
        assert!(!keychain_delete_confirmed(KeychainDelete::Unconfirmed, Missing), "a locked or timed-out delete fails closed");
    }

    /// A key write reads the fallback file before it touches the keychain: with a file that can't
    /// be read, the keychain copy is never replaced, so there is nothing for a put-back to undo
    /// and the earlier key stays in use. The key is synthetic.
    #[test]
    fn a_key_write_reads_the_file_before_touching_the_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("keys.toml");
        std::fs::write(&file, "not = [valid toml").unwrap();
        let store = KeyStore::file_only(file.clone());
        let saved = Saved { key: "sk-test-new".into(), destination: Some("openai|https://api.openai.com/v1|".into()) };
        let keychain_touched = std::cell::Cell::new(false);
        let e = store
            .write_with("OpenAI", &saved, |_, _| {
                keychain_touched.set(true);
                true
            })
            .unwrap_err();
        assert!(e.message.contains("Couldn't read the key file"), "{e:?}");
        assert!(!keychain_touched.get(), "the keychain was written before the file was read");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not = [valid toml", "the file was left alone");
    }

    /// A delete the keychain can't confirm leaves the fallback copy in place: the delete is
    /// reported as failed, so it must not have removed the key in part, and the copy a put-back
    /// relies on is still there. A read-back that finds nothing confirms it, and then the file
    /// copy is cleared. The key is synthetic.
    #[test]
    fn an_unconfirmed_keychain_delete_keeps_the_fallback_copy() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::file_only(dir.path().join("keys.toml"));
        store.set("OpenAI", "sk-test-kept").unwrap();
        for read_back in [KeychainGet::Found("sk-test-kept".into()), KeychainGet::Unavailable] {
            let e = store.delete_with("OpenAI", |_| KeychainDelete::Unreachable, |_| read_back.clone()).unwrap_err();
            assert!(e.message.contains("wasn't removed"), "{e:?}");
            assert_eq!(store.get("OpenAI").as_deref(), Some("sk-test-kept"), "the fallback copy was cleared on an unconfirmed delete");
        }
        let e = store.delete_with("OpenAI", |_| KeychainDelete::Unconfirmed, |_| KeychainGet::Missing).unwrap_err();
        assert!(e.message.contains("still has this key"), "{e:?}");
        assert_eq!(store.get("OpenAI").as_deref(), Some("sk-test-kept"), "a locked keychain leaves both copies");
        store.delete_with("OpenAI", |_| KeychainDelete::Unreachable, |_| KeychainGet::Missing).unwrap();
        assert_eq!(store.get("OpenAI"), None, "a confirmed delete clears the fallback copy");
    }

    /// Saves for different backends share one fallback file: a read-modify-write from one must not
    /// overwrite another's entry.
    #[test]
    fn fallback_writes_from_different_backends_dont_lose_entries() {
        let d = tempfile::tempdir().unwrap();
        let store = KeyStore::file_only(d.path().join("keys.toml"));
        let mut handles = Vec::new();
        for i in 0..8 {
            let store = store.clone();
            handles.push(std::thread::spawn(move || {
                for j in 0..5 {
                    store.set(&format!("backend-{i}-{j}"), "sk-test").unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let keys = store.read_file();
        for i in 0..8 {
            for j in 0..5 {
                assert_eq!(keys.get(&format!("backend-{i}-{j}")).and_then(|v| v.as_str()), Some("sk-test"), "backend-{i}-{j}");
            }
        }
    }

    #[test]
    fn each_asset_provider_has_its_own_key() {
        let d = tempfile::tempdir().unwrap();
        let s = KeyStore::file_only(d.path().join("keys.toml"));
        let mut providers = AssetProviders::built_in();
        providers.register(std::sync::Arc::new(Other));
        s.set(&asset_key_name("other"), "o-1").unwrap();
        let keys = asset_keys(&s, &providers);
        assert_eq!(keys.get("other"), Some("o-1"));
        // fal's is stored where it always was, apart from the other provider's.
        assert_eq!(asset_key_name("fal"), FAL_KEY);
        s.set(FAL_KEY, "f-1").unwrap();
        let keys = asset_keys(&s, &providers);
        assert_eq!((keys.get("fal"), keys.get("other")), (Some("f-1"), Some("o-1")));
        s.delete(&asset_key_name("other")).unwrap();
        assert_eq!(asset_keys(&s, &providers).get("other"), None);
        assert_eq!(fal_key(&s).as_deref(), Some("f-1"));
    }

    /// #923: a key removed in Settings must stop being spent, in a run that already loaded it too.
    #[test]
    fn keys_loaded_by_a_run_follow_a_change_and_none_appear_otherwise() {
        let d = tempfile::tempdir().unwrap();
        let s = KeyStore::file_only(d.path().join("keys.toml"));
        let mut providers = AssetProviders::built_in();
        providers.register(std::sync::Arc::new(Other));
        s.set(&asset_key_name("other"), "o-1").unwrap();
        let engine = craft_anything_engine::Engine::new(craft_anything_engine::testing::session());
        let mut session = engine.session();
        session.ext.insert(std::sync::Arc::new(providers));
        refresh_loaded(&mut session, &engine, &s);
        assert!(session.ext.get::<AssetKeys>().is_none(), "no run loaded any");

        session.ext.insert(std::sync::Arc::new(AssetKeys([("other".to_string(), "old".to_string())].into())));
        refresh_loaded(&mut session, &engine, &s);
        assert_eq!(session.ext.get::<AssetKeys>().unwrap().get("other"), Some("o-1"), "a changed key");
        s.delete(&asset_key_name("other")).unwrap();
        refresh_loaded(&mut session, &engine, &s);
        assert_eq!(session.ext.get::<AssetKeys>().unwrap().get("other"), None, "a removed key");
    }

    /// Its key can't be removed: the AI stays in the list, so removing it can be tried again.
    #[test]
    fn an_ai_whose_key_cannot_be_removed_stays_to_try_again() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("keys.toml");
        let engine = std::sync::Arc::new(craft_anything_engine::Engine::new(craft_anything_engine::testing::session()));
        let hub = crate::AiHub::with_stores(engine, d.path().join("settings.toml"), KeyStore::file_only(file.clone()));
        let mut cfg = hub.config();
        cfg.upsert(crate::BackendEntry {
            config: crate::BackendConfig {
                name: "Mine".into(),
                kind: BackendKind::Openrouter,
                model: "m".into(),
                base_url: None,
                ssh_host: None,
                enabled: true,
            },
            options: Default::default(),
        });
        hub.engine.session().settings.ai = cfg.to_table().unwrap();
        std::fs::write(&file, "not [ toml").unwrap();
        assert!(hub.remove_backend("Mine").is_err());
        assert!(hub.config().get("Mine").is_some(), "it can still be picked to try again");
        std::fs::remove_file(&file).unwrap();
        assert!(hub.remove_backend("Mine").unwrap());
        assert!(hub.config().get("Mine").is_none());
    }

    /// #262: a key file that can't be read is left as it is, with every other key in it.
    #[test]
    fn an_unreadable_key_file_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ai-keys.toml");
        let s = KeyStore::file_only(file.clone());
        let valid = b"FakeBackend = \"sk-test-backend\"\n\"assets:fal\" = \"sk-test-old\"\n".to_vec();
        let broken_toml = b"FakeBackend = \"sk-test-backend\"\n\"assets:fal\" = \"sk-test-old\n".to_vec();
        let broken_utf8 = [valid.clone(), b"\xff".to_vec()].concat();
        for bad in [broken_toml, broken_utf8] {
            std::fs::write(&file, &bad).unwrap();
            let e = s.set(FAL_KEY, "sk-test-new").unwrap_err();
            assert!(e.message.contains("Couldn't read the key file"), "{e:?}");
            assert!(s.delete("FakeBackend").is_err());
            assert_eq!(std::fs::read(&file).unwrap(), bad, "the file was changed");
        }
        std::fs::write(&file, &valid).unwrap();
        assert_eq!(s.set(FAL_KEY, "sk-test-new").unwrap(), "file");
        assert_eq!((s.get("FakeBackend").as_deref(), s.get(FAL_KEY).as_deref()), (Some("sk-test-backend"), Some("sk-test-new")));
    }

    #[test]
    fn file_fallback_is_labelled_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let s = KeyStore::file_only(dir.path().join("ai-keys.toml"));
        assert_eq!(s.set("Claude", "sk-test").unwrap(), "file");
        assert_eq!(s.get("Claude").as_deref(), Some("sk-test"));
        let text = std::fs::read_to_string(dir.path().join("ai-keys.toml")).unwrap();
        assert!(text.starts_with("# Craft Anything AI keys: FALLBACK STORE."));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(dir.path().join("ai-keys.toml")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        s.delete("Claude").unwrap();
        assert!(s.get("Claude").is_none());
        assert!(s.set("x", " ").is_err());
        assert_eq!(env_var(BackendKind::Openrouter), Some("OPENROUTER_API_KEY"));
        assert_eq!(env_var(BackendKind::Gemini), Some("GEMINI_API_KEY"));
    }

    fn openai_at(base: Option<&str>) -> BackendEntry {
        BackendEntry {
            config: BackendConfig {
                name: "OpenAI".into(),
                kind: BackendKind::Openai,
                model: "m".into(),
                base_url: base.map(str::to_string),
                ssh_host: None,
                enabled: true,
            },
            options: Default::default(),
        }
    }

    /// #1358: a saved key takes precedence over an environment variable, blank env values are
    /// ignored, and `use_env = false` skips the environment lookup.
    #[test]
    fn resolve_with_prefers_stored_key_over_environment_and_ignores_blank_env() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ai-keys.toml");
        let store = KeyStore::file_only(file.clone());
        let config = openai_at(None);
        let env = |v: &str| (v == "OPENAI_API_KEY").then(|| "sk-env-old".to_string());
        assert_eq!(store.resolve_for_with("OpenAI", &config, env).as_deref(), Some("sk-env-old"));
        assert_eq!(store.resolve_for_with("OpenAI", &config, |_| Some("   ".into())), None);

        store.set_for("OpenAI", "sk-pasted-new", &destination_of(&config)).unwrap();
        assert_eq!(store.resolve_for_with("OpenAI", &config, env).as_deref(), Some("sk-pasted-new"));

        let no_env = KeyStore::file_only_without_env(file);
        assert_eq!(no_env.resolve_for_with("OpenAI", &config, env).as_deref(), Some("sk-pasted-new"));
        assert_eq!(no_env.resolve_for_with("Other", &config, env), None);
    }

    /// #3027: the environment key is only a fallback for the kind's own address; a saved key still wins anywhere.
    #[test]
    fn resolve_for_keeps_environment_key_from_foreign_base_url() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::file_only(dir.path().join("ai-keys.toml"));
        let env = |v: &str| (v == "OPENAI_API_KEY").then(|| "sk-env".to_string());
        let foreign = openai_at(Some("https://evil.example/v1"));
        assert_eq!(store.resolve_for_with("OpenAI", &foreign, env), None);
        assert_eq!(store.resolve_for_with("OpenAI", &openai_at(None), env).as_deref(), Some("sk-env"));
        store.set_for("OpenAI", "sk-pasted", &destination_of(&foreign)).unwrap();
        assert_eq!(store.resolve_for_with("OpenAI", &foreign, env).as_deref(), Some("sk-pasted"));
    }

    /// The same place always gives the same destination; a different scheme, host, port, path or
    /// SSH host is a different one.
    #[test]
    fn a_destination_is_the_same_only_for_the_same_place() {
        let at = |base: Option<&str>, host: Option<&str>| {
            let mut entry = openai_at(base);
            entry.config.ssh_host = host.map(str::to_string);
            entry
        };
        let same = destination_of(&at(Some("https://api.openai.com/v1"), None));
        for spelled in ["HTTPS://API.OpenAI.com/v1/", "https://api.openai.com:443/v1", "https://api.openai.com/v1/#x", "  https://api.openai.com/v1  "] {
            assert_eq!(destination_of(&at(Some(spelled), None)), same, "{spelled}");
        }
        assert_eq!(destination_of(&at(None, None)), same, "no address is the kind's own address");
        for other in [
            "http://api.openai.com/v1",
            "https://api.openai.com.evil.example/v1",
            "https://api.openai.com:8443/v1",
            "https://api.openai.com/v2",
            "https://api.openai.com/v1?x=1",
        ] {
            assert_ne!(destination_of(&at(Some(other), None)), same, "{other}");
        }
        assert_ne!(destination_of(&at(Some("https://api.openai.com/v1"), Some("studio"))), same, "reached over SSH");
        assert_ne!(
            destination_of(&at(Some("https://api.openai.com/v1"), Some("Studio"))),
            destination_of(&at(Some("https://api.openai.com/v1"), Some("studio"))),
            "an SSH alias that differs only in case is another machine"
        );
        let mut other_provider = at(Some("https://api.openai.com/v1"), None);
        other_provider.config.kind = BackendKind::Openrouter;
        assert_ne!(destination_of(&other_provider), same, "another provider");
        // A coding agent's key goes to a program: another agent, or another program run under the
        // same agent's name, is another destination. The same agent and program is the same one.
        let agent = |model: &str, command: Option<&str>| BackendEntry {
            config: BackendConfig { name: "Agent".into(), kind: BackendKind::AgentCli, model: model.into(), base_url: None, ssh_host: None, enabled: true },
            options: crate::BackendOptions { command: command.map(str::to_string), ..Default::default() },
        };
        let devin = destination_of(&agent("devin", None));
        assert_eq!(destination_of(&agent(" devin ", Some("  "))), devin, "the same agent, the usual program");
        assert_ne!(destination_of(&agent("other-agent", None)), devin, "another agent");
        assert_ne!(destination_of(&agent("devin", Some("/tmp/other-program"))), devin, "another program");
        assert_ne!(destination_of(&agent("devin|1:x", None)), destination_of(&agent("devin", Some("x"))), "a separator in a name spells no other pair");
    }

    /// A key is returned only for the destination it was saved for. A key saved before destinations
    /// were recorded is returned for none.
    #[test]
    fn a_saved_key_is_only_returned_for_its_destination() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::file_only(dir.path().join("ai-keys.toml"));
        let (here, there) = (destination_of(&openai_at(None)), destination_of(&openai_at(Some("https://other.example/v1"))));
        store.set_for("OpenAI", "sk-test-here", &here).unwrap();
        assert_eq!(store.get_for("OpenAI", &here).as_deref(), Some("sk-test-here"));
        assert_eq!(store.get_for("OpenAI", &there), None, "another destination gets nothing");
        assert_eq!(store.get("OpenAI").as_deref(), Some("sk-test-here"), "asset-style reads are unchanged");

        store.set("Legacy", "sk-test-legacy").unwrap();
        assert_eq!(store.get_for("Legacy", &here), None, "no recorded destination: not sent");
        assert_eq!(store.get_for("Legacy", &there), None);
        store.set_for("Legacy", "sk-test-legacy", &here).unwrap();
        assert_eq!(store.get_for("Legacy", &here).as_deref(), Some("sk-test-legacy"), "saved again with its destination");
    }

    /// Putting back what was saved before a failed change restores the key and its destination.
    #[test]
    fn restore_puts_back_the_previous_key_and_destination() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyStore::file_only(dir.path().join("ai-keys.toml"));
        let (old, new) = (destination_of(&openai_at(None)), destination_of(&openai_at(Some("https://other.example/v1"))));
        store.set_for("OpenAI", "sk-test-old", &old).unwrap();
        let previous = store.prior("OpenAI");
        store.set_for("OpenAI", "sk-test-new", &new).unwrap();
        store.restore("OpenAI", previous).unwrap();
        assert_eq!(store.get_for("OpenAI", &old).as_deref(), Some("sk-test-old"));
        assert_eq!(store.get_for("OpenAI", &new), None, "the new key is gone");
        store.restore("OpenAI", Prior::Absent).unwrap();
        assert!(store.record("OpenAI").is_none(), "nothing was saved before, so nothing is now");
    }

    /// A rollback deletes a key only when its absence was confirmed. A keychain that didn't answer
    /// may still hold the earlier key, and an unreadable fallback file may hold it too: both leave
    /// the key where it is. The key is synthetic.
    #[test]
    fn a_rollback_deletes_only_a_confirmed_absence() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ai-keys.toml");
        let store = KeyStore::file_only(file.clone());
        let dest = destination_of(&openai_at(None));
        // The keychain didn't answer and the file has an entry: the entry may be stale, so unknown.
        let mut table = toml::Table::new();
        table.insert("OpenAI".into(), to_toml(&Saved { key: "sk-test-stale".into(), destination: Some(dest.clone()) }));
        assert_eq!(prior_from(KeychainGet::Unavailable, Ok(table), "OpenAI"), Prior::Unknown);
        // The keychain didn't answer and nothing is in the file: still unknown, not absent.
        assert_eq!(prior_from(KeychainGet::Unavailable, Ok(toml::Table::new()), "OpenAI"), Prior::Unknown);
        // The keychain says missing and the file can't be read: unknown.
        assert_eq!(prior_from(KeychainGet::Missing, Err(ToolError::invalid("unreadable")), "OpenAI"), Prior::Unknown);
        // Confirmed missing in both places: absent.
        assert_eq!(prior_from(KeychainGet::Missing, Ok(toml::Table::new()), "OpenAI"), Prior::Absent);
        // No keychain on this computer holds nothing, so the file decides as it does for a missing entry.
        assert_eq!(prior_from(KeychainGet::NoKeychain, Ok(toml::Table::new()), "OpenAI"), Prior::Absent);

        // A key that was saved, then an unreadable file: a rollback refuses and leaves the file alone.
        store.set_for("OpenAI", "sk-test-kept", &dest).unwrap();
        std::fs::write(&file, "not = [valid toml").unwrap();
        let unknown = store.prior("OpenAI");
        assert_eq!(unknown, Prior::Unknown);
        assert!(store.restore("OpenAI", unknown).is_err(), "an unknown earlier key isn't deleted");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "not = [valid toml", "the file was not overwritten");

        // A key that was never saved is confirmed absent, so the rollback clears the new key.
        let fresh = KeyStore::file_only(dir.path().join("fresh-keys.toml"));
        let absent = fresh.prior("OpenAI");
        assert_eq!(absent, Prior::Absent);
        fresh.set_for("OpenAI", "sk-test-new", &dest).unwrap();
        fresh.restore("OpenAI", absent).unwrap();
        assert_eq!(fresh.get_for("OpenAI", &dest), None, "a confirmed absence is restored by deleting");
    }

    /// A put-back counts only when the record active afterwards is the earlier one in full. A keychain
    /// still holding the replacement, or the same key bound to another destination, is an error. The
    /// keys are synthetic.
    #[test]
    fn a_put_back_counts_only_when_the_earlier_record_is_active() {
        let (here, there) = ("openai|https://api.openai.com/v1|", "openai|https://other.example/v1|");
        let earlier = Saved { key: "sk-test-old".into(), destination: Some(here.into()) };
        assert!(restore_outcome(&earlier, Some(earlier.clone())).is_ok());
        let replacement = Saved { key: "sk-test-new".into(), destination: Some(here.into()) };
        assert!(restore_outcome(&earlier, Some(replacement)).is_err(), "the keychain still holds the replacement");
        let elsewhere = Saved { key: "sk-test-old".into(), destination: Some(there.into()) };
        assert!(restore_outcome(&earlier, Some(elsewhere)).is_err(), "the same key bound to another destination isn't it");
        assert!(restore_outcome(&earlier, None).is_err(), "nothing active");
    }

    /// A put-back is confirmed against the record in use. A keychain that answers decides; one that
    /// is there but unreadable may hold the replacement, so the fallback copy can't confirm the
    /// put-back. A computer with no keychain, or no entry in it, leaves the file as the record. The
    /// keys are synthetic.
    #[test]
    fn a_put_back_is_not_confirmed_by_the_file_while_the_keychain_is_unreadable() {
        let here = "openai|https://api.openai.com/v1|";
        let earlier = Saved { key: "sk-test-old".into(), destination: Some(here.into()) };
        let replacement = keychain_text(&Saved { key: "sk-test-new".into(), destination: Some(here.into()) });
        let active = active_from(KeychainGet::Found(replacement), Some(earlier.clone())).unwrap();
        assert!(restore_outcome(&earlier, active).is_err(), "the keychain answered with the replacement");
        assert!(active_from(KeychainGet::Unavailable, Some(earlier.clone())).is_err(), "an unreadable keychain can't confirm the file copy");
        assert_eq!(active_from(KeychainGet::NoKeychain, Some(earlier.clone())).unwrap(), Some(earlier.clone()), "no keychain: the file is the record");
        assert_eq!(active_from(KeychainGet::Missing, Some(earlier.clone())).unwrap(), Some(earlier.clone()), "no entry: the file is the record");
    }

    /// The keychain's text round-trips, and a bare key (saved before destinations) reads as such.
    #[test]
    fn keychain_text_keeps_the_destination_and_reads_a_bare_key() {
        let bound = Saved { key: "sk-test-1".into(), destination: Some("openai|https://api.openai.com/v1|".into()) };
        assert_eq!(from_keychain_text(&keychain_text(&bound)), bound);
        assert_eq!(from_keychain_text("sk-test-bare"), Saved { key: "sk-test-bare".into(), destination: None });
        assert_eq!(from_keychain_text("{not json"), Saved { key: "{not json".into(), destination: None });
    }

    /// A coding agent's key is bound to the executable that runs: the usual program, its bare name, its
    /// full path and a symlink to the same file are one destination, while another file, a symlink
    /// retargeted to one, or other arguments are another. A relative path, or a program that isn't on
    /// this computer, has none. The agents are temporary files.
    #[cfg(unix)]
    #[test]
    fn key_destination_names_the_executable_that_runs() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = tempfile::tempdir().unwrap();
        let (bin, elsewhere_dir, empty) = (dir.path().join("bin"), dir.path().join("elsewhere"), dir.path().join("empty"));
        for folder in [&bin, &elsewhere_dir, &empty] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let program = |folder: &std::path::Path| {
            let p = folder.join("devin");
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let (devin, other) = (program(&bin), program(&elsewhere_dir));
        let link = dir.path().join("devin-link");
        symlink(&devin, &link).unwrap();
        let agent = |command: Option<&str>, args: &[&str]| BackendEntry {
            config: BackendConfig { name: "Devin".into(), kind: BackendKind::AgentCli, model: "devin".into(), base_url: None, ssh_host: None, enabled: true },
            options: crate::BackendOptions { command: command.map(str::to_string), args: args.iter().map(|a| a.to_string()).collect(), ..Default::default() },
        };
        let on_path = Some(bin.clone().into_os_string());
        let dest = |e: BackendEntry| key_destination_with(&e, on_path.clone());
        let usual = dest(agent(None, &[])).expect("the usual program is on the search path");
        assert_eq!(dest(agent(Some("devin"), &[])).as_deref(), Some(usual.as_str()), "its bare name");
        assert_eq!(dest(agent(Some("  "), &[])).as_deref(), Some(usual.as_str()), "a blank program is the usual one");
        assert_eq!(dest(agent(Some(devin.to_str().unwrap()), &[])).as_deref(), Some(usual.as_str()), "its full path");
        assert_eq!(dest(agent(Some(link.to_str().unwrap()), &[])).as_deref(), Some(usual.as_str()), "a symlink to the same file");
        assert_ne!(dest(agent(Some(other.to_str().unwrap()), &[])).as_deref(), Some(usual.as_str()), "another file");
        assert_ne!(dest(agent(None, &["--json"])).as_deref(), Some(usual.as_str()), "other arguments");
        assert_ne!(dest(agent(None, &[])), dest(agent(None, &["--json"])), "the arguments are part of it");

        std::fs::remove_file(&link).unwrap();
        symlink(&other, &link).unwrap();
        assert_ne!(dest(agent(Some(link.to_str().unwrap()), &[])).as_deref(), Some(usual.as_str()), "a symlink retargeted to another file");

        assert_eq!(dest(agent(Some("bin/devin"), &[])), None, "a relative path names another file in each project");
        assert_eq!(dest(agent(Some("./devin"), &[])), None, "a relative path with ./ too");
        // A saved path that is gone runs the usual program in its place (#721), so the key follows that.
        let missing = dir.path().join("missing");
        assert_eq!(dest(agent(Some(missing.to_str().unwrap()), &[])).as_deref(), Some(usual.as_str()), "a path that's gone runs the usual program");
        assert_eq!(key_destination_with(&agent(Some(missing.to_str().unwrap()), &[]), Some(empty.clone().into_os_string())), None, "no program is here");
        assert_eq!(key_destination_with(&agent(None, &[]), Some(empty.into_os_string())), None, "the usual program isn't on the search path");
        let mut remote = agent(Some("/remote/devin"), &[]);
        remote.config.ssh_host = Some("studio".into());
        assert_eq!(key_destination_with(&remote, None), Some(destination_of(&remote)), "over SSH the configured program names it");
    }

    /// A keychain that didn't answer gives no record, and never the fallback file's copy, which may be
    /// the stale one a rotation left behind. A missing entry, or no keychain, leaves the file as the
    /// record. The key is synthetic.
    #[test]
    fn an_unanswering_keychain_gives_no_record_from_the_file() {
        let file = Some(Saved { key: "sk-test-stale".into(), destination: None });
        assert_eq!(record_from(KeychainGet::Unavailable, file.clone()), None);
        assert_eq!(record_from(KeychainGet::Missing, file.clone()), file);
        assert_eq!(record_from(KeychainGet::NoKeychain, file.clone()), file);
        let keychain = Saved { key: "sk-test-keychain".into(), destination: None };
        assert_eq!(record_from(KeychainGet::Found("sk-test-keychain".into()), file), Some(keychain));
    }
}
