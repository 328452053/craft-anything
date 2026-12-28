//! The MCP boundary for automation roots: every file path a tool call names is checked against the
//! roots before the tool runs (and before any consent prompt).
//!
//! How a value is found: an object key that names a path (the lists below, and keys ending in one of
//! [`PATH_SUFFIXES`]) is checked, and so is every path under it, through arrays and objects. The
//! values checked are strings. A value that looks absolute (`/`, `X:\`, `X:/`, `\\`) is always
//! checked. A relative value is resolved against the server's working directory, except where the
//! tool resolves it somewhere else (see [`relative_is_elsewhere`]). The `build_*` tools confine their
//! own paths to the project, so their values are not checked here at all (see [`PROJECT_CONFINED_PREFIXES`]).
//! An inline `source` script, or an evidence id in `source`, is not a path and is not checked.
//!
//! Which way: an output key (`output`, `save_as`, ...) needs the write root. An input key needs a
//! read root. Any other path key needs a read root, and also the write root when the tool writes
//! (its effects include `WRITES_FILESYSTEM` or `MUTATES_PROJECT`). The overrides in
//! [`KEY_ACCESS`] settle the few that the key alone doesn't.
//!
//! Not checked, by design: `command`, `args` and other shell text (consent-gated tools run what the
//! person approved, and the roots bound the file arguments, not that shell); URLs and device ids
//! (`device_path` is on the phone); `unit_path`, `parent_unit_path` and `module_path` (names inside
//! a decompiler's project, not files); `image` (a web address or a project picture named by the
//! model); the `resources/read` URIs (`evidence://` is in memory, `investigation://` comes from the
//! project's own files). Residuals are listed in the pull request.

use craft_anything_engine::Effects;
use craft_anything_engine::ToolSpec;
use craft_anything_engine::automation::{Access, AutomationRoots};
use craft_anything_evidence::{ErrorCode, ToolError, is_evidence_id};
use serde_json::{Map, Value, json};
use std::path::Path;

/// Keys that name a path the tool writes to.
const OUTPUT_KEYS: &[&str] = &["output", "output_directory", "output_dir", "out", "save_as", "destination", "dest", "backup", "ui_tree"];

/// Keys that name a path the tool reads from, whether or not it also writes.
const INPUT_KEYS: &[&str] = &[
    "input",
    "input_path",
    "archive",
    "program",
    "executable",
    "application_executable",
    "pictures",
    "xml_files",
    "local_path",
    "apk_path",
    "source",
    "source_path",
    "source_paths",
    "watched_paths",
    "working_directory",
    "cwd",
    "roots",
    "js_glue_files",
    "additional_paths",
    "capture_path",
    "source_map_path",
    "script_path",
    "older_bundle",
    "newer_bundle",
    "left_path",
    "right_path",
    "members",
];

/// Keys that name a path, besides those in [`OUTPUT_KEYS`], [`INPUT_KEYS`] and the ones ending in
/// [`PATH_SUFFIXES`]. `path` is the target or the file a tool takes, whichever way it goes.
const PATH_KEYS: &[&str] = &["path", "paths", "file", "files", "dir", "dirs", "directory", "folder", "project", "projects_dir"];

/// Suffixes of keys that name a path (`capture_path`, `skills_dir`, `js_glue_files`, ...).
const PATH_SUFFIXES: &[&str] = &["_path", "_paths", "_dir", "_dirs", "_file", "_files", "_folder", "_roots", "_root", "_directory"];

/// Keys that end in a path suffix or are path-like, but name something else. Not checked:
/// `unit_path` and `parent_unit_path` are JEB's names for code units, `module_path` a module of an
/// app, `path_id` an id, and `device_path` a path on a connected phone; `root` is the `$top` entry
/// name in `apple_*` tools. Keep this list in sync with the tool evidence in the pull request.
const NOT_PATHS: &[&str] = &["unit_path", "parent_unit_path", "module_path", "path_id", "device_path", "root"];

/// Keys whose bare name (no separator) is looked up on the search path, not a file: a bare relative
/// `program` is found on PATH, so it isn't checked against the working directory.
const PATH_LOOKUP_KEYS: &[&str] = &["program", "executable", "application_executable"];

/// Per-tool, per-key direction where the key alone doesn't decide it. Each entry names a real
/// tool; a test checks that.
const KEY_ACCESS: &[(&str, &str, Direction)] = &[
    ("core_evidence_export", "path", Direction::Write),
    ("core_evidence_import", "path", Direction::Read),
    ("core_report_save", "path", Direction::Write),
    ("core_report_write", "path", Direction::Write),
    ("native_source_folder_write", "folder", Direction::Write),
];

/// Tools that confine their own path values to the project, so the boundary doesn't check them at all.
/// A `build_*` tool reads its paths relative to the project (`build_file_read` takes `app/src/main.rs`),
/// and it also takes a root-style absolute spelling of the same thing (`/app/src/main.rs`). Its
/// `in_project` remap resolves either one inside the project, and refuses anything that lands
/// outside it (`/etc/hosts` included). The project, its inbox and the inbox's parent (the builder's workspace) are
/// startup-checked inside the roots, so a path the tool accepts is inside the roots transitively. Checking the absolute
/// spelling here would refuse a valid root-style path, which is why these tools are exempt.
const PROJECT_CONFINED_PREFIXES: &[&str] = &["build_"];

/// Keys whose relative value is a name the tool resolves itself, not a file in the working
/// directory: `members` (assembly member names), `save_as` (a path inside the app folder), and
/// `file` in the archive tools (a member of the archive named by `path`). An absolute value under
/// these keys is still checked.
const RELATIVE_NAME_KEYS: &[&str] = &["members", "save_as", "file"];

/// Tools whose `file` key names a member of the archive in their `path` (see [`RELATIVE_NAME_KEYS`]).
const ARCHIVE_TOOL_PREFIXES: &[&str] = &["game_archives_", "game_pak_", "game_iostore_", "game_unity_", "game_unreal_sound_", "game_unreal_texture_"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Read,
    Write,
    Both,
}

/// The most nested value this checks. Deeper arguments are refused, since a path past the limit
/// would go unchecked.
const MAX_DEPTH: usize = 32;
/// The most values this walks. More is refused for the same reason.
const MAX_NODES: usize = 10_000;

/// Refuse `args` for `tool` if a path in them is outside the roots. `tool` is `None` for an id the
/// registry doesn't know; the engine refuses that call itself.
pub(crate) fn check_arguments(roots: &AutomationRoots, tool: Option<&ToolSpec>, args: &Value) -> Result<(), ToolError> {
    let Some(tool) = tool else { return Ok(()) };
    let mut walk = Walk { roots, tool, nodes: 0 };
    walk.value(args, "", 0)
}

struct Walk<'a> {
    roots: &'a AutomationRoots,
    tool: &'a ToolSpec,
    nodes: usize,
}

impl Walk<'_> {
    fn value(&mut self, value: &Value, pointer: &str, depth: usize) -> Result<(), ToolError> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(ToolError::invalid("The arguments are too large or too deeply nested to check their file paths.")
                .with_remediation("Send fewer or smaller arguments, or split the call."));
        }
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    if key == "source" && source_is_not_a_path(map, child) {
                        continue;
                    }
                    let child_pointer = format!("{pointer}/{}", escape(key));
                    if is_path_key(key) {
                        self.path_value(key, child, &child_pointer, depth + 1)?;
                    } else {
                        self.value(child, &child_pointer, depth + 1)?;
                    }
                }
                Ok(())
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.value(item, &format!("{pointer}/{i}"), depth + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The value under a path key: a string is checked, an array's strings are each checked, and an
    /// object or nested array is walked as usual.
    fn path_value(&mut self, key: &str, value: &Value, pointer: &str, depth: usize) -> Result<(), ToolError> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(ToolError::invalid("The arguments are too large or too deeply nested to check their file paths.")
                .with_remediation("Send fewer or smaller arguments, or split the call."));
        }
        match value {
            Value::String(text) => self.check(key, text, pointer),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    let item_pointer = format!("{pointer}/{i}");
                    match item {
                        Value::String(text) => self.check(key, text, &item_pointer)?,
                        other => self.value(other, &item_pointer, depth + 1)?,
                    }
                }
                Ok(())
            }
            other => self.value(other, pointer, depth + 1),
        }
    }

    fn check(&self, key: &str, text: &str, pointer: &str) -> Result<(), ToolError> {
        if text.is_empty() || PROJECT_CONFINED_PREFIXES.iter().any(|p| self.tool.id.starts_with(p)) {
            return Ok(());
        }
        let absolute = is_absolute_text(text);
        if !absolute && self.relative_is_elsewhere(key, text) {
            return Ok(());
        }
        let path = Path::new(text);
        for access in self.accesses(key) {
            if !self.roots.contains(access, path) {
                return Err(outside(access, pointer, text));
            }
        }
        Ok(())
    }

    /// Whether a relative `text` under `key` is resolved by the tool somewhere other than the working
    /// directory, so it isn't checked against the roots here.
    fn relative_is_elsewhere(&self, key: &str, text: &str) -> bool {
        if RELATIVE_NAME_KEYS.contains(&key) && (key != "file" || ARCHIVE_TOOL_PREFIXES.iter().any(|p| self.tool.id.starts_with(p))) {
            return true;
        }
        PATH_LOOKUP_KEYS.contains(&key) && !text.contains(['/', '\\'])
    }

    fn accesses(&self, key: &str) -> Vec<Access> {
        match self.direction(key) {
            Direction::Read => vec![Access::Read],
            Direction::Write => vec![Access::Write],
            Direction::Both => vec![Access::Read, Access::Write],
        }
    }

    fn direction(&self, key: &str) -> Direction {
        if let Some((_, _, d)) = KEY_ACCESS.iter().find(|(tool, k, _)| *tool == self.tool.id && *k == key) {
            return *d;
        }
        if OUTPUT_KEYS.contains(&key) {
            return Direction::Write;
        }
        if INPUT_KEYS.contains(&key) {
            return Direction::Read;
        }
        if self.tool.effects.intersects(Effects::WRITES_FILESYSTEM | Effects::MUTATES_PROJECT) { Direction::Both } else { Direction::Read }
    }
}

/// Whether a `source` value next to `object` is script text or an evidence id rather than a path. An
/// inline `source_kind` carries the script itself (`frida_script_run`, `frida_instrument_run`), and
/// `js_source_bundle_compare` takes either a path or an evidence id, so neither is a file to check. A
/// `source` with any other kind is still checked as a path.
fn source_is_not_a_path(object: &Map<String, Value>, source: &Value) -> bool {
    object.get("source_kind").and_then(Value::as_str) == Some("inline") || source.as_str().is_some_and(is_evidence_id)
}

/// Whether `key` names a path to check.
fn is_path_key(key: &str) -> bool {
    if NOT_PATHS.contains(&key) {
        return false;
    }
    PATH_KEYS.contains(&key) || OUTPUT_KEYS.contains(&key) || INPUT_KEYS.contains(&key) || PATH_SUFFIXES.iter().any(|suffix| key.ends_with(suffix))
}

/// Whether `text` is absolute in any of the forms a tool would take: a Unix path, a Windows drive
/// (`X:\` or `X:/`), or a UNC path (`\\`).
fn is_absolute_text(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with('/')
        || text.starts_with("\\\\")
        || (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

/// RFC 6901 escaping of one object key, for the pointer in the details.
fn escape(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

fn outside(access: Access, pointer: &str, text: &str) -> ToolError {
    let word = access.word();
    ToolError::new(ErrorCode::NoPermission, format!("{text} is outside the folders this server may {word}."))
        .with_remediation(format!(
            "Restart the MCP server with --automation-{word}-root set to a folder that contains it, or use a path inside the folders it already has."
        ))
        .with_details(json!({"reason": "outside_automation_root", "access": word, "param": pointer}))
}

/// The tables' tool ids and prefixes, so a test can check each one names a real tool.
#[cfg(test)]
pub(crate) fn named_tools() -> (Vec<&'static str>, Vec<&'static str>) {
    let ids = KEY_ACCESS.iter().map(|(tool, _, _)| *tool).collect();
    let prefixes = PROJECT_CONFINED_PREFIXES.iter().chain(ARCHIVE_TOOL_PREFIXES).copied().collect();
    (ids, prefixes)
}
