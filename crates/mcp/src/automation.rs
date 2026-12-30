//! The MCP boundary for automation roots: every file path a tool call names is checked against the
//! roots before the tool runs (and before any consent prompt).
//!
//! How a value is found: an object key that names a path (the lists below, and keys ending in one of
//! [`PATH_SUFFIXES`]) is checked, and so is every path under it, through arrays and objects. The
//! values checked are strings. A value that looks absolute (`/`, `X:\`, `X:/`, `\\`) is always
//! checked. A relative value is resolved against the server's working directory, except where the
//! tool resolves it somewhere else (see [`relative_is_elsewhere`]; each such exemption names the
//! one tool it belongs to). The `build_*` tools confine their own paths to the project, so their
//! values are not checked here at all (see [`PROJECT_CONFINED_PREFIXES`]). An inline `source`
//! script is not a path, but only in the two tools that take one.
//!
//! Which way: an output key (`output`, `save_as`, ...) needs the write root. An input key needs a
//! read root. Any other path key needs a read root, and also the write root when the tool writes
//! (its effects include `WRITES_FILESYSTEM` or `MUTATES_PROJECT`). The overrides in
//! [`KEY_ACCESS`] settle the few that the key alone doesn't.
//!
//! Structured values: several inputs take evidence or a path in one value (`application`, `left`,
//! `right`, `managed`, `native`, `evidence`, `members`, `input`, and the evidence lists and
//! captures in [`STRUCTURED_KEYS`]). A string there is a path unless it is an evidence id, and an
//! evidence reference (a bare id, a plain reference key such as `evidence_id` or `evidence_ids`,
//! or `{"kind":"saved","evidence_id":...}`) is expanded through the session, transitively: some
//! tools re-read the file the evidence recorded (`inventory`, a paged application graph, a managed
//! assembly), so the recorded parameters' paths need a read root too, and a reference inside those
//! parameters is expanded in turn. Inline evidence's `params` are walked the same way, under the
//! operation that recorded them. `settings_set` names its path in the setting key rather than the
//! value key, so a path-valued setting's value is checked as the setting it names, in the direct
//! and object forms (see `settings_value` below): the project and engine folders, the per-engine
//! tool paths, the ComfyUI workflow file, and a configured program's `command`.
//!
//! Not checked, by design: a tool call's `command`, `args` and other shell text (consent-gated tools run what the
//! person approved, and the roots bound the file arguments, not that shell); URLs and device ids
//! (`device_path` is on the phone); `unit_path`, `parent_unit_path` and `module_path` (names inside
//! a decompiler's project, not files); `image` (a web address or a project picture named by the
//! model); the `resources/read` URIs (`evidence://` is in memory, `investigation://` comes from the
//! project's own files). Residuals are listed in the pull request.
//!
//! Fail-closed inventory: inside a record's `subject` and `result`, and a `source` input (see
//! [`SEALED_KEYS`]), a path-like string (absolute, or relative with a separator, a traversal or
//! home spelling, a drive-relative or root-relative spelling, or a `file:` address) under a key
//! the tables don't settle is refused, not passed. An exemption that belongs to a tool's own
//! input (an inline script, a relative `save_as`/`target`/`file`, a phone `device_path`, a
//! project-confined `build_*` path) does not settle the same key inside a sealed subtree, where
//! it is record data a tool may later open some other way; nor does an evidence-reference key
//! settle a string that is not an evidence id. Every walk, the sealed one included, counts
//! against one depth and node budget ([`MAX_DEPTH`], [`MAX_NODES`]), and going past it is a
//! refusal, never a partial check.

use craft_anything_engine::Effects;
use craft_anything_engine::ToolSpec;
use craft_anything_engine::automation::{Access, AutomationRoots};
use craft_anything_evidence::{ErrorCode, ToolError, is_evidence_id};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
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
    // Structured evidence-or-path values (see [`STRUCTURED_KEYS`]) and plain paths whose key
    // doesn't say so: `core` is a core dump, `wasm` a plugin file, `target` a rebuild target
    // (a web address or `-` when it isn't a path; see `relative_is_elsewhere`).
    "application",
    "left",
    "right",
    "managed",
    "native",
    "evidence",
    "before",
    "after",
    "ignore",
    "inventory",
    "ledger",
    "capture",
    "comparisons",
    "functions",
    "static_checks",
    "runtime_checks",
    "runtime_evidence",
    "core",
    "wasm",
    "target",
];

/// Keys whose value is structured: evidence (inline, retained, or a bare id) or a path, in one
/// value or a list of them. A string under one is a path unless it is an evidence id, and an
/// evidence reference is expanded so the file it recorded is checked before a tool re-reads it.
const STRUCTURED_KEYS: &[&str] = &[
    "application",
    "left",
    "right",
    "managed",
    "native",
    "evidence",
    "before",
    "after",
    "ignore",
    "inventory",
    "ledger",
    "capture",
    "comparisons",
    "functions",
    "static_checks",
    "runtime_checks",
    "runtime_evidence",
    "members",
    "input",
    "source",
];

/// Keys whose subtree is an evidence record's `subject` or `result`, or a `source` input. Their
/// strings are inventoried fail-closed (see [`Walk::sealed`]): a path-like string under a key the
/// tables don't settle (or settle only by an exemption for the tool's own input) is refused,
/// rather than passed, because the key may be a path that nothing checks.
const SEALED_KEYS: &[&str] = &["subject", "result", "source"];

/// Keys that name a path, besides those in [`OUTPUT_KEYS`], [`INPUT_KEYS`] and the ones ending in
/// [`PATH_SUFFIXES`]. `path` is the target or the file a tool takes, whichever way it goes.
const PATH_KEYS: &[&str] = &[
    "path",
    "paths",
    "file",
    "files",
    "dir",
    "dirs",
    "directory",
    "folder",
    "project",
    "projects_dir",
    // Settings values a `settings_set` object form can carry.
    "recent",
    "project_folders",
];

/// Suffixes of keys that name a path (`capture_path`, `skills_dir`, `js_glue_files`, ...).
const PATH_SUFFIXES: &[&str] = &["_path", "_paths", "_dir", "_dirs", "_file", "_files", "_folder", "_roots", "_root", "_directory"];

/// Keys that end in a path suffix or are path-like, but name something else, by the one tool each
/// belongs to. Not checked: `unit_path` and `parent_unit_path` are JEB's names for code units,
/// `module_path` a module of an app, `path_id` an id, `device_path` a path on a connected phone,
/// and `root` the `$top` entry name in `apple_archive_decode`. The same key in any other tool is
/// not exempt, so a new tool that takes one of these as a file is checked (and the inventory test
/// refuses it until it's settled). Keep this list in sync with the tool evidence in the pull request.
const NOT_PATHS: &[(&str, &str)] = &[
    ("android_jeb_decompile", "unit_path"),
    ("android_jeb_units_browse", "parent_unit_path"),
    ("app_ledger_build", "module_path"),
    ("game_unity_asset_export", "path_id"),
    ("adb_file_download", "device_path"),
    ("adb_file_upload", "device_path"),
    ("adb_folder_list", "device_path"),
    ("apple_archive_decode", "root"),
];

/// Strings a container schema can hold that are neither a path nor an evidence id, by the tool
/// each belongs to. The inventory test needs them named before it exempts a container that holds
/// them; the walk doesn't read them, so the table exists only for that test. `note` is
/// `app_runtime_correlate`'s free-text mapping note.
#[cfg(test)]
const FREE_TEXT: &[(&str, &str)] = &[("app_runtime_correlate", "note")];

/// The tools whose `source` is script text when `source_kind` is `inline`. In any other tool a
/// `source` is a path (or, for [`EVIDENCE_SOURCE_TOOLS`], an evidence reference), so the inline
/// spelling must not exempt it there.
const INLINE_SOURCE_TOOLS: &[&str] = &["frida_script_run", "frida_instrument_run"];

/// The tools whose `source` may be a bare evidence id instead of a path. The reference is expanded
/// like any other, so the file it recorded still needs a read root.
const EVIDENCE_SOURCE_TOOLS: &[&str] = &["js_source_bundle_compare"];

/// Relative values that are not files in the working directory, by the one tool each belongs to:
/// an asset's `save_as` is inside the project's app folder (which the tool confines it to), and a
/// rebuild `target` that isn't absolute is a web address or `-` (the tool refuses a relative path
/// itself). The same key in any other tool is a relative path and is checked. `rebuild_start`
/// registers from a higher layer, so it isn't in this crate's registry for the tables test.
const RELATIVE_EXEMPTIONS: &[(&str, &str)] = &[("assets_image_generate", "save_as"), ("assets_model_generate", "save_as"), ("rebuild_start", "target")];

/// The one tool whose bare `executable` name (no separator) is looked up on the search path, not
/// a file in the working directory. Every other tool's `program`/`executable` names an absolute
/// path, so a bare relative spelling there is checked like any relative path.
const PATH_LOOKUP_TOOL: &str = "runtime_walkthrough_record";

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

/// Tools whose relative `file` key names a member of the archive in their `path`, not a file in
/// the working directory. An absolute value under it is still checked.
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

/// `settings_set` keys whose value is a folder later work writes into, so it needs both roots,
/// like the project and inbox at startup.
const SETTINGS_WRITE_KEYS: &[&str] = &["projects_dir", "project_folders", "recent", "engines.store_dir"];
/// `settings_set` keys whose value is a program or install folder later work reads or runs.
const SETTINGS_READ_KEYS: &[&str] = &["engines.ghidra.install_dir", "engines.ghidra.java_home", "assets.comfyui.workflow"];
/// The per-engine tool path settings, under `engines.tools.` (the ids in the engine's settings).
const SETTINGS_TOOL_KEYS: &[&str] = &[
    "adb",
    "jadx",
    "apktool",
    "chromium",
    "frida",
    "gdb",
    "lldb",
    "mitmdump",
    "binwalk",
    "unblob",
    "ilspy",
    "java",
    "tshark",
    "objdump",
    "rizin",
    "rtl433",
    "vineflower",
];
/// Setting names that hold a read path wherever they appear inside a `settings_set` object value.
const SETTINGS_READ_NAMES: &[&str] = &["install_dir", "java_home"];

/// Resolves an evidence id to the operation that recorded it, the parameters it was recorded
/// with, and the ids it links to (its stored derived-from ids). The operation scopes the relative
/// exemptions in the recorded walk to the tool they belong to, rather than to the tool being called
/// now. The links are followed like any other reference: a tool given a record can reach the
/// records it was derived from.
type Recorded<'a> = Option<&'a dyn Fn(&str) -> Option<(String, Value, Vec<String>)>>;

/// Refuse `args` for `tool` if a path in them is outside the roots. `tool` is `None` for an id the
/// registry doesn't know; the engine refuses that call itself. `recorded` resolves an evidence id
/// to the parameters it was recorded with, so a retained reference's file is checked too; `None`
/// from it (or no resolver) leaves the reference to the tool, which refuses an unknown id itself.
pub(crate) fn check_arguments(roots: &AutomationRoots, tool: Option<&ToolSpec>, args: &Value, recorded: Recorded<'_>) -> Result<(), ToolError> {
    let Some(tool) = tool else { return Ok(()) };
    let mut walk = Walk { roots, tool, recorded, nodes: 0, expanded: HashSet::new() };
    if tool.id == "settings_set" {
        walk.settings_value(args)?;
    }
    walk.value(args, "", 0)
}

/// Where a value sits in a sealed subtree (see [`Walk::sealed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sealed {
    /// The sealed key's own value.
    Root,
    /// Inside the sealed subtree.
    Nested,
    /// Inside a subtree the normal walk skips whole, so nothing in it is checked there.
    Skipped,
}

struct Walk<'a> {
    roots: &'a AutomationRoots,
    tool: &'a ToolSpec,
    recorded: Recorded<'a>,
    nodes: usize,
    /// Evidence ids already expanded, so a record that references itself ends. A set, so a wide
    /// graph of records is not quadratic to walk.
    expanded: HashSet<String>,
}

impl Walk<'_> {
    /// Count one walked value at `depth`, refusing past the limits: a path past them would go
    /// unchecked. Every walker goes through here, expansions included, so neither a deep chain of
    /// evidence references nor a wide list of them can outrun the budget.
    fn tick(&mut self, depth: usize) -> Result<(), ToolError> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(ToolError::invalid("The arguments are too large or too deeply nested to check their file paths.")
                .with_remediation("Send fewer or smaller arguments, or split the call."));
        }
        Ok(())
    }

    fn value(&mut self, value: &Value, pointer: &str, depth: usize) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::Object(map) => {
                // A retained evidence reference: check the file it recorded before a tool
                // re-reads it, then walk the reference itself as usual.
                if map.get("kind").and_then(Value::as_str) == Some("saved")
                    && let Some(id) = map.get("evidence_id").and_then(Value::as_str)
                {
                    self.expand(id, pointer, depth)?;
                }
                // Inline evidence: its parameters were recorded by its operation, so they are
                // walked as recorded parameters (read root, that operation's exemptions,
                // references expanded), and its links are references too.
                let record = evidence_record(map);
                for (key, child) in map {
                    let child_pointer = format!("{pointer}/{}", escape(key));
                    if let Some(operation) = record
                        && key == "params"
                    {
                        self.recorded_value(child, &child_pointer, depth + 1, operation)?;
                        continue;
                    }
                    if key == "links" || is_evidence_ref_key(key) {
                        self.expand_refs(child, &child_pointer, depth + 1, None)?;
                        continue;
                    }
                    if key == "source" {
                        // Only script text is exempt: a non-string `source` is not a script, so
                        // its subtree is inventoried and walked like any other value.
                        if child.is_string() && is_inline_script(self.tool.id, map) {
                            continue;
                        }
                        if EVIDENCE_SOURCE_TOOLS.contains(&self.tool.id)
                            && let Some(id) = child.as_str().filter(|text| is_evidence_id(text))
                        {
                            self.expand(id, &child_pointer, depth + 1)?;
                            continue;
                        }
                    }
                    if SEALED_KEYS.contains(&key.as_str()) {
                        self.sealed(self.tool.id, key, child, &child_pointer, depth + 1, Sealed::Root)?;
                    }
                    if is_path_key(self.tool.id, key) {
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

    /// The value under a path key: a string is checked, every string in an array is checked however
    /// deeply the arrays nest, and an object is walked as usual.
    fn path_value(&mut self, key: &str, value: &Value, pointer: &str, depth: usize) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::String(text) => self.check(key, text, pointer, depth),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.path_value(key, item, &format!("{pointer}/{i}"), depth + 1)?;
                }
                Ok(())
            }
            other => self.value(other, pointer, depth + 1),
        }
    }

    fn check(&mut self, key: &str, text: &str, pointer: &str, depth: usize) -> Result<(), ToolError> {
        self.tick(depth)?;
        if text.is_empty() || PROJECT_CONFINED_PREFIXES.iter().any(|p| self.tool.id.starts_with(p)) {
            return Ok(());
        }
        // An evidence id under a structured key names a record, not a file; the file the record
        // names is checked through its recorded parameters instead. The expansion carries the
        // current depth, so a chain of references runs into the same limit as nested arguments.
        if STRUCTURED_KEYS.contains(&key) && is_evidence_id(text) && (key != "source" || EVIDENCE_SOURCE_TOOLS.contains(&self.tool.id)) {
            return self.expand(text, pointer, depth);
        }
        let absolute = is_absolute_text(text);
        if !absolute && self.relative_is_elsewhere(self.tool.id, key, text) {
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

    /// Expand every evidence reference in `value` (a plain reference key's string, list, or nested
    /// object). A string that isn't an evidence id is left to the tool, which refuses it itself.
    /// `operation` is set inside recorded parameters, whose nested objects stay recorded.
    fn expand_refs(&mut self, value: &Value, pointer: &str, depth: usize, operation: Option<&str>) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::String(text) if is_evidence_id(text) => self.expand(text, pointer, depth),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.expand_refs(item, &format!("{pointer}/{i}"), depth + 1, operation)?;
                }
                Ok(())
            }
            Value::Object(_) => match operation {
                Some(operation) => self.recorded_value(value, pointer, depth, operation),
                None => self.value(value, pointer, depth),
            },
            _ => Ok(()),
        }
    }

    /// Check the paths in the parameters evidence `id` was recorded with, against a read root:
    /// a tool given the reference may re-read that file. Then follow the ids the record links to
    /// (its stored derived-from ids), each one expanded the same way, so a path behind a link
    /// is checked too. The record is marked before it is resolved, so a cycle ends at the second
    /// visit. An id that doesn't resolve is left to the tool, which refuses it itself.
    fn expand(&mut self, id: &str, pointer: &str, depth: usize) -> Result<(), ToolError> {
        self.tick(depth)?;
        if !self.expanded.insert(id.to_string()) {
            return Ok(());
        }
        let Some((operation, params, links)) = self.recorded.and_then(|recorded| recorded(id)) else {
            return Ok(());
        };
        self.recorded_value(&params, pointer, depth + 1, &operation)?;
        // Every stored link counts against the budget, whether or not it is an id, so a record
        // with a huge link list is refused rather than walked.
        for (i, link) in links.iter().enumerate() {
            let link_pointer = format!("{pointer}/links/{i}");
            if is_evidence_id(link) {
                self.expand(link, &link_pointer, depth + 1)?;
            } else {
                self.tick(depth + 1)?;
            }
        }
        Ok(())
    }

    /// Walk recorded parameters: every path-like key in them needs a read root, whatever the
    /// calling tool's own direction, since the file is being re-read. References inside them —
    /// bare ids under structured keys, plain reference keys, a `source` id — are expanded in turn,
    /// and the relative exemptions are the recording operation's, not the caller's.
    fn recorded_value(&mut self, value: &Value, pointer: &str, depth: usize, operation: &str) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::Object(map) => {
                if map.get("kind").and_then(Value::as_str) == Some("saved")
                    && let Some(id) = map.get("evidence_id").and_then(Value::as_str)
                {
                    self.expand(id, pointer, depth)?;
                }
                let record = evidence_record(map);
                for (key, child) in map {
                    let child_pointer = format!("{pointer}/{}", escape(key));
                    if SEALED_KEYS.contains(&key.as_str()) && !(key == "source" && child.is_string() && is_inline_script(operation, map)) {
                        self.sealed(operation, key, child, &child_pointer, depth + 1, Sealed::Root)?;
                    }
                    if let Some(inner) = record
                        && key == "params"
                    {
                        self.recorded_value(child, &child_pointer, depth + 1, inner)?;
                    } else if key == "links" || is_evidence_ref_key(key) {
                        self.expand_refs(child, &child_pointer, depth + 1, Some(operation))?;
                    } else if key == "source" && child.is_string() && is_inline_script(operation, map) {
                        // The recorded script text is not a path, as in the live call. A
                        // non-string recorded `source` is not script text and is walked below.
                        continue;
                    } else if is_path_key(operation, key) {
                        self.recorded_path(key, child, &child_pointer, depth + 1, operation)?;
                    } else {
                        self.recorded_value(child, &child_pointer, depth + 1, operation)?;
                    }
                }
                Ok(())
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.recorded_value(item, &format!("{pointer}/{i}"), depth + 1, operation)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn recorded_path(&mut self, key: &str, value: &Value, pointer: &str, depth: usize, operation: &str) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::String(text) => {
                if text.is_empty() {
                    return Ok(());
                }
                // A bare id in the recorded parameters is a reference the recording tool
                // followed; expand it so the file behind it is checked too.
                if STRUCTURED_KEYS.contains(&key) && is_evidence_id(text) {
                    return self.expand(text, pointer, depth);
                }
                if !is_absolute_text(text) && self.relative_is_elsewhere(operation, key, text) {
                    return Ok(());
                }
                if self.roots.contains(Access::Read, Path::new(text)) { Ok(()) } else { Err(outside(Access::Read, pointer, text)) }
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.recorded_path(key, item, &format!("{pointer}/{i}"), depth + 1, operation)?;
                }
                Ok(())
            }
            other => self.recorded_value(other, pointer, depth + 1, operation),
        }
    }

    /// Fail-closed inventory of a sealed subtree (see [`SEALED_KEYS`]): a path-like string
    /// (absolute or relative, see [`is_path_like_text`]) is refused unless the normal walk will
    /// check that exact string against the roots or expand it as an evidence reference, since
    /// the key may otherwise name a path nothing checks. In particular an exemption for the
    /// tool's own input does not settle a key inside the subtree: a relative `save_as`,
    /// `target` or archive `file`, a bare-name lookup, a [`NOT_PATHS`] key, a project-confined
    /// `build_*` path and an inline-script `source` nested in record data are all refused when
    /// path-like, as is a non-id string under an evidence-reference key (the walk leaves those
    /// to the tool). [`Sealed::Root`] marks the sealed key's own value: a direct `source` string there
    /// is the tool's own input, checked or exempted as such by the normal walk. [`Sealed::Skipped`]
    /// marks a subtree the normal walk skips whole (a nested inline `source`), where no key
    /// inside it is checked at all. Every value counts against the same depth and node budget
    /// as the normal walk, so a deep or wide sealed subtree is refused, never partly checked.
    fn sealed(&mut self, tool: &str, key: &str, value: &Value, pointer: &str, depth: usize, context: Sealed) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::String(text) => {
                if !is_path_like_text(text) || (context == Sealed::Root && key == "source") {
                    return Ok(());
                }
                if context == Sealed::Skipped
                    || is_evidence_ref_key(key)
                    || NOT_PATHS.contains(&(tool, key))
                    || !is_path_key(tool, key)
                    || PROJECT_CONFINED_PREFIXES.iter().any(|p| tool.starts_with(p))
                    || self.relative_is_elsewhere(tool, key, text)
                {
                    return Err(unsettled(pointer));
                }
                Ok(())
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.sealed(
                        tool,
                        key,
                        item,
                        &format!("{pointer}/{i}"),
                        depth + 1,
                        if context == Sealed::Skipped { Sealed::Skipped } else { Sealed::Nested },
                    )?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (child_key, child) in map {
                    // A `source` nested inside the subtree with an inline sibling is record
                    // data, not the tool's script input, but the normal walk skips it whole
                    // as if it were; inventory it as skipped so nothing inside it passes.
                    let child_context =
                        if context == Sealed::Skipped || (child_key == "source" && is_inline_script(tool, map)) { Sealed::Skipped } else { Sealed::Nested };
                    self.sealed(tool, child_key, child, &format!("{pointer}/{}", escape(child_key)), depth + 1, child_context)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// `settings_set` names the path in its `key`, not under a path key: when the setting holds
    /// a path, its `value` (a string, or a list of them) is checked as that setting. An object
    /// value is walked for the path-holding names inside it (the tool paths, the ComfyUI
    /// workflow, a configured program's `command`, ...). The key is read the way the tool reads
    /// it: each dotted part is trimmed, so a spaced spelling names the same setting.
    fn settings_value(&mut self, args: &Value) -> Result<(), ToolError> {
        let Some(key) = args.get("key").and_then(Value::as_str) else { return Ok(()) };
        let Some(value) = args.get("value") else { return Ok(()) };
        let parts: Vec<&str> = key.split('.').map(str::trim).collect();
        let key = parts.join(".");
        let direction = if SETTINGS_WRITE_KEYS.contains(&key.as_str()) {
            Some(Direction::Both)
        } else if SETTINGS_READ_KEYS.contains(&key.as_str()) || key.strip_prefix("engines.tools.").is_some_and(|tool| SETTINGS_TOOL_KEYS.contains(&tool)) {
            Some(Direction::Read)
        } else {
            None
        };
        if let Some(direction) = direction {
            self.settings_strings(value, "/value", direction, false, 1)?;
        }
        // The object form continues from the setting the key names: `engines.tools` with
        // `{"gdb": ...}` and `assets.comfyui` with `{"workflow": ...}` are the same settings
        // as the dotted spellings.
        self.settings_object(value, "/value", 1, parts.last().copied().unwrap_or_default())
    }

    /// The strings in a path-valued setting, each checked in `direction`. A configured program's
    /// `command` (`program`) that is a bare name is looked up on the search path, like the one
    /// tool that takes a bare `executable`; a command with a folder in it is a path.
    fn settings_strings(&mut self, value: &Value, pointer: &str, direction: Direction, program: bool, depth: usize) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::String(text) if !text.trim().is_empty() => {
                let text = if program { text.trim() } else { text.as_str() };
                if program && !text.contains(['/', '\\']) {
                    return Ok(());
                }
                let accesses = match direction {
                    Direction::Read => vec![Access::Read],
                    Direction::Write => vec![Access::Write],
                    Direction::Both => vec![Access::Read, Access::Write],
                };
                for access in accesses {
                    if !self.roots.contains(access, Path::new(text)) {
                        return Err(outside(access, pointer, text));
                    }
                }
                Ok(())
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.settings_strings(item, &format!("{pointer}/{i}"), direction, program, depth + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Path-holding names inside a `settings_set` object value, which the main walk doesn't
    /// recognise as path keys: the per-engine tool paths under `tools`, the engine folders, the
    /// ComfyUI workflow file under `comfyui`, and a configured program's `command` (a plugin
    /// server's or an AI backend's). `parent` is the setting the value continues from.
    fn settings_object(&mut self, value: &Value, pointer: &str, depth: usize, parent: &str) -> Result<(), ToolError> {
        self.tick(depth)?;
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    let child_pointer = format!("{pointer}/{}", escape(key));
                    if (parent == "tools" && SETTINGS_TOOL_KEYS.contains(&key.as_str()))
                        || SETTINGS_READ_NAMES.contains(&key.as_str())
                        || (parent == "comfyui" && key == "workflow")
                    {
                        self.settings_strings(child, &child_pointer, Direction::Read, false, depth + 1)?;
                    } else if key == "store_dir" {
                        self.settings_strings(child, &child_pointer, Direction::Both, false, depth + 1)?;
                    } else if key == "command" {
                        self.settings_strings(child, &child_pointer, Direction::Read, true, depth + 1)?;
                    } else {
                        self.settings_object(child, &child_pointer, depth + 1, key)?;
                    }
                }
                Ok(())
            }
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.settings_object(item, &format!("{pointer}/{i}"), depth + 1, parent)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Whether a relative `text` under `key` is resolved by `tool` somewhere other than the
    /// working directory, so it isn't checked against the roots here. Each exemption belongs to
    /// the tool named for it; the same key in another tool is checked.
    fn relative_is_elsewhere(&self, tool: &str, key: &str, text: &str) -> bool {
        if key == "file" && ARCHIVE_TOOL_PREFIXES.iter().any(|p| tool.starts_with(p)) {
            return true;
        }
        if tool == PATH_LOOKUP_TOOL && key == "executable" {
            return !text.contains(['/', '\\']);
        }
        RELATIVE_EXEMPTIONS.contains(&(tool, key))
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

/// Whether the `source` beside `map` is inline script text under `tool` (or the operation that
/// recorded it): only the tools in [`INLINE_SOURCE_TOOLS`], with `source_kind` set to `inline`.
fn is_inline_script(tool: &str, map: &Map<String, Value>) -> bool {
    INLINE_SOURCE_TOOLS.contains(&tool) && map.get("source_kind").and_then(Value::as_str) == Some("inline")
}

/// Whether `key` names an evidence reference outright (`evidence_id`, `evidence_ids`, a
/// prefixed spelling such as `static_evidence_id`, the for/against lists, a verifier's
/// `result_evidence`): its ids are expanded, not read as paths.
fn is_evidence_ref_key(key: &str) -> bool {
    key == "evidence_id"
        || key == "evidence_ids"
        || key.ends_with("_evidence_id")
        || key.ends_with("_evidence_ids")
        || matches!(key, "evidence_for" | "evidence_against" | "result_evidence")
}

/// The operation that recorded `map`, when it is an inline evidence record (the full record
/// shape, id included), so its `params` and `links` can be walked as recorded evidence.
fn evidence_record(map: &Map<String, Value>) -> Option<&str> {
    let id = map.get("id").and_then(Value::as_str)?;
    if !is_evidence_id(id) || !map.contains_key("params") || !map.contains_key("result") || !map.contains_key("subject") {
        return None;
    }
    map.get("operation").and_then(Value::as_str)
}

/// Whether `key`, under `tool` (or the operation that recorded it), names a path to check.
fn is_path_key(tool: &str, key: &str) -> bool {
    if NOT_PATHS.contains(&(tool, key)) {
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

/// Whether `text` looks like a file path, absolute or relative: an absolute spelling (see
/// [`is_absolute_text`]), a root-relative (`\windows\win.ini`) or drive-relative (`C:secret`)
/// spelling, a home spelling (`~`, `~/secret`, `~user/secret`, `$HOME/secret`,
/// `%USERPROFILE%\secret`), `.` or `..` alone, a `file:` address, or any string with a path
/// separator in it (`../secret`, `./secret`, `folder/secret`, `folder\secret`). A web or other
/// scheme address (`https://…`, `evidence://…`) is not a file path. A bare word with no
/// separator (a label, a hash, a display name such as `app.apk`) is not path-like by this test:
/// it cannot be told from free text, and the inventory does not refuse free text.
fn is_path_like_text(text: &str) -> bool {
    let text = text.trim();
    if text.is_empty() {
        return false;
    }
    if is_absolute_text(text) || text.starts_with('\\') || matches!(text, "." | ".." | "~") {
        return true;
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        // `C:secret` and `C:` are drive-relative paths; a longer scheme is an address, and
        // only a `file:` address names a file.
        return true;
    }
    if let Some((scheme, _)) = text.split_once("://")
        && scheme.len() > 1
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && scheme.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
    {
        // Only an address with an authority is exempt: `ab:../secret` is a relative path
        // spelling, not an address, and a `file:` address names a file.
        return scheme.eq_ignore_ascii_case("file");
    }
    if text.to_ascii_lowercase().starts_with("file:") {
        return true;
    }
    if text.starts_with('~') && (text.contains(['/', '\\']) || text[1..].bytes().next().is_some_and(|b| b.is_ascii_alphabetic())) {
        return true;
    }
    // A bare environment-variable spelling of a folder (`$HOME`, `${HOME}`, `%APPDATA%`).
    let env = text.strip_prefix('$').map(|rest| rest.trim_start_matches('{').trim_end_matches('}'));
    if env.is_some_and(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')) {
        return true;
    }
    if text.len() > 2 && text.starts_with('%') && text.ends_with('%') && text[1..text.len() - 1].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return true;
    }
    text.contains('/') || text.contains('\\')
}

/// The refusal for a path-like string the boundary can't place (see [`Walk::sealed`]).
fn unsettled(pointer: &str) -> ToolError {
    ToolError::new(ErrorCode::NoPermission, format!("The value at {pointer} looks like a file path under a name the boundary doesn't check, so it can't be verified against the folders this server may use."))
        .with_remediation("Give the path under the key the tool takes it by, or remove it.")
        .with_details(json!({"reason": "unsettled_path_input", "param": pointer}))
}

fn outside(access: Access, pointer: &str, text: &str) -> ToolError {
    let word = access.word();
    ToolError::new(ErrorCode::NoPermission, format!("{text} is outside the folders this server may {word}."))
        .with_remediation(format!(
            "Restart the MCP server with --automation-{word}-root set to a folder that contains it, or use a path inside the folders it already has."
        ))
        .with_details(json!({"reason": "outside_automation_root", "access": word, "param": pointer}))
}

/// Whether `key` on `tool` is settled by the tables (checked, or deliberately not a path), so a
/// test can inventory every tool schema's properties against them. Settled per tool: a name that
/// is exempt in one tool is not settled in another.
#[cfg(test)]
pub(crate) fn settled_key(tool: &str, key: &str) -> bool {
    is_path_key(tool, key) || NOT_PATHS.contains(&(tool, key)) || is_evidence_ref_key(key)
}

/// Whether `key` on `tool` is declared free text: a string a container may hold that is neither a
/// path nor an evidence id.
#[cfg(test)]
pub(crate) fn free_text(tool: &str, key: &str) -> bool {
    FREE_TEXT.contains(&(tool, key))
}

/// The tables' tool ids and prefixes, so a test can check each one names a real tool.
#[cfg(test)]
pub(crate) fn named_tools() -> (Vec<&'static str>, Vec<&'static str>) {
    // `rebuild_start` registers from a higher layer, so it is left out here; every other named
    // tool must exist in this crate's registry.
    let ids = KEY_ACCESS
        .iter()
        .map(|(tool, _, _)| *tool)
        .chain(INLINE_SOURCE_TOOLS.iter().copied())
        .chain(EVIDENCE_SOURCE_TOOLS.iter().copied())
        .chain(RELATIVE_EXEMPTIONS.iter().map(|(tool, _)| *tool).filter(|tool| *tool != "rebuild_start"))
        .chain(NOT_PATHS.iter().map(|(tool, _)| *tool))
        .chain(FREE_TEXT.iter().map(|(tool, _)| *tool))
        .chain([PATH_LOOKUP_TOOL])
        .collect();
    let prefixes = PROJECT_CONFINED_PREFIXES.iter().chain(ARCHIVE_TOOL_PREFIXES).copied().collect();
    (ids, prefixes)
}
