//! Session lifecycle, evidence bundles and unknowns.

use crate::project::AtomicFile;
use crate::target::{RawSpec, Target, TargetKind};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, empty_schema, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, Evidence, Severity, ToolError, Unknown, UnknownStatus};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;

/// The session tool's id: every MCP server lists it, so `doctor` looks for it.
pub const SESSION_TOOL: &str = "core_session_show";

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            id: "core_target_open",
            title: "Open",
            summary: "Open a file, app bundle or folder as the active target. Detects what it is from its contents. For raw machine code pass format=raw-binary with architecture and entry_point.",
            beginner: "Open a program, app or file so we can look inside it.",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<OpenParams>,
            run: core_target_open,
        },
        ToolSpec {
            id: "core_target_close",
            title: "Close",
            summary: "Close the active target (or the one named). Evidence stays in the project.",
            beginner: "Close what you're looking at. Your findings are kept.",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Target,
            input_schema: schema_of::<CloseParams>,
            run: core_target_close,
        },
        ToolSpec {
            id: SESSION_TOOL,
            title: "Session status",
            summary: "What's open, which target is active, Clean room or Deep mode, evidence and unknown counts, version.",
            beginner: "See what's open and how the analysis is set up.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: empty_schema,
            run: core_session_show,
        },
        ToolSpec {
            id: "core_targets_list",
            title: "List open targets",
            summary: "Every open target with its id, kind and sha256.",
            beginner: "See everything you have open.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: empty_schema,
            run: core_targets_list,
        },
        ToolSpec {
            id: "core_target_select",
            title: "Switch target",
            summary: "Make another open target the active one.",
            beginner: "Switch to another thing you have open.",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION.union(Effects::IDEMPOTENT),
            requires: Requires::Nothing,
            input_schema: schema_of::<SelectParams>,
            run: core_target_select,
        },
        ToolSpec {
            id: "native_cursor_show",
            title: "Where am I",
            summary: "The current cursor address in the active target.",
            beginner: "Where you are in the program right now.",
            toolset: Toolset::Native,
            effects: Effects::READ_ONLY,
            requires: Requires::Target,
            input_schema: empty_schema,
            run: native_cursor_show,
        },
        ToolSpec {
            id: "core_evidence_show",
            title: "Evidence so far",
            summary: "All evidence recorded in this session (detail=summary for a compact list; filter by operation or evidence_id).",
            beginner: "Everything we've found so far, with the proof.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<BundleParams>,
            run: core_evidence_show,
        },
        ToolSpec {
            id: "core_evidence_export",
            title: "Export evidence",
            summary: "Write every evidence record in the project, and every open question, to a JSON bundle file that says how many records it holds and that it is complete. Refuses instead of writing a partial bundle (an unreadable stored record, or a bundle too big to import).",
            beginner: "Save your findings to a file you can share.",
            toolset: Toolset::Core,
            effects: Effects::WRITES_FILESYSTEM.union(Effects::MAY_DISCARD_DATA),
            requires: Requires::Nothing,
            input_schema: schema_of::<ExportParams>,
            run: core_evidence_export,
        },
        ToolSpec {
            id: "core_evidence_import",
            title: "Import evidence",
            summary: "Load a bundle written by core_evidence_export. Tampered records are rejected.",
            beginner: "Load findings someone saved.",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<ImportParams>,
            run: core_evidence_import,
        },
        ToolSpec {
            id: "core_unknowns_show",
            title: "Open questions",
            summary: "Recorded unknowns, filtered by status, severity or domain.",
            beginner: "Questions we haven't answered yet.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<ListUnknownsParams>,
            run: core_unknowns_show,
        },
        ToolSpec {
            id: "core_unknown_add",
            title: "Record an open question",
            summary: "Record something not yet known, with what would settle it.",
            beginner: "Write down a question we still need to answer.",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<RecordUnknownParams>,
            run: core_unknown_add,
        },
        ToolSpec {
            id: "core_unknown_edit",
            title: "Update an open question",
            summary: "Change an unknown's status, evidence or resolution. Pass based_on_revision; a stale revision gives stale_revision.",
            beginner: "Mark a question as answered (or still stuck).",
            toolset: Toolset::Core,
            effects: Effects::MUTATES_SESSION,
            requires: Requires::Nothing,
            input_schema: schema_of::<UpdateUnknownParams>,
            run: core_unknown_edit,
        },
        ToolSpec {
            id: "core_unknown_verify",
            title: "Check an answer",
            summary: "Check that a resolved unknown has a resolution and cites evidence that exists and is intact.",
            beginner: "Check that an answered question really has proof.",
            toolset: Toolset::Core,
            effects: Effects::READ_ONLY,
            requires: Requires::Nothing,
            input_schema: schema_of::<UnknownIdParams>,
            run: core_unknown_verify,
        },
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenParams {
    /// Absolute path to a file, app bundle or folder.
    pub path: String,
    /// Force a format: `raw-binary` or `dos-com`.
    #[serde(default)]
    pub format: Option<String>,
    /// Required with raw-binary: x86, x86_64, arm, arm64.
    #[serde(default)]
    pub architecture: Option<String>,
    /// Required with raw-binary: load/entry address (0x-hex).
    #[serde(default)]
    pub entry_point: Option<String>,
    /// Optional Deep-mode processor pin: a Ghidra language id such as `RISCV:LE:64:RV64GC`,
    /// `PowerPC:BE:32:default`, `6502:LE:16:default`, `MIPS:BE:32:default` or `ARM:LE:32:v7`.
    /// Takes effect only in Deep mode (Ghidra); it lets Deep target processors the built-in
    /// clean-room engine doesn't cover, and overrides the `ghidra.language_id` setting for this
    /// target. Ignored in Clean room.
    #[serde(default)]
    pub language_id: Option<String>,
}

fn core_target_open(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: OpenParams = parse_params(params)?;
    let path = PathBuf::from(&p.path);
    if !path.is_absolute() {
        return Err(ToolError::invalid(format!("{} is not an absolute path", p.path))
            .with_remediation("Pass the full path, e.g. /Users/me/Downloads/app.exe or C:\\Apps\\app.exe."));
    }
    let mut target = Target::load(&path)?;
    match p.format.as_deref() {
        None => {}
        Some("raw-binary") => {
            let architecture = p.architecture.ok_or_else(|| ToolError::invalid("raw-binary needs architecture"))?;
            if !["x86", "x86_64", "arm", "arm64"].contains(&architecture.as_str()) {
                return Err(ToolError::invalid(format!("unsupported architecture {architecture}")));
            }
            let entry = p.entry_point.as_deref().ok_or_else(|| ToolError::invalid("raw-binary needs entry_point"))?;
            target.kind = TargetKind::RawBinary;
            target.raw = Some(RawSpec { architecture, entry_point: super::parse_address(entry)? });
        }
        Some("dos-com") => target.kind = TargetKind::DosCom,
        Some(other) => return Err(ToolError::invalid(format!("unknown format {other}; use raw-binary or dos-com"))),
    }
    // Opening the same content twice keeps one target per sha256; new raw-binary settings replace
    // it (and what was worked out with the old ones), rather than being dropped (#305).
    let existing = ctx
        .session
        .targets()
        .find(|t| t.target.sha256 == target.sha256 && t.target.kind == target.kind && t.target.raw == target.raw)
        .map(|t| t.target.id.clone());
    if let Some(existing) = existing {
        ctx.session.set_active(&existing)?;
    } else {
        ctx.session.add_target(target.clone());
    }
    // Record an optional Deep-mode language pin on the active target (used only in Deep mode).
    if let Some(lang) = p.language_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
        && let Ok(t) = ctx.session.active_mut()
    {
        t.ext.insert(std::sync::Arc::new(super::deep::LanguageOverride(lang)));
    }
    let t = ctx.session.active()?;
    Ok(ToolOutput::Value(target_json(&t.target)))
}

fn target_json(t: &Target) -> Value {
    json!({
        "target_id": t.id,
        "path": t.path,
        "name": t.name,
        "kind": t.kind,
        "description": t.kind.plain(),
        "sha256": t.sha256,
        "bytes": t.bytes.len(),
        "raw": t.raw,
    })
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CloseParams {
    /// Target to close; the active one when omitted.
    #[serde(default)]
    pub target_id: Option<String>,
}

fn core_target_close(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CloseParams = parse_params(params)?;
    let id = match p.target_id {
        Some(id) => id,
        None => ctx.session.active()?.target.id.clone(),
    };
    // Only this target's annotations are saved, and only if this session changed them.
    let (closed, annotations_saved) =
        ctx.session.close_target_saving(&id)?.ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No open target {id}")))?;
    Ok(ToolOutput::Value(json!({
        "closed": closed.target.id,
        "annotations_saved": annotations_saved,
        "evidence_records": ctx.session.ledger_len(),
    })))
}

fn core_session_show(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    let s = &*ctx.session;
    let targets: Vec<Value> = s.targets().map(|t| target_json(&t.target)).collect();
    Ok(ToolOutput::Value(json!({
        "open": s.active_id().is_some(),
        "active_target": s.active_id(),
        "targets": targets,
        "analysis_mode": if s.clean_room() { "clean-room" } else { "deep" },
        "clean_room": s.clean_room(),
        "evidence_records": s.ledger_len(),
        "evidence_not_loaded": s.unloaded_evidence(),
        "unknowns": s.unknowns().count(),
        "project": s.project.as_ref().map(|p| json!({"name": p.meta.name, "path": p.root, "purpose": p.meta.purpose})),
        "server": {"name": "craft-anything", "version": env!("CARGO_PKG_VERSION")},
        "host": craft_anything_evidence::host_triple(),
    })))
}

fn core_targets_list(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    let targets: Vec<Value> = ctx.session.targets().map(|t| target_json(&t.target)).collect();
    Ok(ToolOutput::Value(json!({"active": ctx.session.active_id(), "targets": targets})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectParams {
    pub target_id: String,
}

fn core_target_select(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SelectParams = parse_params(params)?;
    ctx.session.set_active(&p.target_id)?;
    Ok(ToolOutput::Value(json!({"active": p.target_id})))
}

fn native_cursor_show(ctx: &mut Ctx<'_>, _params: Value) -> Result<ToolOutput, ToolError> {
    let t = ctx.session.active()?;
    Ok(ToolOutput::Value(json!({
        "document": t.target.name,
        "target_id": t.target.id,
        "address": t.cursor.address.map(|a| format!("{a:#x}")),
    })))
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Detail {
    #[default]
    Complete,
    Summary,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleParams {
    #[serde(default)]
    pub detail: Detail,
    /// Only records produced by this operation.
    #[serde(default)]
    pub operation: Option<String>,
    /// Only this record.
    #[serde(default)]
    pub evidence_id: Option<String>,
}

fn core_evidence_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: BundleParams = parse_params(params)?;
    let mut records: Vec<Evidence> = ctx
        .session
        .ledger()
        .filter(|e| p.operation.as_deref().is_none_or(|o| e.operation == o))
        .filter(|e| p.evidence_id.as_deref().is_none_or(|i| e.id == i))
        .cloned()
        .collect();
    // A record a large project left on disk still resolves by id (integrity-checked).
    if records.is_empty()
        && let Some(id) = &p.evidence_id
        && let Ok(e) = ctx.session.resolve_evidence(id)
        && p.operation.as_deref().is_none_or(|o| e.operation == o)
    {
        records.push(e);
    }
    let unknowns: Vec<&Unknown> = ctx.session.unknowns().collect();
    let records_json: Vec<Value> = match p.detail {
        Detail::Complete => records.iter().filter_map(|e| serde_json::to_value(e).ok()).collect(),
        Detail::Summary => records.iter().map(|e| e.summary_view()).collect(),
    };
    Ok(ToolOutput::Value(json!({
        "records": records_json,
        "unknowns": unknowns,
        "total": records_json.len(),
        "not_loaded": ctx.session.unloaded_evidence(),
    })))
}

pub const BUNDLE_FORMAT: &str = "craft-anything-evidence-bundle";

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportParams {
    /// Absolute path of the bundle file to write.
    pub path: String,
    /// Replace the file when it already exists (default false). Never replaces an open target or a file in the project folder.
    #[serde(default)]
    pub overwrite: bool,
}

fn core_evidence_export(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ExportParams = parse_params(params)?;
    let path = PathBuf::from(&p.path);
    if !path.is_absolute() {
        return Err(ToolError::invalid("path must be absolute"));
    }
    // The same destination rules as a saved report: an open target and an existing record of the open
    // project are never replaced, even with overwrite. Refused before anything is written.
    let inside_project = super::report_tools::check_destination(ctx.session, &path, p.overwrite)?;
    // Which records there are is settled first, from the store's listing: a store that can't be listed
    // stops the export here, before anything is written. Each record is then read and written on its own,
    // so the most that is held in memory is one record.
    let set = ctx.session.evidence_set()?;
    let unknowns: Vec<&Unknown> = ctx.session.unknowns().collect();
    let record_count = set.record_count();
    let mut out = BufWriter::new(LimitedWriter::new(AtomicFile::create(&path)?, MAX_BUNDLE_BYTES));
    let written = write_bundle(&mut out, ctx.session, &set, &unknowns, record_count, &path);
    if let Err(error) = written {
        // Over the ceiling, the writer said so: that is the reason to report, not the write error it caused.
        let over = out.get_ref().exceeded();
        return Err(if over { bundle_too_big(record_count) } else { error });
    }
    // The last buffered bytes can be the ones that cross the ceiling: say so, not a write error.
    if let Err(error) = out.flush() {
        return Err(if out.get_ref().exceeded() { bundle_too_big(record_count) } else { ToolError::io(path.display(), error) });
    }
    let limited = out.into_inner().map_err(|e| ToolError::io(path.display(), e.into_error()))?;
    let bytes = limited.written();
    // Replaces only what the checks above allow, as write_report does: never a file inside the project.
    limited.into_inner().commit(p.overwrite && !inside_project)?;
    Ok(ToolOutput::Value(json!({
        "path": path,
        "bytes": bytes,
        "records": record_count,
        "unknowns": unknowns.len(),
        "complete": true,
    })))
}

/// The error for a bundle that is over the import ceiling. Nothing is written when it is raised.
fn bundle_too_big(records: usize) -> ToolError {
    ToolError::invalid(format!(
        "The {records} evidence records make a bundle of more than {} MB, the most an import will read, so nothing was written.",
        MAX_BUNDLE_BYTES / (1024 * 1024)
    ))
    .with_remediation("Export evidence for a smaller set, or split the project.")
}

/// Writes the bundle as JSON to `out`, one record at a time: every stored record is read from the
/// project as it is reached (so one that can't be read stops the write), then the session-only records,
/// then the open questions. The fields are the same as the bundle has always had.
fn write_bundle<W: std::io::Write>(
    out: &mut W,
    session: &crate::session::Session,
    set: &crate::session::EvidenceSet<'_>,
    unknowns: &[&Unknown],
    record_count: usize,
    path: &std::path::Path,
) -> Result<(), ToolError> {
    let io = |e: std::io::Error| ToolError::io(path.display(), e);
    let json_err = |e: serde_json::Error| ToolError::internal(format!("writing the bundle: {e}"));
    let format = serde_json::to_string(BUNDLE_FORMAT).map_err(json_err)?;
    write!(out, "{{\n  \"format\": {format},\n  \"version\": 1,\n  \"complete\": true,\n  \"record_count\": {record_count},\n  \"records\": [").map_err(io)?;
    let mut first = true;
    let mut separator = |out: &mut W| -> Result<(), ToolError> {
        if !std::mem::replace(&mut first, false) {
            out.write_all(b",").map_err(io)?;
        }
        Ok(())
    };
    for id in &set.stored_ids {
        let record = session.read_stored_evidence(id)?;
        separator(out)?;
        serde_json::to_writer_pretty(&mut *out, &record).map_err(json_err)?;
    }
    for record in &set.session_only {
        separator(out)?;
        serde_json::to_writer_pretty(&mut *out, record).map_err(json_err)?;
    }
    write!(out, "],\n  \"unknowns\": ").map_err(io)?;
    serde_json::to_writer_pretty(&mut *out, unknowns).map_err(json_err)?;
    write!(out, "\n}}").map_err(io)?;
    Ok(())
}

/// A writer that stops once `limit` bytes have been written: the bytes past the limit are refused, and
/// [`LimitedWriter::exceeded`] says that it was the limit that stopped the write.
struct LimitedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
    exceeded: bool,
}

impl<W> LimitedWriter<W> {
    fn new(inner: W, limit: u64) -> Self {
        Self { inner, written: 0, limit, exceeded: false }
    }

    fn written(&self) -> u64 {
        self.written
    }

    fn exceeded(&self) -> bool {
        self.exceeded
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: std::io::Write> std::io::Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let room = usize::try_from(self.limit.saturating_sub(self.written)).unwrap_or(usize::MAX);
        let take = buf.len().min(room);
        let Some(head) = buf.get(..take) else {
            return Err(std::io::Error::other("the write range is out of bounds"));
        };
        if head.is_empty() && !buf.is_empty() {
            self.exceeded = true;
            return Err(std::io::Error::other("the bundle is over its size limit"));
        }
        let n = self.inner.write(head)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportParams {
    /// Absolute path of a bundle file.
    pub path: String,
}

/// Bundles bigger than this are refused (a bundle is text; 512 MiB is far beyond any real one).
const MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;

fn core_evidence_import(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ImportParams = parse_params(params)?;
    let path = PathBuf::from(&p.path);
    let bytes = craft_anything_platform::fs::read_file_capped(&path, MAX_BUNDLE_BYTES)?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| ToolError::invalid(format!("not a bundle: {e}")))?;
    if v.get("format").and_then(Value::as_str) != Some(BUNDLE_FORMAT) {
        return Err(ToolError::invalid("not a Craft Anything evidence bundle"));
    }
    // Everything the bundle says is checked before anything is stored, so a bundle that is refused
    // leaves the project as it was. The exporter always writes both arrays, `complete` and `record_count`.
    let records = bundle_array(&v, "records")?;
    let unknown_entries = bundle_array(&v, "unknowns")?;
    // A bundle from before completeness was recorded says nothing about it: keep that as not
    // recorded (`null`), not as recorded incomplete. When it is recorded, it must be a bool.
    let complete = match v.get("complete") {
        None => None,
        Some(c) => Some(c.as_bool().ok_or_else(|| ToolError::invalid("not a valid bundle: \"complete\" must be true or false"))?),
    };
    let declared = match v.get("record_count") {
        None => None,
        Some(c) => {
            let n = c.as_u64().ok_or_else(|| ToolError::invalid("not a valid bundle: \"record_count\" must be a whole number"))?;
            if n != records.len() as u64 {
                return Err(ToolError::invalid(format!("not a valid bundle: record_count is {n}, but it holds {} records", records.len())));
            }
            Some(n)
        }
    };
    let mut valid = Vec::new();
    let mut rejected = Vec::new();
    for r in records {
        match serde_json::from_value::<Evidence>(r.clone()) {
            Ok(e) if e.verify() => valid.push(e),
            Ok(e) => rejected.push(e.id),
            Err(_) => rejected.push("unparseable".into()),
        }
    }
    if !rejected.is_empty() && valid.is_empty() {
        return Err(ToolError::new(ErrorCode::EvidenceHashMismatch, format!("{} records failed their integrity check", rejected.len()))
            .with_details(json!({"rejected": rejected})));
    }
    let mut unknowns = Vec::new();
    let mut unknowns_rejected = 0usize;
    for u in unknown_entries {
        match serde_json::from_value::<Unknown>(u.clone()) {
            Ok(u) => unknowns.push(u),
            Err(_) => unknowns_rejected += 1,
        }
    }
    // Storing can still fail. Then what was stored before stays (nothing is rolled back), and the error says so.
    let (mut imported, mut unknowns_added) = (0usize, 0usize);
    for e in valid {
        if let Err(error) = ctx.session.record(e) {
            return Err(partial_import_error(error, imported, unknowns_added, &rejected));
        }
        imported += 1;
    }
    for u in unknowns {
        if ctx.session.unknown(&u.id).is_some() {
            continue;
        }
        if let Err(error) = ctx.session.put_unknown(u) {
            return Err(partial_import_error(error, imported, unknowns_added, &rejected));
        }
        unknowns_added += 1;
    }
    Ok(ToolOutput::Value(json!({
        "imported": imported,
        "rejected": rejected,
        "unknowns_added": unknowns_added,
        "unknowns_rejected": unknowns_rejected,
        "total": ctx.session.ledger_len(),
        "bundle_complete": complete,
        "bundle_record_count": declared,
    })))
}

/// The array `key` of a bundle. Absent or of another type is an invalid bundle, not an empty one.
fn bundle_array<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>, ToolError> {
    v.get(key).and_then(Value::as_array).ok_or_else(|| ToolError::invalid(format!("not a valid bundle: \"{key}\" must be a list")))
}

/// The error for a storage failure part way through an import. It names what was already stored,
/// which is kept: the import is partial, not rolled back.
fn partial_import_error(error: ToolError, imported: usize, unknowns_added: usize, rejected: &[String]) -> ToolError {
    let partly = imported + unknowns_added > 0;
    let mut error = error.with_details(json!({
        "partially_applied": partly,
        "imported": imported,
        "unknowns_added": unknowns_added,
        "rejected": rejected,
    }));
    if partly {
        error.message = format!(
            "{} The import partly applied: {imported} record(s) and {unknowns_added} open question(s) were stored before this and are kept; the rest of the bundle was not imported.",
            error.message
        );
    }
    error
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListUnknownsParams {
    #[serde(default)]
    pub status: Option<UnknownStatusParam>,
    #[serde(default)]
    pub severity: Option<SeverityParam>,
    #[serde(default)]
    pub domain: Option<String>,
}

/// Mirrors [`UnknownStatus`] for the schema.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownStatusParam {
    Open,
    Investigating,
    Blocked,
    Contradicted,
    Resolved,
}

impl From<UnknownStatusParam> for UnknownStatus {
    fn from(s: UnknownStatusParam) -> Self {
        match s {
            UnknownStatusParam::Open => UnknownStatus::Open,
            UnknownStatusParam::Investigating => UnknownStatus::Investigating,
            UnknownStatusParam::Blocked => UnknownStatus::Blocked,
            UnknownStatusParam::Contradicted => UnknownStatus::Contradicted,
            UnknownStatusParam::Resolved => UnknownStatus::Resolved,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SeverityParam {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityParam> for Severity {
    fn from(s: SeverityParam) -> Self {
        match s {
            SeverityParam::Low => Severity::Low,
            SeverityParam::Medium => Severity::Medium,
            SeverityParam::High => Severity::High,
            SeverityParam::Critical => Severity::Critical,
        }
    }
}

fn core_unknowns_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ListUnknownsParams = parse_params(params)?;
    let items: Vec<&Unknown> = ctx
        .session
        .unknowns()
        .filter(|u| p.status.is_none_or(|s| u.status == s.into()))
        .filter(|u| p.severity.is_none_or(|s| u.severity == s.into()))
        .filter(|u| p.domain.as_deref().is_none_or(|d| u.domain == d))
        .collect();
    Ok(ToolOutput::Value(json!({"items": items, "total": items.len()})))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordUnknownParams {
    pub question: String,
    #[serde(default = "default_domain")]
    pub domain: String,
    #[serde(default)]
    pub severity: Option<SeverityParam>,
    /// What would settle it.
    #[serde(default)]
    pub probes: Vec<String>,
    #[serde(default)]
    pub evidence_for: Vec<String>,
    #[serde(default)]
    pub evidence_against: Vec<String>,
}

fn default_domain() -> String {
    "general".into()
}

fn core_unknown_add(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RecordUnknownParams = parse_params(params)?;
    if p.question.trim().is_empty() {
        return Err(ToolError::invalid("question is empty"));
    }
    let mut u = Unknown::new(p.question.trim(), p.domain, p.severity.map(Into::into).unwrap_or_default());
    if ctx.session.unknown(&u.id).is_some() {
        return Err(ToolError::invalid(format!("{} is already recorded", u.id)).with_remediation("Use core_unknown_edit to change it."));
    }
    u.probes = p.probes;
    u.evidence_for = p.evidence_for;
    u.evidence_against = p.evidence_against;
    ctx.session.put_unknown(u.clone())?;
    Ok(ToolOutput::Value(serde_json::to_value(u).unwrap_or(Value::Null)))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUnknownParams {
    pub unknown_id: String,
    pub based_on_revision: u64,
    #[serde(default)]
    pub status: Option<UnknownStatusParam>,
    #[serde(default)]
    pub severity: Option<SeverityParam>,
    #[serde(default)]
    pub probes: Option<Vec<String>>,
    #[serde(default)]
    pub evidence_for: Option<Vec<String>>,
    #[serde(default)]
    pub evidence_against: Option<Vec<String>>,
    #[serde(default)]
    pub resolution: Option<String>,
}

fn core_unknown_edit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UpdateUnknownParams = parse_params(params)?;
    let current = ctx.session.unknown(&p.unknown_id).cloned().ok_or_else(|| ToolError::invalid(format!("No unknown {}", p.unknown_id)))?;
    let mut next = current.clone();
    if let Some(s) = p.status {
        next.status = s.into();
    }
    if let Some(s) = p.severity {
        next.severity = s.into();
    }
    if let Some(v) = p.probes {
        next.probes = v;
    }
    if let Some(v) = p.evidence_for {
        next.evidence_for = v;
    }
    if let Some(v) = p.evidence_against {
        next.evidence_against = v;
    }
    if p.resolution.is_some() {
        next.resolution = p.resolution;
    }
    let u = ctx.session.unknown_mut(&p.unknown_id).ok_or_else(|| ToolError::invalid(format!("No unknown {}", p.unknown_id)))?;
    u.apply_update(p.based_on_revision, next)?;
    let updated = u.clone();
    ctx.session.put_unknown(updated.clone())?;
    Ok(ToolOutput::Value(serde_json::to_value(updated).unwrap_or(Value::Null)))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnknownIdParams {
    pub unknown_id: String,
}

fn core_unknown_verify(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UnknownIdParams = parse_params(params)?;
    let u = ctx.session.unknown(&p.unknown_id).cloned().ok_or_else(|| ToolError::invalid(format!("No unknown {}", p.unknown_id)))?;
    let mut problems = Vec::new();
    if u.status != UnknownStatus::Resolved {
        problems.push("not marked resolved".to_string());
    }
    if u.resolution.as_deref().is_none_or(|r| r.trim().is_empty()) {
        problems.push("no resolution text".to_string());
    }
    if u.evidence_for.is_empty() {
        problems.push("cites no evidence".to_string());
    }
    for id in &u.evidence_for {
        match ctx.session.resolve_evidence(id) {
            Ok(e) if e.verify() => {}
            Ok(_) => problems.push(format!("{id} failed its integrity check")),
            Err(_) => problems.push(format!("{id} not found")),
        }
    }
    Ok(ToolOutput::Value(json!({"valid": problems.is_empty(), "problems": problems, "unknown": u})))
}

#[cfg(test)]
mod tests {
    use crate::project::{Project, Purpose};
    use crate::{CallOptions, Caller, Engine};
    use serde_json::{Value, json};

    #[test]
    fn open_session_close_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        std::fs::write(&f, b"\x7fELF\x02\x01\x01").unwrap();
        let e = Engine::new(crate::testing::session());
        let out = e.call("core_target_open", json!({"path": f}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(out["result"]["kind"], "elf");
        let st = e.call("core_session_show", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(st["result"]["open"], true);
        assert_eq!(st["result"]["clean_room"], false, "test sessions are in Deep mode");
        e.call("core_target_close", json!(null), CallOptions::new(Caller::Cli)).unwrap();
        let st = e.call("core_session_show", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(st["result"]["open"], false);
    }

    #[test]
    fn text_targets_are_named_in_open_list_and_triage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.md");
        std::fs::write(&path, b"# Project notes\n").unwrap();
        let e = Engine::new(crate::testing::session());
        let call = |id: &str, params: serde_json::Value| e.call(id, params, CallOptions::new(Caller::Cli)).unwrap().to_json();

        let opened = call("core_target_open", json!({"path": path}));
        assert_eq!(opened["result"]["kind"], "text");
        assert_eq!(opened["result"]["description"], "A text file (notes, source code or settings)");
        let listed = call("core_targets_list", json!({}));
        assert_eq!(listed["result"]["targets"][0]["kind"], "text");
        assert_eq!(listed["result"]["targets"][0]["description"], "A text file (notes, source code or settings)");
        let triage = call("core_target_triage", json!({}));
        assert_eq!(triage["result"]["kind"], "text");
        assert_eq!(triage["result"]["description"], "A text file (notes, source code or settings)");
        assert_eq!(triage["result"]["next_steps"][0]["tool"], "core_text_read");

        let binary = dir.path().join("opaque.bin");
        std::fs::write(&binary, b"\0\xFF\x01opaque").unwrap();
        assert_eq!(call("core_target_open", json!({"path": binary}))["result"]["kind"], "unknown");
    }

    /// #305: reopening the same raw bytes with another architecture or address kept the first.
    #[test]
    fn reopening_raw_bytes_with_new_settings_uses_them() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("code.bin");
        std::fs::write(&f, [0xc0, 0x03, 0x5f, 0xd6]).unwrap(); // arm64 `ret`
        let e = Engine::new(crate::testing::session());
        let call = |id: &str, p: serde_json::Value| e.call(id, p, CallOptions::new(Caller::Mcp)).unwrap().to_json();
        let open = |arch: &str, at: &str| call("core_target_open", json!({"path": f, "format": "raw-binary", "architecture": arch, "entry_point": at}));
        assert_eq!(open("x86", "0x1000")["result"]["raw"], json!({"architecture": "x86", "entry_point": 0x1000}));
        call("native_instruction_show", json!({"address": "0x1000"}));
        let again = open("arm64", "0x8000");
        assert_eq!(again["result"]["raw"], json!({"architecture": "arm64", "entry_point": 0x8000}));
        let insn = call("native_instruction_show", json!({"address": "0x8000"}));
        assert!(insn["result"].to_string().contains("ret"), "{insn}");
        assert_eq!(open("arm64", "0x8000")["result"]["raw"]["entry_point"], 0x8000, "the same settings reuse the target");
        assert_eq!(call("core_session_show", json!({}))["result"]["targets"].as_array().map(Vec::len), Some(1), "still one target");
    }

    #[test]
    fn relative_paths_and_bad_params_are_errors() {
        let e = Engine::new(crate::testing::session());
        assert!(e.call("core_target_open", json!({"path": "rel/a.exe"}), CallOptions::new(Caller::Mcp)).is_err());
        assert!(e.call("core_target_open", json!({"nope": 1}), CallOptions::new(Caller::Mcp)).is_err());
        assert!(e.call("core_target_open", json!("string"), CallOptions::new(Caller::Mcp)).is_err());
    }

    #[test]
    fn unknown_lifecycle() {
        let e = Engine::new(crate::testing::session());
        let u = e
            .call("core_unknown_add", json!({"question": "Where is the key derived?", "severity": "high"}), CallOptions::new(Caller::Agent))
            .unwrap()
            .to_json();
        let id = u["result"]["id"].as_str().unwrap().to_string();
        let up = e
            .call(
                "core_unknown_edit",
                json!({"unknown_id": id, "based_on_revision": 1, "status": "resolved", "resolution": "In kdf()"}),
                CallOptions::new(Caller::Agent),
            )
            .unwrap()
            .to_json();
        assert_eq!(up["result"]["revision"], 2);
        let stale = e.call("core_unknown_edit", json!({"unknown_id": id, "based_on_revision": 1}), CallOptions::new(Caller::Agent)).unwrap_err();
        assert_eq!(stale.code, craft_anything_evidence::ErrorCode::StaleRevision);
        let v = e.call("core_unknown_verify", json!({"unknown_id": id}), CallOptions::new(Caller::Agent)).unwrap().to_json();
        assert_eq!(v["result"]["valid"], false, "cites no evidence");
    }

    /// #498: the bad field must be identifiable, and rejected input must not create an unknown.
    #[test]
    fn an_unknown_can_be_recorded_after_correcting_its_parameter_type() {
        let e = Engine::new(crate::testing::session());
        for caller in [Caller::Agent, Caller::Mcp, Caller::Cli] {
            let error = e.call("core_unknown_add", json!({"question": ["Where is the loop?"]}), CallOptions::new(caller)).unwrap_err();
            assert_eq!(error.code, craft_anything_evidence::ErrorCode::BadInput);
            assert_eq!(error.details.as_ref().unwrap()["parameter_path"], "/question");
            assert!(error.message.contains("expected a string"));
            assert_eq!(e.session().unknowns().count(), 0);
        }
        e.call("core_unknown_add", json!({"question": "Where is the loop?"}), CallOptions::new(Caller::Agent)).unwrap();
        assert_eq!(e.session().unknowns().count(), 1);
    }

    #[test]
    fn project_evidence_is_loaded_in_a_new_session() {
        use crate::project::{Project, Purpose};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("p.cany");
        let project = Project::create(&root, "p", Purpose::Education).unwrap();
        let ev = |n: i64| {
            craft_anything_evidence::EvidenceBuilder::new("x", craft_anything_evidence::Subject::default(), craft_anything_evidence::Environment::builtin(true))
                .result(json!(n))
                .build()
                .unwrap()
        };
        let (good, bad) = (ev(1), ev(2));
        project.store_evidence(&good).unwrap();
        project.store_evidence(&bad).unwrap();
        // Tamper with one stored record: it must not be loaded.
        let bad_path = root.join("evidence").join(&bad.id[3..5]).join(format!("{}.json", bad.id));
        let text = std::fs::read_to_string(&bad_path).unwrap().replace("\"result\": 2", "\"result\": 3");
        std::fs::write(&bad_path, text).unwrap();

        // A fresh process: a new session opening the same project.
        let mut s = crate::testing::session();
        s.open_project(Project::open(&root).unwrap()).unwrap();
        let e = Engine::new(s);
        let b = e.call("core_evidence_show", json!({"detail": "summary"}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(b["result"]["total"], 1);
        assert_eq!(b["result"]["records"][0]["evidence_id"], good.id.as_str());
        let st = e.call("core_session_show", json!({}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(st["result"]["evidence_records"], 1);
        // The export must hold every stored record, and one that can't be read means it can't be complete:
        // it is refused, and no partial bundle is written.
        let path = dir.path().join("b.json");
        let refused = e.call("core_evidence_export", json!({"path": path}), CallOptions::new(Caller::Cli)).unwrap_err();
        assert!(refused.message.contains(&bad.id), "{}", refused.message);
        assert!(!path.exists(), "a partial bundle is never written");
    }

    /// The export reads the project store, not only the records loaded under the in-memory cap: every
    /// stored record is in the bundle, and the bundle says that it is complete and how many it holds.
    #[test]
    fn an_export_holds_every_stored_record_and_says_it_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("all.cany");
        let project = Project::create(&root, "all", Purpose::Education).unwrap();
        let mut ids = Vec::new();
        for n in 0..3 {
            let ev = craft_anything_evidence::EvidenceBuilder::new(
                "x",
                craft_anything_evidence::Subject::default(),
                craft_anything_evidence::Environment::builtin(true),
            )
            .result(json!(n))
            .build()
            .unwrap();
            project.store_evidence(&ev).unwrap();
            ids.push(ev.id);
        }
        let mut s = crate::testing::session();
        s.open_project(project).unwrap();
        // As if the cap had left every record on disk: nothing is in memory.
        s.clear_ledger();
        let e = Engine::new(s);
        let path = dir.path().join("bundle.json");
        let out = e.call("core_evidence_export", json!({"path": path}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(out["result"]["records"], 3);
        let bundle: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(bundle["complete"], true);
        assert_eq!(bundle["record_count"], 3);
        let exported: Vec<&str> = bundle["records"].as_array().unwrap().iter().filter_map(|r| r["id"].as_str()).collect();
        assert_eq!(exported.len(), 3);
        assert!(ids.iter().all(|id| exported.contains(&id.as_str())), "every stored record is in the bundle");
    }

    /// An export follows the report's destination rules: an open target and a record of the open project
    /// are refused even with overwrite, and only an unrelated file is replaced, and only with overwrite.
    #[test]
    fn evidence_export_never_replaces_a_protected_destination() {
        use crate::target::Target;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("p.cany");
        let mut s = crate::testing::session();
        s.open_project(Project::create(&root, "p", Purpose::Education).unwrap()).unwrap();
        let e = Engine::new(s);
        let export = |path: &std::path::Path, overwrite: bool| {
            e.call("core_evidence_export", json!({"path": path, "overwrite": overwrite}), CallOptions::new(Caller::Cli))
        };

        let target = dir.path().join("sample.bin");
        std::fs::write(&target, b"the open target").unwrap();
        e.session().add_target(Target::from_bytes(target.clone(), "sample.bin".into(), b"the open target".to_vec()));
        assert!(export(&target, true).is_err(), "the open target is refused even with overwrite");
        assert_eq!(std::fs::read(&target).unwrap(), b"the open target");

        let record = root.join("notes.json");
        std::fs::write(&record, b"the project's own record").unwrap();
        assert!(export(&record, true).is_err(), "a project record is refused even with overwrite");
        assert_eq!(std::fs::read(&record).unwrap(), b"the project's own record");

        let other = dir.path().join("older-export.json");
        std::fs::write(&other, b"an older export").unwrap();
        assert!(export(&other, false).is_err(), "without overwrite an existing file is kept");
        assert_eq!(std::fs::read(&other).unwrap(), b"an older export");
        export(&other, true).unwrap();
        assert_ne!(std::fs::read(&other).unwrap(), b"an older export", "an unrelated file is replaced when overwrite is given");
    }

    #[test]
    fn bundle_export_import() {
        let dir = tempfile::tempdir().unwrap();
        let e = Engine::new(crate::testing::session());
        e.call("core_unknown_add", json!({"question": "q"}), CallOptions::new(Caller::Cli)).unwrap();
        let path = dir.path().join("b.json");
        e.call("core_evidence_export", json!({"path": path}), CallOptions::new(Caller::Cli)).unwrap();
        assert!(e.call("core_evidence_export", json!({"path": path}), CallOptions::new(Caller::Cli)).is_err());
        let e2 = Engine::new(crate::testing::session());
        let r = e2.call("core_evidence_import", json!({"path": path}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert_eq!(r["result"]["unknowns_added"], 1);
        assert_eq!(r["result"]["bundle_complete"], true);
        assert_eq!(r["result"]["bundle_record_count"], 0);
    }

    /// A bundle written before completeness and the record count were recorded reports both as not
    /// recorded (`null`), not as incomplete or zero.
    #[test]
    fn an_older_bundle_reports_completeness_as_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.json");
        std::fs::write(&path, json!({"format": super::BUNDLE_FORMAT, "version": 1, "records": [], "unknowns": []}).to_string()).unwrap();
        let e = Engine::new(crate::testing::session());
        let r = e.call("core_evidence_import", json!({"path": path}), CallOptions::new(Caller::Cli)).unwrap().to_json();
        assert!(r["result"]["bundle_complete"].is_null(), "{}", r["result"]);
        assert!(r["result"]["bundle_record_count"].is_null(), "{}", r["result"]);
    }

    /// A stored record, as a bundle entry, and the same entry changed after it was made (so it fails its check).
    fn bundle_record(n: i64) -> (Value, Value) {
        let ev = craft_anything_evidence::EvidenceBuilder::new(
            "x",
            craft_anything_evidence::Subject::default(),
            craft_anything_evidence::Environment::builtin(true),
        )
        .result(json!(n))
        .build()
        .unwrap();
        let good = serde_json::to_value(&ev).unwrap();
        let mut bad = good.clone();
        bad["result"] = json!(n + 100);
        (good, bad)
    }

    fn question(text: &str) -> Value {
        serde_json::to_value(craft_anything_evidence::Unknown::new(text, "native", craft_anything_evidence::Severity::High)).unwrap()
    }

    fn bundle(records: Value, unknowns: Value) -> Value {
        let count = records.as_array().map_or(0, Vec::len);
        json!({"format": super::BUNDLE_FORMAT, "version": 1, "complete": true, "record_count": count, "records": records, "unknowns": unknowns})
    }

    fn edited(base: &Value, edit: impl FnOnce(&mut Value)) -> Value {
        let mut b = base.clone();
        edit(&mut b);
        b
    }

    fn project_session(dir: &std::path::Path) -> (std::path::PathBuf, Engine) {
        let root = dir.join("p.cany");
        let project = Project::create(&root, "p", Purpose::Education).unwrap();
        let mut s = crate::testing::session();
        s.open_project(project).unwrap();
        (root, Engine::new(s))
    }

    fn import(e: &Engine, path: &std::path::Path) -> Result<Value, craft_anything_evidence::ToolError> {
        e.call("core_evidence_import", json!({"path": path}), CallOptions::new(Caller::Cli)).map(|o| o.to_json())
    }

    /// A bundle whose records all fail their integrity check is refused before anything is stored, so
    /// the valid open question in it is neither in the project nor in the session.
    #[test]
    fn a_bundle_of_only_refused_records_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (root, e) = project_session(dir.path());
        let path = dir.path().join("b.json");
        std::fs::write(&path, bundle(json!([bundle_record(1).1]), json!([question("Where is the key?")])).to_string()).unwrap();
        let err = import(&e, &path).unwrap_err();
        assert_eq!(err.code, craft_anything_evidence::ErrorCode::EvidenceHashMismatch);
        {
            let s = e.session();
            assert_eq!((s.unknowns().count(), s.ledger_len()), (0, 0));
        }
        assert!(Project::open(&root).unwrap().load_unknowns().unwrap().is_empty(), "nothing is written to the project");
    }

    /// Records or unknowns that are missing or of the wrong type, a record count that doesn't match, and a
    /// `complete` that isn't a bool are invalid bundles: refused before anything is stored.
    #[test]
    fn a_malformed_bundle_is_refused_before_anything_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let (root, e) = project_session(dir.path());
        let base = bundle(json!([bundle_record(2).0]), json!([question("Where is the loop?")]));
        let cases = [
            edited(&base, |b| drop(b.as_object_mut().unwrap().remove("records"))),
            edited(&base, |b| b["records"] = json!({})),
            edited(&base, |b| drop(b.as_object_mut().unwrap().remove("unknowns"))),
            edited(&base, |b| b["unknowns"] = json!("none")),
            edited(&base, |b| b["record_count"] = json!(2)),
            edited(&base, |b| b["record_count"] = json!(-1)),
            edited(&base, |b| b["complete"] = json!("yes")),
        ];
        let path = dir.path().join("b.json");
        for (i, case) in cases.iter().enumerate() {
            std::fs::write(&path, case.to_string()).unwrap();
            let err = import(&e, &path).unwrap_err();
            assert_eq!(err.code, craft_anything_evidence::ErrorCode::BadInput, "case {i}: {}", err.message);
            {
                let s = e.session();
                assert_eq!((s.unknowns().count(), s.ledger_len()), (0, 0), "case {i}");
            }
        }
        let project = Project::open(&root).unwrap();
        assert!(project.load_unknowns().unwrap().is_empty());
        assert!(project.load_evidence(base["records"][0]["id"].as_str().unwrap()).is_err(), "no record is stored");
    }

    /// A bundle with some refused entries still imports the valid ones and lists the refused ones; an
    /// open question that can't be read is counted, not skipped silently.
    #[test]
    fn a_mixed_bundle_imports_what_is_valid_and_lists_what_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let (_, e) = project_session(dir.path());
        let path = dir.path().join("b.json");
        let b = bundle(json!([bundle_record(3).0, bundle_record(4).1, {"garbage": 1}]), json!([question("Where?"), {"garbage": true}]));
        std::fs::write(&path, b.to_string()).unwrap();
        let r = import(&e, &path).unwrap();
        assert_eq!(r["result"]["imported"], 1);
        assert_eq!(r["result"]["rejected"].as_array().map(Vec::len), Some(2), "{r}");
        assert_eq!(r["result"]["unknowns_added"], 1);
        assert_eq!(r["result"]["unknowns_rejected"], 1);
        assert_eq!(r["result"]["total"], 1);
    }

    /// A storage failure part way through: the open question can't be written (a folder is in its
    /// place). The record stored before it is kept, and the error says so.
    #[test]
    fn a_storage_failure_part_way_through_an_import_says_what_was_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (root, e) = project_session(dir.path());
        let q = question("Where is the key?");
        std::fs::create_dir(root.join("unknowns").join(format!("{}.json", q["id"].as_str().unwrap()))).unwrap();
        let (good, _) = bundle_record(5);
        let path = dir.path().join("b.json");
        std::fs::write(&path, bundle(json!([good]), json!([q])).to_string()).unwrap();
        let err = import(&e, &path).unwrap_err();
        let details = err.details.clone().expect("the error says what was stored");
        assert_eq!(
            (details["partially_applied"].clone(), details["imported"].clone(), details["unknowns_added"].clone()),
            (json!(true), json!(1), json!(0)),
            "{details}"
        );
        assert!(err.message.contains("partly applied"), "{}", err.message);
        assert_eq!(e.session().ledger_len(), 1);
        assert!(Project::open(&root).unwrap().load_evidence(good["id"].as_str().unwrap()).is_ok(), "the stored record is kept");
    }
}
