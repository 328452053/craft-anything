//! Apple tools with built-in parsers: Mach-O structure and slices, code signatures, property
//! lists, Swift demangling, compiled Interface Builder documents, keyed archives, asset catalogs
//! and dynamic-library resolution inside app bundles. No Apple tooling is needed, so all of it
//! works on any host.

use super::artifact_tools::{WalkOptions, rel_to, unlisted_limitation, walk_dir};
use super::native_common::{page, spec, unread_symbols};
use super::static_input::{self, Input, builder, format_err};
use crate::target::TargetKind;
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, CoverageStatus, ErrorCode, Limitation, Location, Subject, ToolError, sha256_hex};
use craft_anything_formats::{car, codesign, keyed_archive, macho_deps, nib, plist, swift_demangle, verify};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};

pub fn specs() -> Vec<ToolSpec> {
    use Toolset::Apple;
    let e = Effects::EVIDENCE;
    let n = Requires::Nothing;
    vec![
        spec(
            "apple_macho_show",
            "Mach-O structure",
            "Header, architecture slices, every load command (libraries with versions, run paths, UUID, build versions, encryption, code-signature range, entry point, segments) plus a page of imports and exports of a Mach-O file or an app bundle's executable. Built-in parser; uses the active target unless path is given.",
            "See how a Mac or iPhone program is put together and which libraries it needs.",
            Apple,
            e,
            n,
            schema_of::<MachoParams>,
            apple_macho_show,
        ),
        spec(
            "apple_signature_show",
            "Code signature",
            "Decode a Mach-O code signature: code directories (identifier, team id, flags, hash type, slot counts, cdhash), page and special-slot hashes re-computed and compared, requirements as text, entitlements, and whether a CMS signature is present. The CMS signature itself is not verified.",
            "See who signed a Mac or iPhone program and what it is allowed to do.",
            Apple,
            e.union(Effects::CARRIES_TARGET_CONTENT),
            n,
            schema_of::<MachoParams>,
            apple_signature_show,
        ),
        spec(
            "apple_plist_show",
            "Property list",
            "Read a property list (XML or binary) as normalised JSON: a .plist file, an app bundle's Info.plist, or the Info.plist embedded in a Mach-O executable. Uses the active target unless path is given.",
            "Read an Apple settings file (plist), such as an app's Info.plist.",
            Apple,
            e | Effects::CARRIES_TARGET_CONTENT,
            n,
            schema_of::<PathParams>,
            apple_plist_show,
        ),
        spec(
            "apple_slices_list",
            "Architectures",
            "List the architecture slices of a thin or universal Mach-O (CPU type and subtype, offset, size, alignment, file type).",
            "See which kinds of processor a Mac or iPhone program runs on.",
            Apple,
            e,
            n,
            schema_of::<PathParams>,
            apple_slices_list,
        ),
        spec(
            "apple_swift_symbols_demangle",
            "Demangle Swift symbols",
            "Turn mangled Swift symbol names into readable declarations, in order, each marked demangled, unchanged (not a Swift name) or invalid. Built-in demangler; no target needed.",
            "Turn scrambled Swift names into readable ones.",
            Apple,
            e,
            n,
            schema_of::<DemangleParams>,
            apple_swift_symbols_demangle,
        ),
        spec(
            "apple_nib_decode",
            "Interface Builder documents",
            "Decode compiled nib and storyboard files (NIB archives and keyed-archive nibs; .nib, .storyboardc and whole app bundles) into object graphs: objects with classes and values, outlet and action connections, and the view hierarchy. Bounded by max_documents, max_objects and max_connections.",
            "See the screens, buttons and their wiring inside an app's interface files.",
            Apple,
            e.union(Effects::CARRIES_TARGET_CONTENT),
            n,
            schema_of::<IbParams>,
            apple_nib_decode,
        ),
        spec(
            "apple_archive_decode",
            "Keyed archive",
            "Read an NSKeyedArchiver property list: archiver, $top entries, the object table (paged) and the object graph below a root with references resolved (cycles and repeats become $ref).",
            "Unpack saved app data written by Apple's object archiver.",
            Apple,
            e.union(Effects::CARRIES_TARGET_CONTENT),
            n,
            schema_of::<KeyedArchiveParams>,
            apple_archive_decode,
        ),
        spec(
            "apple_assets_list",
            "Asset catalog",
            "Read a compiled asset catalog (Assets.car): BOM blocks and variables, catalog header, key format, facet names, appearances and a page of renditions (name, size, scale, pixel format, layout). Image pixels are not decoded.",
            "List the images and colours packed into an app.",
            Apple,
            e,
            n,
            schema_of::<AssetCatalogParams>,
            apple_assets_list,
        ),
        spec(
            "apple_dylibs_resolve",
            "Library resolution",
            "Follow how the dynamic linker would find every library an app bundle's programs load: @executable_path, @loader_path and @rpath chains, load-once, weak links and architecture slices, with outcomes resolved, system (left to a system folder), unresolved (unresolved-weak when the program can do without it) or undetermined (it may be in another folder outside the bundle, which isn't opened) and findings such as skipped-rpath-entry. Never follows links out of the bundle.",
            "Check that an app's built-in libraries can all be found, and how.",
            Apple,
            e,
            n,
            schema_of::<DylibParams>,
            apple_dylibs_resolve,
        ),
    ]
}

const MAX_FILE: u64 = 1 << 30;

fn d_limit() -> usize {
    200
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PathParams {
    /// Absolute path of a file or app bundle; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MachoParams {
    /// Absolute path of a Mach-O file or app bundle; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Slice of a universal binary (arm64, arm64e, x86_64, …); arm64, then x86_64, then the first when omitted.
    #[serde(default)]
    pub architecture: Option<String>,
    /// First import/export of the page.
    #[serde(default)]
    pub offset: usize,
    /// Imports and exports per page (1–5000).
    #[serde(default = "d_limit")]
    pub limit: usize,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DemangleParams {
    /// Mangled names, one per entry (1–10000; single line, no NUL).
    pub symbols: Vec<String>,
}

fn d_docs() -> usize {
    64
}
fn d_objects() -> usize {
    20_000
}
fn d_conns() -> usize {
    40_000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IbParams {
    /// Absolute path of a .nib file, .nib or .storyboardc folder, or app bundle; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Most documents decoded (1–64).
    #[serde(default = "d_docs")]
    pub max_documents: usize,
    /// Most objects listed across documents (1–20000).
    #[serde(default = "d_objects")]
    pub max_objects: usize,
    /// Most connections listed across documents (1–40000).
    #[serde(default = "d_conns")]
    pub max_connections: usize,
}

fn d_ka_limit() -> usize {
    20_000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyedArchiveParams {
    /// Absolute path of the archive; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// $top entry to project (default: "root", else the first).
    #[serde(default)]
    pub root: Option<String>,
    /// First row of the object table page.
    #[serde(default)]
    pub offset: usize,
    /// Object rows per page (1–20000).
    #[serde(default = "d_ka_limit")]
    pub limit: usize,
}

fn d_car_limit() -> usize {
    1000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssetCatalogParams {
    /// Absolute path of Assets.car or an app bundle containing one; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// First rendition of the page.
    #[serde(default)]
    pub offset: usize,
    /// Renditions per page (1–10000).
    #[serde(default = "d_car_limit")]
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DyldArch {
    Arm64,
    Arm64e,
    #[serde(rename = "x86_64")]
    X86_64,
}

impl DyldArch {
    fn name(self) -> &'static str {
        match self {
            DyldArch::Arm64 => "arm64",
            DyldArch::Arm64e => "arm64e",
            DyldArch::X86_64 => "x86_64",
        }
    }
}

fn d_images() -> usize {
    2000
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DylibParams {
    /// Absolute path of an app bundle (or a Mach-O inside one); the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Where to look for libraries outside the bundle: / for this computer, or the folder of a copy of another disk.
    #[serde(default)]
    pub roots: Vec<String>,
    /// Architecture slice to follow; each entry program's preferred slice when omitted.
    #[serde(default)]
    pub architecture: Option<DyldArch>,
    /// Most images loaded and examined (1–20000).
    #[serde(default = "d_images")]
    pub max_images: usize,
}

// ---------------------------------------------------------------------------------------------
// Inputs

/// The path a tool works on: `path`, or the active target's path.
fn input_path(ctx: &Ctx<'_>, path: Option<&str>) -> Result<PathBuf, ToolError> {
    match path {
        Some(p) => super::artifact_tools::abs_path(p, "path"),
        None => Ok(ctx.session.active().map_err(|e| e.with_remediation("Open a target first, or pass path."))?.target.path.clone()),
    }
}

fn read_plist_file(p: &Path) -> Option<plist::Value> {
    let meta = std::fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() > 64 << 20 {
        return None;
    }
    plist::parse(&std::fs::read(p).ok()?).ok()
}

/// The Info.plist of a bundle folder (macOS `Contents/Info.plist`, iOS `Info.plist`, framework
/// `Resources/Info.plist`).
fn bundle_info_plist(dir: &Path) -> Option<PathBuf> {
    [dir.join("Contents/Info.plist"), dir.join("Info.plist"), dir.join("Resources/Info.plist"), dir.join("Versions/Current/Resources/Info.plist")]
        .into_iter()
        .find(|p| p.is_file())
}

/// A bundle's main executable: the one its Info.plist names, else the one named like the bundle.
pub fn bundle_executable(dir: &Path) -> Option<PathBuf> {
    let exe_name =
        bundle_info_plist(dir).and_then(|p| read_plist_file(&p)).and_then(|v| v.get("CFBundleExecutable").and_then(plist::Value::as_str).map(str::to_string));
    let stem = dir.file_stem().map(|s| s.to_string_lossy().into_owned());
    let names: Vec<String> = exe_name.into_iter().chain(stem).collect();
    for n in &names {
        if !safe_name(n) {
            continue;
        }
        for c in [dir.join("Contents/MacOS").join(n), dir.join(n), dir.join("Versions/Current").join(n)] {
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

fn safe_name(n: &str) -> bool {
    !n.is_empty() && !n.contains('/') && !n.contains('\\') && n != ".." && n != "."
}

/// A Mach-O input: a file, or a bundle folder's executable.
fn macho_input(ctx: &Ctx<'_>, path: Option<&str>) -> Result<Input, ToolError> {
    let p = input_path(ctx, path)?;
    if p.is_dir() {
        let exe = bundle_executable(&p).ok_or_else(|| {
            ToolError::invalid(format!("{} is a folder without a bundle executable", p.display()))
                .with_remediation("Pass an .app/.framework bundle with an Info.plist naming CFBundleExecutable, or the Mach-O file itself.")
        })?;
        return static_input::load_path(&exe.to_string_lossy(), MAX_FILE);
    }
    if path.is_none() {
        return static_input::load(ctx, None, MAX_FILE);
    }
    static_input::load_path(&p.to_string_lossy(), MAX_FILE)
}

fn not_macho(name: &str) -> ToolError {
    ToolError::new(ErrorCode::NotSupported, format!("{name} is not a Mach-O file"))
        .with_remediation("Run triage to see what it is; Mach-O tools need a Mac or iPhone program.")
}

/// All slices, the chosen one, its bytes and its load commands.
type SliceOf<'a> = (Vec<macho_deps::Slice>, macho_deps::Slice, &'a [u8], macho_deps::MachoDeps);

/// The chosen slice's bytes and its load commands.
fn slice_of<'a>(inp: &'a Input, arch: Option<&str>) -> Result<SliceOf<'a>, ToolError> {
    let data: &[u8] = &inp.bytes;
    if !macho_deps::is_thin(data) && !macho_deps::is_fat(data) {
        return Err(not_macho(&inp.name));
    }
    let slices = macho_deps::slices(data).map_err(|e| format_err(e, "a Mach-O file"))?;
    let pick = macho_deps::pick_slice(&slices, arch).ok_or_else(|| {
        ToolError::invalid(format!("no {} slice; this file has {}", arch.unwrap_or("?"), slices.iter().map(|s| s.arch.as_str()).collect::<Vec<_>>().join(", ")))
            .with_remediation("Pass one of the listed architectures, or omit architecture.")
    })?;
    let bytes = macho_deps::slice_bytes(data, &pick).ok_or_else(|| ToolError::new(ErrorCode::NotSupported, "the slice lies outside the file"))?;
    let deps = macho_deps::parse_thin(bytes).map_err(|e| format_err(e, "a Mach-O slice"))?;
    Ok((slices, pick, bytes, deps))
}

fn loc(inp: &Input) -> Location {
    Location::new("path", inp.path.display().to_string())
}

// ---------------------------------------------------------------------------------------------
// apple_macho_show / apple_slices_list

fn apple_macho_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MachoParams = parse_params(params)?;
    let inp = macho_input(ctx, p.path.as_deref())?;
    let (slices, pick, bytes, deps) = slice_of(&inp, p.architecture.as_deref())?;
    let mut lims = vec![Limitation::new("static_only", "Read from the file only; nothing was loaded or run.")];
    let bin = match craft_anything_formats::parse_binary(bytes) {
        Ok(b) => Some(b),
        Err(e) => {
            lims.push(Limitation::new("symbols_unavailable", format!("imports and exports could not be read: {e}")));
            None
        }
    };
    let (imports, exports, n_imp, n_exp) = match &bin {
        Some(b) => {
            let (i, ci) = page(&b.imports, p.offset, p.limit);
            let exports = b.export_rows();
            let (x, cx) = page(&exports, p.offset, p.limit);
            let _ = (ci, cx);
            (i, x, b.imports.len(), exports.len())
        }
        None => (Vec::new(), Vec::new(), 0, 0),
    };
    let total = n_imp.max(n_exp);
    let limit = p.limit.clamp(1, super::native_common::MAX_LIMIT);
    let mut coverage = Coverage::page(imports.len().max(exports.len()) as u64, total as u64, p.offset as u64);
    let unread: Vec<String> = bin.iter().flat_map(|b| ["imports", "exports"].map(|list| unread_symbols(b, list))).flatten().collect();
    if !unread.is_empty() {
        coverage.status = CoverageStatus::Partial;
        lims.push(Limitation::new("reader_notes", unread.join("; ")));
    }
    if !deps.warnings.is_empty() {
        lims.push(Limitation::new("load_command_warnings", deps.warnings.join("; ")));
    }
    if deps.encryption.as_ref().is_some_and(|e| e.cryptid != 0) {
        lims.push(Limitation::new("encrypted", "The code segment is encrypted (cryptid ≠ 0); code-level analysis of this slice will see ciphertext."));
    }
    let summary = format!(
        "{} {} ({}{}), {} load commands, {} libraries, {} run paths, {} imports, {} exports{}.",
        deps.header.filetype_name,
        inp.name,
        pick.arch,
        if slices.len() > 1 { format!(", 1 of {} slices", slices.len()) } else { String::new() },
        deps.commands.len(),
        deps.dylibs.len(),
        deps.rpaths.len(),
        n_imp,
        n_exp,
        if deps.code_signature.is_some() { ", code-signed" } else { ", no code signature" }
    );
    let ev = builder(ctx, "apple_macho_show", inp.subject.clone(), json!({"path": inp.path, "architecture": pick.arch, "offset": p.offset, "limit": limit}))
        .result(json!({
            "path": inp.path,
            "slices": slices,
            "selected": pick,
            "header": deps.header,
            "uuid": deps.uuid,
            "build_versions": deps.build_versions,
            "source_version": deps.source_version,
            "encryption": deps.encryption,
            "install_name": deps.id_dylib,
            "libraries": deps.dylibs,
            "rpaths": deps.rpaths,
            "dyld_environment": deps.dyld_environment,
            "code_signature": deps.code_signature.map(|(o, s)| json!({"offset": o, "size": s})),
            "entry_offset": deps.entry_offset,
            "segments": deps.segments,
            "load_commands": deps.commands.iter().take(4096).collect::<Vec<_>>(),
            "imports_total": n_imp,
            "exports_total": n_exp,
            "imports": imports,
            "exports": exports,
            "mitigations": bin.as_ref().map(|b| &b.mitigations),
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(coverage)
        .location(loc(&inp))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

fn apple_slices_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PathParams = parse_params(params)?;
    let inp = macho_input(ctx, p.path.as_deref())?;
    let data: &[u8] = &inp.bytes;
    if !macho_deps::is_thin(data) && !macho_deps::is_fat(data) {
        return Err(not_macho(&inp.name));
    }
    let slices = macho_deps::slices(data).map_err(|e| format_err(e, "a Mach-O file"))?;
    let rows: Vec<Value> = slices
        .iter()
        .map(|s| {
            let h = macho_deps::slice_bytes(data, s).and_then(|b| macho_deps::header(b).ok());
            json!({
                "architecture": s.arch, "cputype": format!("{:#x}", s.cputype), "cpusubtype": format!("{:#x}", s.cpusubtype),
                "offset": s.offset, "size": s.size, "align": s.align.map(|a| 1u64.checked_shl(a).unwrap_or(0)),
                "file_type": h.as_ref().map(|h| h.filetype_name), "bits": h.as_ref().map(|h| if h.is64 { 64 } else { 32 }),
            })
        })
        .collect();
    let universal = slices.first().is_some_and(|s| s.universal);
    let summary = format!(
        "{} is {} with {}: {}.",
        inp.name,
        if universal { "a universal binary" } else { "a thin Mach-O" },
        if slices.len() == 1 { "1 slice".to_string() } else { format!("{} slices", slices.len()) },
        slices.iter().map(|s| s.arch.as_str()).collect::<Vec<_>>().join(", ")
    );
    let ev = builder(ctx, "apple_slices_list", inp.subject.clone(), json!({"path": inp.path}))
        .result(json!({"path": inp.path, "universal": universal, "slices": rows}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .coverage(Coverage::complete(slices.len() as u64))
        .location(loc(&inp))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------------------------
// apple_signature_show

fn hash_with(t: &str, data: &[u8]) -> Option<Vec<u8>> {
    match t {
        "sha1" => Some(codesign::sha1(data).to_vec()),
        "sha256" | "sha256-truncated" => Some(sha2::Sha256::digest(data).to_vec()),
        "sha384" => Some(sha2::Sha384::digest(data).to_vec()),
        _ => None,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Re-hash code pages and special slots and compare with the code directory.
fn check_hashes(slice: &[u8], sig_bytes: &[u8], sig: &codesign::Signature, cd: &codesign::CodeDirectory, bundle: Option<&Path>) -> Value {
    let hs = usize::from(cd.hash_size);
    if hs == 0 || hs > 64 || cd.page_size == 0 {
        return json!({"checked": false, "reason": "unsupported hash size or page size"});
    }
    let base = cd.hash_offset as usize;
    let cd_bytes = cd.offset.checked_add(cd.length as usize).and_then(|end| sig_bytes.get(cd.offset..end.min(sig_bytes.len()))).unwrap_or_default();
    let page = usize::try_from(cd.page_size).unwrap_or(4096);
    let limit = usize::try_from(cd.code_limit).unwrap_or(usize::MAX).min(slice.len());
    let mut matched = 0u64;
    let mut mismatched = Vec::new();
    let mut missing = 0u64;
    let pages = (cd.code_slots as usize).min(4_000_000);
    for i in 0..pages {
        let start = i.saturating_mul(page);
        if start >= limit {
            missing += 1;
            continue;
        }
        let end = start.saturating_add(page).min(limit);
        let stored = i.checked_mul(hs).and_then(|n| base.checked_add(n)).and_then(|at| cd_bytes.get(at..at.checked_add(hs)?));
        let (Some(data), Some(stored)) = (slice.get(start..end), stored) else {
            missing += 1;
            continue;
        };
        match hash_with(&cd.hash_type, data) {
            Some(h) if h.get(..hs) == Some(stored) => matched += 1,
            Some(_) => {
                if mismatched.len() < 64 {
                    mismatched.push(i);
                }
            }
            None => return json!({"checked": false, "reason": format!("hash type {} not supported", cd.hash_type)}),
        }
    }
    // Special slots: -1 Info.plist, -2 requirements, -5 entitlements, -7 DER entitlements.
    let blob_for = |slot: u32| -> Option<&[u8]> {
        let b = sig.blobs.iter().find(|b| b.slot == slot)?;
        sig_bytes.get(b.offset as usize..(b.offset as usize).checked_add(b.length? as usize)?)
    };
    let mut special = Vec::new();
    for (slot, what) in [(1i64, "info-plist"), (2, "requirements"), (5, "entitlements"), (7, "der-entitlements"), (3, "resources")] {
        if slot > i64::from(cd.special_slots) {
            continue;
        }
        let stored = (slot as usize).checked_mul(hs).and_then(|n| base.checked_sub(n)).and_then(|at| cd_bytes.get(at..at.checked_add(hs)?));
        let Some(stored) = stored else {
            special.push(json!({"slot": -slot, "what": what, "status": "not-checked", "stored": null}));
            continue;
        };
        let zero = stored.iter().all(|&x| x == 0);
        let actual: Option<Vec<u8>> = match slot {
            2 | 5 | 7 => blob_for(slot as u32).map(<[u8]>::to_vec),
            1 => bundle.and_then(bundle_info_plist).and_then(|p| std::fs::read(p).ok()),
            3 => bundle
                .map(|b| b.join("Contents/_CodeSignature/CodeResources"))
                .filter(|p| p.is_file())
                .or_else(|| bundle.map(|b| b.join("_CodeSignature/CodeResources")).filter(|p| p.is_file()))
                .and_then(|p| std::fs::read(p).ok()),
            _ => None,
        };
        let status = match (&actual, zero) {
            (None, true) => "absent",
            (None, false) => "not-checked",
            (Some(a), _) => match hash_with(&cd.hash_type, a) {
                Some(h) if h.get(..hs) == Some(stored) => "matches",
                Some(_) => "mismatch",
                None => "not-checked",
            },
        };
        special.push(json!({"slot": -slot, "what": what, "status": status, "stored": hex(stored)}));
    }
    json!({"checked": true, "pages": pages, "pages_matched": matched, "pages_mismatched": mismatched, "pages_unchecked": missing, "special_slots": special})
}

fn apple_signature_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: MachoParams = parse_params(params)?;
    let bundle = input_path(ctx, p.path.as_deref()).ok().filter(|b| b.is_dir());
    let inp = macho_input(ctx, p.path.as_deref())?;
    let (_, pick, bytes, deps) = slice_of(&inp, p.architecture.as_deref())?;
    let base = builder(ctx, "apple_signature_show", inp.subject.clone(), json!({"path": inp.path, "architecture": pick.arch}))
        .authority(Authority::OriginalFiles)
        .location(loc(&inp))
        .limitation(Limitation::new(
            "authenticity_scope",
            "Authenticity is verified cryptographically (the CMS signature over the signed attributes, that the signed messageDigest covers the CodeDirectory, and the certificate chain's internal links); certificate revocation (OCSP/CRL), signing-time validity against a trusted timestamp, and full Apple notarization/policy evaluation are NOT checked.",
        ));
    let Some((off, size)) = deps.code_signature else {
        let ev = base
            .result(json!({"path": inp.path, "architecture": pick.arch, "signed": false}))
            .summary(format!("{} ({}) has no LC_CODE_SIGNATURE: it is unsigned.", inp.name, pick.arch))
            .confidence(Confidence::Observed)
            .coverage(Coverage::complete(1))
            .build()?;
        return Ok(ToolOutput::evidence(ev));
    };
    let sig_bytes = bytes.get(off as usize..(off as usize).saturating_add(size as usize).min(bytes.len())).ok_or_else(|| {
        ToolError::new(ErrorCode::NotSupported, "the code signature lies outside the file").with_remediation("The file may be truncated; check it is complete.")
    })?;
    let sig = codesign::parse(sig_bytes).map_err(|e| format_err(e, "a code signature"))?;
    let sig_bytes = sig_bytes.get(..(sig.length as usize).min(sig_bytes.len())).unwrap_or_default();
    let checks: Vec<Value> = sig
        .code_directories
        .iter()
        .map(|cd| json!({"slot": cd.slot, "hash_type": cd.hash_type, "result": check_hashes(bytes, sig_bytes, &sig, cd, bundle.as_deref())}))
        .collect();
    let primary = sig.code_directories.iter().find(|c| c.slot == 0).or_else(|| sig.code_directories.first());
    let mismatches: u64 = checks.iter().map(|c| c["result"]["pages_mismatched"].as_array().map_or(0, |a| a.len() as u64)).sum();
    let special_bad =
        checks.iter().flat_map(|c| c["result"]["special_slots"].as_array().cloned().unwrap_or_default()).filter(|s| s["status"] == "mismatch").count();
    let ents = sig.entitlements.as_ref().and_then(Value::as_object).map(|o| o.len()).unwrap_or(0);
    // Authenticity: verify the CMS signature over the CodeDirectory (vs integrity, the page hashes above).
    let cms_verification = if sig.ad_hoc {
        None
    } else {
        let cms_bytes = sig.blobs.iter().find(|b| b.slot == 0x1_0000).and_then(|b| {
            let o = b.offset as usize;
            let len = b.length? as usize;
            sig_bytes.get(o.checked_add(8)?..o.checked_add(len)?)
        });
        let cd_bytes = primary.and_then(|cd| sig_bytes.get(cd.offset..cd.offset.checked_add(cd.length as usize)?));
        match (cms_bytes, cd_bytes) {
            (Some(cms), Some(cd)) => verify::verify_macho_cms(cms, cd),
            _ => None,
        }
    };
    let cms_note = match &cms_verification {
        Some(v) if v.authenticated && v.chain.trusted_root.is_some() => {
            format!("; CMS signature VALID, binds the code directory, chain to {}", v.chain.trusted_root.unwrap_or(""))
        }
        Some(v) if v.authenticated => "; CMS signature VALID and binds the code directory (chain not verified to a trusted root)".to_string(),
        Some(v) if v.signature_valid.is_valid() && !v.binds_code_directory => "; CMS signature valid but does NOT bind this code directory".to_string(),
        Some(_) => "; CMS signature did NOT verify".to_string(),
        None if !sig.ad_hoc => "; CMS signature present but not checked".to_string(),
        None => String::new(),
    };
    let summary = format!(
        "{} ({}) is {}signed{}{}; {} code director{}, {} requirement(s), {} entitlement(s){}{}.",
        inp.name,
        pick.arch,
        if sig.ad_hoc { "ad-hoc " } else { "" },
        primary.and_then(|c| c.identifier.as_ref()).map(|i| format!(" as {i}")).unwrap_or_default(),
        primary.and_then(|c| c.team_id.as_ref()).map(|t| format!(" (team {t})")).unwrap_or_default(),
        sig.code_directories.len(),
        if sig.code_directories.len() == 1 { "y" } else { "ies" },
        sig.requirements.len(),
        ents,
        if mismatches > 0 || special_bad > 0 { format!("; {mismatches} page hash(es) and {special_bad} special slot(s) do NOT match") } else { String::new() },
        cms_note,
    );
    let mut lims = Vec::new();
    if !sig.warnings.is_empty() {
        lims.push(Limitation::new("signature_warnings", sig.warnings.join("; ")));
    }
    if sig.der_entitlements_bytes.is_some() {
        lims.push(Limitation::new("der_entitlements", "DER-encoded entitlements are present; their size is reported, the XML form is decoded."));
    }
    let ev = base
        .result(json!({
            "path": inp.path, "architecture": pick.arch, "signed": true, "ad_hoc": sig.ad_hoc,
            "signature_offset": off, "signature_size": size,
            "blobs": sig.blobs, "code_directories": sig.code_directories, "hash_checks": checks,
            "requirements": sig.requirements, "entitlements": sig.entitlements,
            "der_entitlements_bytes": sig.der_entitlements_bytes, "cms_signature_bytes": sig.cms_signature_bytes,
            "cms_verification": cms_verification,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .limitations(lims)
        .coverage(Coverage::complete(sig.blobs.len() as u64))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------------------------
// apple_plist_show

fn plist_subject(bytes: &[u8], name: &str) -> Subject {
    Subject { kind: "plist".into(), sha256: Some(sha256_hex(bytes)), name: Some(name.to_string()) }
}

fn apple_plist_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: PathParams = parse_params(params)?;
    let path = input_path(ctx, p.path.as_deref())?;
    let (bytes, source, file): (Vec<u8>, &str, PathBuf) = if path.is_dir() {
        let f = bundle_info_plist(&path).ok_or_else(|| {
            ToolError::invalid(format!("{} has no Info.plist", path.display())).with_remediation("Pass the plist file itself, or an .app/.framework bundle.")
        })?;
        let b = static_input::load_path(&f.to_string_lossy(), 64 << 20)?;
        (b.bytes.to_vec(), "bundle-info-plist", f)
    } else {
        let inp = if p.path.is_some() { static_input::load_path(&path.to_string_lossy(), MAX_FILE)? } else { static_input::load(ctx, None, MAX_FILE)? };
        let data: &[u8] = &inp.bytes;
        if macho_deps::is_thin(data) || macho_deps::is_fat(data) {
            let slices = macho_deps::slices(data).map_err(|e| format_err(e, "a Mach-O file"))?;
            let found = slices.iter().find_map(|s| {
                let b = macho_deps::slice_bytes(data, s)?;
                let d = macho_deps::parse_thin(b).ok()?;
                d.section_bytes(b, "__TEXT", "__info_plist").map(<[u8]>::to_vec)
            });
            let b = found.ok_or_else(|| {
                ToolError::new(ErrorCode::NotSupported, format!("{} has no embedded __TEXT,__info_plist section", inp.name))
                    .with_remediation("Most app executables keep Info.plist beside them in the bundle; pass the bundle folder instead.")
            })?;
            (b, "embedded-info-plist", inp.path.clone())
        } else {
            (inp.bytes.to_vec(), "file", inp.path.clone())
        }
    };
    let v = plist::parse(&bytes).map_err(|e| format_err(e, "a property list"))?;
    let format = if bytes.starts_with(b"bplist") { "binary" } else { "xml" };
    let is_ka = keyed_archive::is_keyed_archive(&v);
    let keys: Vec<String> = match &v {
        plist::Value::Dict(d) => d.iter().map(|(k, _)| k.clone()).collect(),
        _ => Vec::new(),
    };
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let summary = format!(
        "{name} ({format} plist{}) with {} top-level key(s){}.",
        if source == "file" { String::new() } else { format!(", {source}") },
        keys.len(),
        v.get("CFBundleIdentifier").and_then(plist::Value::as_str).map(|i| format!("; bundle id {i}")).unwrap_or_default()
    );
    let mut b = builder(ctx, "apple_plist_show", plist_subject(&bytes, &name), json!({"path": file}))
        .result(json!({"path": file, "source": source, "format": format, "keyed_archive": is_ka, "top_level_keys": keys, "plist": v.to_json()}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .coverage(Coverage::complete(1))
        .location(Location::new("path", file.display().to_string()));
    if is_ka {
        b = b.limitation(Limitation::new("keyed_archive", "This is an NSKeyedArchiver archive; apple_archive_decode resolves its object references."));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// apple_swift_symbols_demangle

fn apple_swift_symbols_demangle(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DemangleParams = parse_params(params)?;
    if p.symbols.is_empty() || p.symbols.len() > 10_000 {
        return Err(ToolError::invalid("symbols must hold 1–10000 names"));
    }
    if let Some((i, _)) = p.symbols.iter().enumerate().find(|(_, s)| s.contains('\0') || s.contains('\n') || s.contains('\r')) {
        return Err(ToolError::invalid(format!("symbol {i} contains a NUL or line break")).with_remediation("Pass one single-line name per entry."));
    }
    let rows: Vec<swift_demangle::Demangled> = p.symbols.iter().map(|s| swift_demangle::demangle(s)).collect();
    let count = |st: swift_demangle::Status| rows.iter().filter(|r| r.status == st).count();
    let (d, u, i) = (count(swift_demangle::Status::Demangled), count(swift_demangle::Status::Unchanged), count(swift_demangle::Status::Invalid));
    let joined = p.symbols.join("\n");
    let subject = Subject { kind: "symbols".into(), sha256: Some(sha256_hex(joined.as_bytes())), name: Some(format!("{} symbol(s)", p.symbols.len())) };
    let mut b = builder(ctx, "apple_swift_symbols_demangle", subject, json!({"symbols": p.symbols}))
        .result(json!({"results": rows, "demangled": d, "unchanged": u, "invalid": i}))
        .summary(format!("{d} demangled, {u} unchanged (not Swift), {i} invalid."))
        .confidence(Confidence::Derived)
        .authority(Authority::Reasoning)
        .coverage(Coverage::complete(rows.len() as u64));
    if i > 0 {
        b = b.limitation(Limitation::new(
            "partial_grammar",
            "The built-in demangler covers common manglings; specialisations, opaque types, some thunks and concurrency types are reported invalid rather than guessed.",
        ));
    }
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// apple_nib_decode

fn is_nib_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".nib") {
        return true;
    }
    let mut parts = lower.rsplit('/');
    let file = parts.next().unwrap_or("");
    let parent = parts.next().unwrap_or("");
    parent.ends_with(".nib") && (file == "runtime.nib" || file.starts_with("objects") || file.starts_with("keyedobjects")) && !file.ends_with(".plist")
}

fn apple_nib_decode(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: IbParams = parse_params(params)?;
    if !(1..=64).contains(&p.max_documents) || !(1..=20_000).contains(&p.max_objects) || !(1..=40_000).contains(&p.max_connections) {
        return Err(ToolError::invalid("max_documents must be 1–64, max_objects 1–20000, max_connections 1–40000"));
    }
    let root = input_path(ctx, p.path.as_deref())?;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut storyboards = Vec::new();
    let mut truncated = false;
    let mut unlisted = Vec::new();
    if root.is_dir() {
        let skip = |_: &str| false;
        let mut walked =
            walk_dir(&root, &WalkOptions { max_files: 50_000, max_depth: 24, skip_dir: &skip, gitignore: false, include_hidden: false }, &ctx.cancel)?;
        truncated |= walked.truncated;
        unlisted = std::mem::take(&mut walked.unlisted);
        for f in &walked.files {
            if is_nib_path(&f.rel) {
                // A .nib folder holding several variants: keep the first one only.
                let parent_nib = f.rel.rsplit_once('/').map(|(d, _)| d.to_ascii_lowercase()).filter(|d| d.ends_with(".nib"));
                if let Some(d) = parent_nib
                    && files.iter().any(|(r, _)| r.to_ascii_lowercase().starts_with(&format!("{d}/")))
                {
                    continue;
                }
                files.push((f.rel.clone(), f.abs.clone()));
            }
            if f.rel.to_ascii_lowercase().ends_with("info.plist")
                && f.abs.parent().and_then(Path::extension).is_some_and(|e| e.eq_ignore_ascii_case("storyboardc"))
                && let Some(v) = read_plist_file(&f.abs)
            {
                storyboards.push(json!({
                    "path": f.rel,
                    "entry_point": v.get("UIStoryboardDesignatedEntryPointIdentifier").map(plist::Value::to_json),
                    "view_controllers": v.get("UIViewControllerIdentifiersToNibNames").map(plist::Value::to_json),
                }));
            }
        }
    } else {
        let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        files.push((name, root.clone()));
    }
    if files.is_empty() {
        return Err(ToolError::new(ErrorCode::NotSupported, format!("no compiled nib files under {}", root.display()))
            .with_remediation("Pass a .nib file, a .storyboardc folder or an app bundle with compiled interface files."));
    }
    let total_docs = files.len();
    let mut docs = Vec::new();
    let mut objects_left = p.max_objects;
    let mut conns_left = p.max_connections;
    let mut total_objects = 0usize;
    let mut total_conns = 0usize;
    let mut failures = Vec::new();
    let mut hasher = sha2::Sha256::new();
    for (rel, abs) in files.iter().take(p.max_documents) {
        ctx.cancel.check()?;
        let bytes = match static_input::load_path(&abs.to_string_lossy(), 64 << 20) {
            Ok(b) => b.bytes,
            Err(e) => {
                failures.push(json!({"path": rel, "error": e.message}));
                continue;
            }
        };
        hasher.update(&bytes[..]);
        match nib::parse(&bytes) {
            Ok(doc) => {
                let g = nib::graph(&doc, objects_left, conns_left);
                objects_left = objects_left.saturating_sub(g.objects.len());
                conns_left = conns_left.saturating_sub(g.connections.len());
                total_objects += g.objects_total;
                total_conns += g.connections_total;
                docs.push(json!({
                    "path": rel, "encoding": doc.encoding, "coder_version": doc.coder_version,
                    "object_count": g.objects_total, "connection_count": g.connections_total,
                    "class_counts": g.class_counts, "root_objects": g.root_objects,
                    "connections": g.connections, "hierarchy": g.hierarchy, "objects": g.objects, "warnings": doc.warnings,
                }));
            }
            Err(e) => failures.push(json!({"path": rel, "error": e.to_string()})),
        }
    }
    let listed_objects = p.max_objects - objects_left;
    let listed_conns = p.max_connections - conns_left;
    let mut lims = vec![Limitation::new(
        "compiled_form",
        "Compiled documents keep runtime objects only; design-time names, constraints' intent and comments are not recoverable.",
    )];
    let capped = total_docs > p.max_documents || listed_objects < total_objects || listed_conns < total_conns || truncated;
    if capped {
        lims.push(Limitation::new(
            "truncated",
            "A document, object or connection limit cut the listing short (raise the max_* parameters), or the folder walk was cut short by its own limits or by entries that couldn't be read.",
        ));
    }
    // Interface files in a folder that couldn't be listed were never looked for.
    lims.extend(unlisted_limitation(&unlisted));
    if !failures.is_empty() {
        lims.push(Limitation::new("unreadable_documents", format!("{} document(s) could not be decoded", failures.len())));
    }
    let digest = hex(&hasher.finalize());
    let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let summary = format!(
        "{} interface document(s) decoded from {name}: {total_objects} objects, {total_conns} connections{}.",
        docs.len(),
        if failures.is_empty() { String::new() } else { format!(", {} unreadable", failures.len()) }
    );
    let ev = builder(
        ctx,
        "apple_nib_decode",
        Subject { kind: "interface-builder".into(), sha256: Some(digest), name: Some(name) },
        json!({"path": root, "max_documents": p.max_documents, "max_objects": p.max_objects, "max_connections": p.max_connections}),
    )
    .result(json!({"path": root, "documents_total": total_docs, "documents": docs, "storyboards": storyboards, "failures": failures}))
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::OriginalFiles)
    .limitations(lims)
    .coverage(if capped {
        Coverage { status: CoverageStatus::Partial, examined: Some(docs.len() as u64), total: Some(total_docs as u64), next_offset: None }
    } else {
        Coverage::complete(docs.len() as u64)
    })
    .location(Location::new("path", root.display().to_string()))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------------------------
// apple_archive_decode

fn apple_archive_decode(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: KeyedArchiveParams = parse_params(params)?;
    if !(1..=20_000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1–20000"));
    }
    let inp = static_input::load(ctx, p.path.as_deref(), 256 << 20)?;
    let mut v = plist::parse(&inp.bytes).map_err(|e| format_err(e, "a property list"))?;
    let values = keyed_archive::take_top_values(&mut v);
    let a = keyed_archive::from_owned_plist(v).map_err(|e| format_err(e, "a keyed archive"))?;
    let wanted = p.root.as_deref().unwrap_or("root");
    let object = a.root(p.root.as_deref());
    let value = values.iter().find(|(k, _)| k == wanted).or_else(|| values.first().filter(|_| p.root.is_none() && object.is_none()));
    let (root_name, root, tree) = match (value, object) {
        (Some((name, value)), _) => (name.clone(), None, a.project_value(value)),
        (None, Some((name, object))) => (name, Some(object), a.project(object)),
        (None, None) => {
            let names = a.top.iter().map(|(k, _)| k.as_str()).chain(values.iter().map(|(k, _)| k.as_str()));
            return Err(ToolError::invalid(format!("no $top entry {wanted:?}; entries are {}", names.collect::<Vec<_>>().join(", "))));
        }
    };
    let top_value = |(name, value): &(String, plist::Value)| match value {
        plist::Value::Integer(_) | plist::Value::Real(_) | plist::Value::Bool(_) => json!({"name": name, "value": value.to_json()}),
        _ => json!({"name": name, "note": "a value of its own; pass this name as `root` to read it"}),
    };
    let total = a.objects.len();
    let page_rows = a.rows_page(p.offset, p.limit);
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    for i in 0..total {
        if let Some(c) = a.class_name(i as u64) {
            *classes.entry(c).or_insert(0) += 1;
        }
    }
    let summary = format!(
        "{} archive by {} with {} objects; root \"{root_name}\" is {}.",
        inp.name,
        if a.archiver.is_empty() { "an unnamed archiver" } else { a.archiver.as_str() },
        total,
        root.and_then(|object| a.class_name(object)).unwrap_or("a plain value")
    );
    let mut b = builder(ctx, "apple_archive_decode", inp.subject.clone(), json!({"path": inp.path, "root": root_name, "offset": p.offset, "limit": p.limit}))
        .result(json!({
            "path": inp.path, "archiver": a.archiver, "version": a.version.map(plist::int_json),
            "top": a.top.iter().map(|(k, v)| json!({"name": k, "object": v})).chain(values.iter().map(top_value)).collect::<Vec<_>>(),
            "root": root_name, "root_object": root, "tree": tree, "class_counts": classes,
            "objects_total": total, "objects": page_rows,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .coverage(Coverage::page(page_rows.len() as u64, total as u64, p.offset as u64))
        .location(loc(&inp));
    if a.archiver != "NSKeyedArchiver" {
        b = b.limitation(Limitation::new("archiver", format!("archiver is {:?}, not NSKeyedArchiver; the projection may not fit", a.archiver)));
    }
    b = b.limitation(Limitation::new("expanded_once", "Each object is expanded once in the tree; repeats and cycles appear as {\"$ref\": index}."));
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// apple_assets_list

fn find_car(dir: &Path) -> Option<PathBuf> {
    [dir.join("Contents/Resources/Assets.car"), dir.join("Assets.car"), dir.join("Resources/Assets.car")].into_iter().find(|p| p.is_file())
}

fn apple_assets_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: AssetCatalogParams = parse_params(params)?;
    if !(1..=10_000).contains(&p.limit) {
        return Err(ToolError::invalid("limit must be 1–10000"));
    }
    let path = input_path(ctx, p.path.as_deref())?;
    let inp = if path.is_dir() {
        let f = find_car(&path)
            .ok_or_else(|| ToolError::invalid(format!("no Assets.car in {}", path.display())).with_remediation("Pass the Assets.car file itself."))?;
        static_input::load_path(&f.to_string_lossy(), 512 << 20)?
    } else if p.path.is_some() {
        static_input::load_path(&path.to_string_lossy(), 512 << 20)?
    } else {
        static_input::load(ctx, None, 512 << 20)?
    };
    if !car::is_bom(&inp.bytes) {
        return Err(ToolError::new(ErrorCode::NotSupported, format!("{} is not a BOM store (asset catalogs start with BOMStore)", inp.name)));
    }
    let c = car::parse(&inp.bytes).map_err(|e| format_err(e, "an asset catalog"))?;
    let total = c.renditions.len();
    let page_r: Vec<&car::Rendition> = c.renditions.iter().skip(p.offset).take(p.limit).collect();
    let mut coverage = Coverage::page(page_r.len() as u64, total as u64, p.offset as u64);
    if c.tree_incomplete {
        coverage.status = CoverageStatus::Partial;
    }
    let mut by_format: BTreeMap<String, usize> = BTreeMap::new();
    for r in &c.renditions {
        *by_format.entry(r.pixel_format.clone().unwrap_or_else(|| "unknown".into())).or_insert(0) += 1;
    }
    let mut lims = vec![Limitation::new("pixels_not_decoded", "Rendition headers are read; image, colour and data payloads are not decoded or exported.")];
    lims.push(Limitation::new("best_effort_names", "Attribute and layout names follow the observed format and may not match every catalog version."));
    if !c.warnings.is_empty() {
        lims.push(Limitation::new("catalog_warnings", c.warnings.iter().take(20).cloned().collect::<Vec<_>>().join("; ")));
    }
    let summary = format!(
        "{}: {} facet(s), {} rendition(s){}.{}",
        inp.name,
        c.facets.len(),
        total,
        c.header.as_ref().map(|h| format!(", schema {} storage {}", h.schema_version, h.storage_version)).unwrap_or_default(),
        if c.tree_incomplete { " Some catalog tree entries could not be read." } else { "" }
    );
    let ev = builder(ctx, "apple_assets_list", inp.subject.clone(), json!({"path": inp.path, "offset": p.offset, "limit": p.limit}))
        .result(json!({
            "path": inp.path, "bom": c.bom, "header": c.header, "extended_metadata": c.extended_metadata,
            "key_format": c.key_format, "facets": c.facets, "appearances": c.appearances,
            "tree_incomplete": c.tree_incomplete,
            "renditions_total": total, "renditions_by_pixel_format": by_format, "renditions": page_r,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(coverage)
        .location(loc(&inp))
        .build()?;
    Ok(ToolOutput::evidence(ev))
}

// ---------------------------------------------------------------------------------------------
// apple_dylibs_resolve

/// Lexically normalise `..` and `.` (no file-system access).
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn is_system(path: &Path) -> bool {
    ["/usr/lib", "/System", "/Library/Apple"].iter().any(|folder| path.starts_with(folder))
}

/// A place that isn't looked at, with the outcome when no other has the library; `None` when it can't be there.
fn outside(path: PathBuf) -> Option<(PathBuf, Probe)> {
    // Nearly every Swift program searches /usr/lib/swift, for all its libraries. The system's
    // frameworks are elsewhere, so one that is lost from the bundle must still be reported.
    let framework = path.ancestors().any(|a| a.extension().is_some_and(|e| e == "framework"));
    // macOS opens no path of 1,024 bytes or more. (The loader shortens one that `..` makes that long.)
    if framework && path.starts_with("/usr/lib") || path.as_os_str().len() >= 1024 {
        return None;
    }
    let outcome = if is_system(&path) { "system" } else { "undetermined" };
    Some((path, Probe::Outside(outcome)))
}

/// Where a full path starts that names one of `bases`: its real folder, and the rest of the path.
fn named<'p, 'b>(path: &'p Path, mut bases: impl Iterator<Item = &'b Base>) -> Option<(PathBuf, &'p Path)> {
    bases.find_map(|b| Some((b.real.clone(), path.strip_prefix(&b.given).or_else(|_| path.strip_prefix(&b.real)).ok()?)))
}

/// An image waiting to be loaded: path, inherited run paths (text, defining folder), wanted slice.
type Pending = (PathBuf, Vec<(String, PathBuf)>, Option<String>);

struct Img {
    path: PathBuf,
    deps: macho_deps::MachoDeps,
    arch: String,
}

#[derive(Default)]
struct Trace {
    images: Vec<Value>,
    loaded: BTreeSet<PathBuf>,
    findings: Vec<Value>,
    counts: BTreeMap<&'static str, usize>,
}

/// The bundle, or a root: `/` for this computer, or the folder of a copy of another disk.
struct Base {
    given: PathBuf,
    real: PathBuf,
}

struct Resolver<'a> {
    bundle: PathBuf,
    /// The bundle, then the roots.
    bases: Vec<Base>,
    arch: Option<&'a str>,
    max_images: usize,
    bytes_read: u64,
}

/// Where a path leads.
struct Way {
    to: PathBuf,
    /// The same place by the path's own names. (By its text, `..` behind a link is another place.)
    name: PathBuf,
    /// A link led out of the bundle and the roots.
    by_link: bool,
}

enum Probe {
    Found(PathBuf),
    Absent,
    Escapes(PathBuf),
    /// Not looked at; the outcome when no other place has the library.
    Outside(&'static str),
}

impl Resolver<'_> {
    fn rel(&self, p: &Path) -> String {
        rel_to(&self.bundle, p)
    }

    /// A real path below the bundle or root it is in, as that was given; `None` elsewhere.
    fn inside(&self, real: &Path) -> Option<PathBuf> {
        self.bases.iter().find_map(|b| real.strip_prefix(&b.real).ok().map(|rel| b.given.join(rel)))
    }

    /// Follow `path` from the real folder `at` as the system does: a link at once, so that `..` behind it
    /// goes up from where it leads. Only the bundle and the roots are read; elsewhere a path goes by its
    /// text. The error is the path by its own names, when it leads through something that isn't there.
    fn walk(&self, mut at: PathBuf, path: &Path, links: &mut std::ops::Range<u32>) -> Result<Way, PathBuf> {
        let shown = |at: &Path| self.inside(at).unwrap_or_else(|| at.to_path_buf());
        let (mut name, mut by_link) = (shown(&at), false);
        let mut parts = path.components();
        while let Some(part) = parts.next() {
            if self.inside(&at).is_some() && !at.is_dir() {
                name.push(part);
                name.extend(parts);
                return Err(name);
            }
            match part {
                Component::ParentDir => {
                    // `/..` is `/`, and a root is the `/` of its disk.
                    if self.bases[1..].iter().all(|root| root.real != at) {
                        at.pop();
                    }
                    name = shown(&at);
                }
                Component::Normal(part) => {
                    name.push(part);
                    at.push(part);
                    let Some(to) = self.inside(&at).and_then(|_| std::fs::read_link(&at).ok()) else { continue };
                    at.pop();
                    let (from, rest) = if to.has_root() {
                        let disk = self.bases[1..].iter().filter(|root| at.starts_with(&root.real)).max_by_key(|root| root.real.components().count());
                        let top = || disk.map_or_else(|| PathBuf::from("/"), |root| root.real.clone());
                        named(&to, self.bases[..1].iter().chain(disk)).unwrap_or_else(|| (top(), to.strip_prefix("/").unwrap_or(&to)))
                    } else {
                        (at, to.as_path())
                    };
                    let Some(way) = links.next().and_then(|_| self.walk(from, rest, links).ok()) else {
                        name.extend(parts);
                        return Err(name);
                    };
                    at = way.to;
                    by_link = self.inside(&at).is_none();
                }
                _ => {}
            }
        }
        Ok(Way { to: at, name, by_link })
    }

    /// Look where a path leads from the real folder `at`; `None` when no library can be there. One is found
    /// under its real path, which `@loader_path` in it starts from.
    fn probe(&self, at: PathBuf, path: &Path) -> Option<(PathBuf, Probe)> {
        // macOS follows 32 links, and no more.
        let way = match self.walk(at, path, &mut (0..32)) {
            Ok(way) => way,
            Err(name) => return Some((name, Probe::Absent)),
        };
        if self.inside(&way.to).is_some() {
            // (There is no link left. This gives the name its upper and lower case.)
            let real = std::fs::canonicalize(&way.to).ok().filter(|real| real.is_file()).and_then(|real| self.inside(&real));
            Some((way.name, real.map_or(Probe::Absent, Probe::Found)))
        } else if way.by_link {
            Some((way.name, Probe::Escapes(way.to)))
        } else {
            outside(way.to)
        }
    }

    fn load(&mut self, path: &Path, want: Option<&str>) -> Result<Img, String> {
        let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
        if meta.len() > 1 << 30 || self.bytes_read.saturating_add(meta.len()) > 8 << 30 {
            return Err("size budget reached".into());
        }
        self.bytes_read += meta.len();
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        if !macho_deps::is_thin(&data) && !macho_deps::is_fat(&data) {
            return Err("not a Mach-O file".into());
        }
        let slices = macho_deps::slices(&data).map_err(|e| e.to_string())?;
        let pick = macho_deps::pick_slice(&slices, want.or(self.arch)).ok_or_else(|| {
            format!("no {} slice (has {})", want.or(self.arch).unwrap_or("?"), slices.iter().map(|s| s.arch.as_str()).collect::<Vec<_>>().join(", "))
        })?;
        let bytes = macho_deps::slice_bytes(&data, &pick).ok_or("slice outside the file")?;
        let deps = macho_deps::parse_thin(bytes).map_err(|e| e.to_string())?;
        Ok(Img { path: path.to_path_buf(), deps, arch: pick.arch })
    }

    /// Expand one load path (or run path) to candidate paths.
    fn expand(&self, name: &str, exe_dir: &Path, loader_dir: &Path) -> Option<PathBuf> {
        if let Some(r) = name.strip_prefix("@executable_path") {
            Some(exe_dir.join(r.trim_start_matches('/')))
        } else if let Some(r) = name.strip_prefix("@loader_path") {
            Some(loader_dir.join(r.trim_start_matches('/')))
        } else if name.starts_with('/') {
            Some(PathBuf::from(name))
        } else {
            None
        }
    }

    /// The places to look for a path, as it is spelled, and what is there. One that the program gives in full
    /// (`absolute`) is also looked up in each root.
    fn places(&self, spelled: &Path, absolute: bool) -> Vec<(PathBuf, Probe)> {
        let (bundle, roots) = self.bases.split_at(1);
        let own = match named(spelled, if absolute { bundle } else { &self.bases }.iter()) {
            Some((at, rest)) => self.probe(at, rest),
            None => outside(normalize(spelled)),
        };
        let mut places: Vec<_> = own.into_iter().collect();
        if absolute && !roots.is_empty() {
            // The roots settle it, but not for the system's own libraries: those are seldom files.
            places.retain(|(path, probe)| !matches!(probe, Probe::Outside(_)) || is_system(path));
            places.extend(roots.iter().filter_map(|root| self.probe(root.real.clone(), spelled.strip_prefix("/").unwrap_or(spelled))));
        }
        places
    }

    /// Trace one entry program (an executable or a plug-in bundle hosted by `exe`).
    fn trace(&mut self, entry: &Path, exe: &Path, t: &mut Trace, cancel: &crate::tool::CancelToken) -> Result<(), ToolError> {
        let exe_dir = exe.parent().map(Path::to_path_buf).unwrap_or_default();
        // (image path, run-path chain [(rpath text, defining image dir)])
        let mut queue: VecDeque<Pending> = VecDeque::new();
        queue.push_back((entry.to_path_buf(), Vec::new(), None));
        while let Some((path, chain, want_arch)) = queue.pop_front() {
            cancel.check()?;
            if !t.loaded.insert(path.clone()) {
                continue;
            }
            if t.loaded.len() > self.max_images {
                t.findings.push(json!({"finding": "image-limit-reached", "detail": format!("stopped after {} images", self.max_images)}));
                return Ok(());
            }
            let img = match self.load(&path, want_arch.as_deref()) {
                Ok(i) => i,
                Err(e) => {
                    t.images.push(json!({"path": self.rel(&path), "error": e}));
                    continue;
                }
            };
            let loader_dir = img.path.parent().map(Path::to_path_buf).unwrap_or_default();
            // This image's run paths come first, then those of the images that loaded it.
            let mut rpaths: Vec<(String, PathBuf)> = img.deps.rpaths.iter().map(|r| (r.clone(), loader_dir.clone())).collect();
            rpaths.extend(chain.iter().cloned());
            let mut deps_out = Vec::new();
            for d in &img.deps.dylibs {
                let weak = d.kind == "weak";
                let mut candidates = Vec::new();
                let mut outcome = "unresolved";
                let mut resolved: Option<PathBuf> = None;
                let mut via = None;
                let mut absent_before = Vec::new();
                // The outcome by the places that may hold the library but can't be read.
                let mut elsewhere = None;
                if is_system(Path::new(&d.name)) {
                    outcome = "system";
                } else if let Some(rest) = d.name.strip_prefix("@rpath/") {
                    if rpaths.is_empty() {
                        t.findings.push(json!({"finding": "rpath-without-run-paths", "image": self.rel(&img.path), "dependency": d.name}));
                    }
                    for (rp, def_dir) in &rpaths {
                        let Some(base) = self.expand(rp, &exe_dir, def_dir) else {
                            candidates.push(json!({"rpath": rp, "path": null, "status": "relative-run-path"}));
                            continue;
                        };
                        for (c, probe) in self.places(&base.join(rest), !rp.starts_with('@')) {
                            match probe {
                                Probe::Found(f) => {
                                    candidates.push(json!({"rpath": rp, "path": self.rel(&c), "status": "present"}));
                                    if resolved.is_none() {
                                        resolved = Some(f);
                                        via = Some(rp.clone());
                                    }
                                }
                                Probe::Absent => {
                                    candidates.push(json!({"rpath": rp, "path": self.rel(&c), "status": "absent"}));
                                    if resolved.is_none() {
                                        absent_before.push(self.rel(&c));
                                    }
                                }
                                Probe::Escapes(to) => {
                                    elsewhere = elsewhere.filter(|o| *o == "undetermined").or(Some("unresolved"));
                                    candidates.push(json!({"rpath": rp, "path": self.rel(&c), "status": "escapes-bundle"}));
                                    t.findings.push(json!({"finding": "symlink-escapes-bundle", "image": self.rel(&img.path), "dependency": d.name, "target": to.display().to_string()}));
                                }
                                // Any other folder makes the rest uncertain. More of the same aren't
                                // listed: a file can name thousands.
                                Probe::Outside(o) if elsewhere.is_none() || (o == "undetermined" && elsewhere != Some(o)) => {
                                    elsewhere = Some(o);
                                    candidates.push(json!({"rpath": rp, "path": self.rel(&c), "status": o}));
                                }
                                Probe::Outside(_) => {}
                            }
                        }
                        if resolved.is_some() {
                            break;
                        }
                    }
                    if resolved.is_some() {
                        outcome = "resolved";
                        if !absent_before.is_empty() {
                            t.findings
                                .push(json!({"finding": "skipped-rpath-entry", "image": self.rel(&img.path), "dependency": d.name, "absent": absent_before}));
                        }
                    } else if let Some(o) = elsewhere {
                        outcome = o;
                    }
                } else if let Some(base) = self.expand(&d.name, &exe_dir, &loader_dir) {
                    for (c, probe) in self.places(&base, !d.name.starts_with('@')) {
                        match probe {
                            Probe::Found(f) => {
                                candidates.push(json!({"path": self.rel(&c), "status": "present"}));
                                resolved = Some(f);
                                outcome = "resolved";
                                break;
                            }
                            Probe::Absent => candidates.push(json!({"path": self.rel(&c), "status": "absent"})),
                            Probe::Escapes(to) => {
                                candidates.push(json!({"path": self.rel(&c), "status": "escapes-bundle"}));
                                t.findings.push(json!({"finding": "symlink-escapes-bundle", "image": self.rel(&img.path), "dependency": d.name, "target": to.display().to_string()}));
                            }
                            Probe::Outside(o) => {
                                candidates.push(json!({"path": self.rel(&c), "status": o}));
                                outcome = o;
                            }
                        }
                    }
                } else {
                    outcome = "undetermined";
                    t.findings.push(json!({"finding": "relative-install-name", "image": self.rel(&img.path), "dependency": d.name}));
                }
                if outcome == "unresolved" && weak {
                    outcome = "unresolved-weak";
                }
                *t.counts.entry(outcome).or_insert(0) += 1;
                if let Some(r) = &resolved {
                    let mut next_chain = rpaths.clone();
                    next_chain.truncate(256);
                    queue.push_back((r.clone(), next_chain, Some(img.arch.clone())));
                }
                deps_out.push(json!({
                    "name": d.name, "kind": d.kind, "outcome": outcome,
                    "resolved_path": resolved.as_ref().map(|r| self.rel(r)), "via_rpath": via,
                    "candidates": candidates,
                }));
            }
            t.images.push(json!({
                "path": self.rel(&img.path), "architecture": img.arch, "file_type": img.deps.header.filetype_name,
                "install_name": img.deps.id_dylib.as_ref().map(|d| d.name.clone()), "rpaths": img.deps.rpaths,
                "executable_path": self.rel(exe), "dependencies": deps_out,
            }));
        }
        Ok(())
    }
}

fn apple_dylibs_resolve(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DylibParams = parse_params(params)?;
    if !(1..=20_000).contains(&p.max_images) {
        return Err(ToolError::invalid("max_images must be 1–20000"));
    }
    let start = input_path(ctx, p.path.as_deref())?;
    if p.path.is_none() && ctx.session.active().is_ok_and(|t| !matches!(t.target.kind, TargetKind::Directory | TargetKind::MachO | TargetKind::MachOFat)) {
        return Err(ToolError::invalid("the active target is not an app bundle or Mach-O").with_remediation("Pass path to an .app bundle."));
    }
    let start = normalize(&start);
    // The bundle: the folder itself, or the nearest enclosing .app/.framework/.appex.
    let bundle = if start.is_dir() {
        start.clone()
    } else {
        start
            .ancestors()
            .skip(1)
            .find(|a| a.extension().is_some_and(|e| e == "app" || e == "framework" || e == "appex" || e == "xpc"))
            .map(Path::to_path_buf)
            .or_else(|| start.parent().map(Path::to_path_buf))
            .unwrap_or_default()
    };
    let mut bases = vec![Base { given: bundle.clone(), real: std::fs::canonicalize(&bundle).map_err(|e| ToolError::io(bundle.display(), e))? }];
    let main_exe = if start.is_dir() {
        bundle_executable(&bundle).ok_or_else(|| {
            ToolError::invalid(format!("{} has no bundle executable", bundle.display()))
                .with_remediation("Pass an .app bundle with an Info.plist, or the Mach-O inside it.")
        })?
    } else {
        start.clone()
    };
    for r in &p.roots {
        let mut given = super::artifact_tools::abs_path(r, "roots entry")?;
        // `..` behind a link goes up from where the link leads. Without the link it would be another folder.
        if normalize(&given) != given {
            given = std::fs::canonicalize(&given).map_err(|e| ToolError::invalid(format!("can't open the roots entry {r}: {e}")))?;
        }
        bases.push(Base { real: std::fs::canonicalize(&given).unwrap_or_else(|_| given.clone()), given });
    }
    let arch = p.architecture.map(DyldArch::name);
    let mut res = Resolver { bundle: bundle.clone(), bases, arch, max_images: p.max_images, bytes_read: 0 };
    // A framework's program is usually given through its links; the loader works from the real file.
    let main_exe = match res.places(&main_exe, false).pop() {
        Some((_, Probe::Found(real))) => real,
        _ => main_exe,
    };
    let mut t = Trace::default();
    res.trace(&main_exe, &main_exe, &mut t, &ctx.cancel)?;
    // Other programs in the bundle: executables (their own @executable_path) and plug-in bundles (hosted by the main executable).
    let skip = |_: &str| false;
    let walked = walk_dir(&bundle, &WalkOptions { max_files: 20_000, max_depth: 32, skip_dir: &skip, gitignore: false, include_hidden: false }, &ctx.cancel)?;
    let mut machos = Vec::new();
    for f in &walked.files {
        let mut head = [0u8; 32];
        let ok = std::fs::File::open(&f.abs).and_then(|mut fh| std::io::Read::read(&mut fh, &mut head)).unwrap_or(0) >= 32;
        if !ok || !(macho_deps::is_thin(&head) || macho_deps::is_fat(&head)) {
            continue;
        }
        let ft = if macho_deps::is_thin(&head) {
            macho_deps::header(&head).ok().map(|h| h.filetype)
        } else {
            std::fs::read(&f.abs).ok().and_then(|data| {
                let slices = macho_deps::slices(&data).ok()?;
                let pick = macho_deps::pick_slice(&slices, res.arch)?;
                let bytes = macho_deps::slice_bytes(&data, &pick)?;
                macho_deps::header(bytes).ok().map(|h| h.filetype)
            })
        };
        machos.push((normalize(&f.abs), ft));
    }
    let entries: Vec<(PathBuf, Option<u32>)> = machos.iter().filter(|(p, ft)| !t.loaded.contains(p) && matches!(ft, Some(2) | Some(8))).cloned().collect();
    let mut seen_entries = HashSet::new();
    for (path, ft) in entries {
        if t.loaded.contains(&path) || !seen_entries.insert(path.clone()) {
            continue;
        }
        let exe = if ft == Some(8) { main_exe.clone() } else { path.clone() };
        res.trace(&path, &exe, &mut t, &ctx.cancel)?;
    }
    let unreferenced: Vec<String> = machos.iter().filter(|(p, _)| !t.loaded.contains(p)).map(|(p, _)| res.rel(p)).collect();
    let resolved = t.counts.get("resolved").copied().unwrap_or(0);
    let unresolved = t.counts.get("unresolved").copied().unwrap_or(0);
    let summary = format!(
        "{} image(s) traced from {}: {resolved} resolved, {} system, {unresolved} unresolved, {} weak missing, {} undetermined; {} finding(s), {} Mach-O file(s) never loaded.",
        t.images.len(),
        res.rel(&main_exe),
        t.counts.get("system").copied().unwrap_or(0),
        t.counts.get("unresolved-weak").copied().unwrap_or(0),
        t.counts.get("undetermined").copied().unwrap_or(0),
        t.findings.len(),
        unreferenced.len()
    );
    let mut lims = vec![
        Limitation::new(
            "static_model",
            "A static model of the dynamic linker: environment variables (DYLD_*), the shared cache contents and runtime dlopen calls are not observed.",
        ),
        Limitation::new(
            "system_libraries",
            "Paths under /usr/lib and /System are reported as system: they normally live in the OS shared cache and are not checked on this host. That includes a library the bundle doesn't have when the program also searches such a folder, so one that was lost from the bundle can look the same.",
        ),
    ];
    if t.counts.contains_key("undetermined") {
        lims.push(Limitation::new(
            "outside_bundle",
            "Undetermined libraries may be in a folder outside the bundle. Those folders aren't opened, so this can't say whether the libraries are there. To look on this computer, pass / in roots; to look in a copy of another disk, with the bundle in it, pass the folder of the copy.",
        ));
    }
    if walked.truncated {
        lims.push(Limitation::new(
            "truncated",
            "The bundle walk was cut short by a file, entry or depth limit, or by entries that couldn't be read; some programs were not considered.",
        ));
    }
    // Programs in a folder that couldn't be listed were never looked for.
    lims.extend(unlisted_limitation(&walked.unlisted));
    // A walk cut by any limit, or by a folder it couldn't list, may have missed a program, so the
    // trace isn't complete. Partial counts the images whose loading was attempted (`images`, which
    // records failures too); `loaded` also holds a dependency queued before `max_images` stopped it.
    let coverage = if !walked.truncated && walked.unlisted.is_empty() {
        Coverage::complete(t.loaded.len() as u64)
    } else {
        Coverage { status: CoverageStatus::Partial, examined: Some(t.images.len() as u64), total: None, next_offset: None }
    };
    let name = bundle.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let ev = builder(
        ctx,
        "apple_dylibs_resolve",
        Subject { kind: "bundle".into(), sha256: Some(sha256_hex(bundle.to_string_lossy().as_bytes())), name: Some(name) },
        json!({"path": start, "roots": p.roots, "architecture": p.architecture.map(DyldArch::name), "max_images": p.max_images}),
    )
    .result(json!({
        "bundle": bundle, "main_executable": res.rel(&main_exe), "images": t.images, "findings": t.findings,
        "outcomes": t.counts, "unreferenced_images": unreferenced,
    }))
    .summary(summary)
    .confidence(Confidence::Derived)
    .authority(Authority::OriginalFiles)
    .limitations(lims)
    .coverage(coverage)
    .location(Location::new("path", bundle.display().to_string()))
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err, engine_with};
    use crate::Engine;
    use craft_anything_formats::codesign;
    use craft_anything_testkit::apple as fx;
    use serde_json::json;

    fn tmp(name: &str, bytes: &[u8]) -> String {
        craft_anything_testkit::temp_file(name, bytes).to_string_lossy().into_owned()
    }

    #[test]
    fn macho_and_architectures() {
        let e = engine_with("signed", &fx::macho_signed());
        let r = call(&e, "apple_macho_show", json!({}));
        assert_eq!(r["result"]["selected"]["arch"], "x86_64");
        assert!(r["result"]["libraries"].as_array().unwrap().iter().any(|l| l["name"] == "@rpath/Extras.framework/Extras" && l["kind"] == "weak"));
        assert_eq!(r["result"]["rpaths"][0], "@executable_path/../Frameworks");
        assert_eq!(r["result"]["uuid"], "00112233-4455-6677-8899-AABBCCDDEEFF");
        assert!(r["result"]["imports"].as_array().unwrap().iter().any(|i| i.to_string().contains("puts")), "{}", r["result"]["imports"]);
        let u = tmp("universal", &fx::macho_universal());
        let a = call(&e, "apple_slices_list", json!({"path": u}));
        assert_eq!(a["result"]["universal"], true);
        assert_eq!(a["result"]["slices"].as_array().unwrap().len(), 2);
        let m = call(&e, "apple_macho_show", json!({"path": u, "architecture": "arm64e"}));
        assert_eq!(m["result"]["selected"]["arch"], "arm64");
        let err = call_err(&e, "apple_macho_show", json!({"path": u, "architecture": "i386"}));
        assert!(err.message.contains("x86_64"));
        let junk = tmp("junk.bin", b"not a program at all");
        assert!(call_err(&e, "apple_macho_show", json!({"path": junk})).message.contains("not a Mach-O"));
    }

    #[test]
    fn signature() {
        let e = engine_with("signed", &fx::macho_signed());
        let r = call(&e, "apple_signature_show", json!({}));
        let res = &r["result"];
        assert_eq!(res["signed"], true);
        assert_eq!(res["code_directories"][0]["identifier"], "com.example.notes");
        assert_eq!(res["code_directories"][0]["team_id"], "ABCDE12345");
        assert_eq!(res["entitlements"]["com.apple.security.network.client"], true);
        assert!(res["requirements"][0]["text"].as_str().unwrap().contains("anchor apple generic"));
        // The fixture's page hash is a placeholder: the recomputed hash must not match.
        assert_eq!(res["hash_checks"][0]["result"]["pages_mismatched"].as_array().unwrap().len(), 1);
        let special = res["hash_checks"][0]["result"]["special_slots"].as_array().unwrap();
        assert!(special.iter().any(|s| s["what"] == "entitlements" && s["status"] == "mismatch"));
        assert!(special.iter().any(|s| s["what"] == "requirements" && s["status"] == "mismatch"));
        assert!(special.iter().any(|s| s["what"] == "info-plist" && s["status"] == "absent"));
        assert!(r["summary"].as_str().unwrap().contains("do NOT match"));
        let unsigned = engine_with("plain", &craft_anything_testkit::macho64());
        let u = call(&unsigned, "apple_signature_show", json!({}));
        assert_eq!(u["result"]["signed"], false);
    }

    fn signature_file(signature: &[u8]) -> Vec<u8> {
        // One load command fits in the fixture's 64-byte header area.
        let command: Vec<u8> = [0x1du32, 16, 64, signature.len() as u32].into_iter().flat_map(u32::to_le_bytes).collect();
        let mut bytes = fx::macho_min(fx::CPU_X86_64, 2, &[command], &[]);
        assert_eq!(bytes.len(), 64);
        bytes.extend_from_slice(signature);
        bytes
    }

    #[test]
    fn signature_special_slots_ignore_bytes_past_superblob() {
        let mut signature = fx::code_signature_blob();
        let parsed = codesign::parse(&signature).unwrap();
        let entitlements = parsed.blobs.iter().find(|b| b.slot == 5).unwrap();
        // Retain the child's header, but leave its payload outside the declared signature.
        signature[4..8].copy_from_slice(&(entitlements.offset + 8).to_be_bytes());
        let e = engine_with("short-signature", &signature_file(&signature));
        let r = call(&e, "apple_signature_show", json!({}));
        assert!(r["result"]["entitlements"].is_null());
        let special = r["result"]["hash_checks"][0]["result"]["special_slots"].as_array().unwrap();
        assert_eq!(special.iter().find(|s| s["what"] == "entitlements").unwrap()["status"], "not-checked");

        // The same complete child is still checked when it lies inside the declared extent.
        signature[4..8].copy_from_slice(&parsed.length.to_be_bytes());
        let e = engine_with("complete-signature", &signature_file(&signature));
        let r = call(&e, "apple_signature_show", json!({}));
        assert_eq!(r["result"]["entitlements"]["com.apple.security.network.client"], true);
        let special = r["result"]["hash_checks"][0]["result"]["special_slots"].as_array().unwrap();
        assert_eq!(special.iter().find(|s| s["what"] == "entitlements").unwrap()["status"], "mismatch");
    }

    #[test]
    fn signature_stored_hashes_ignore_bytes_past_superblob() {
        let mut signature = fx::assemble_superblob(&[(0, fx::code_directory_blob())]);
        let parsed = codesign::parse(&signature).unwrap();
        let cd = &parsed.code_directories[0];
        let hash_offset = parsed.length - cd.offset as u32;
        signature[cd.offset + 16..cd.offset + 20].copy_from_slice(&hash_offset.to_be_bytes());
        signature[cd.offset + 24..cd.offset + 28].copy_from_slice(&0u32.to_be_bytes());
        // LC_CODE_SIGNATURE includes these bytes; the superblob does not.
        signature.extend_from_slice(&[0; 32]);
        let e = engine_with("external-page-hash", &signature_file(&signature));
        let r = call(&e, "apple_signature_show", json!({}));
        let checks = &r["result"]["hash_checks"][0]["result"];
        assert_eq!(checks["pages_unchecked"], 1);
        assert_eq!(checks["pages_matched"], 0);
        assert!(checks["pages_mismatched"].as_array().unwrap().is_empty());
    }

    #[test]
    fn signature_missing_special_hashes_are_reported() {
        let mut signature = fx::assemble_superblob(&[(0, fx::code_directory_blob())]);
        let parsed = codesign::parse(&signature).unwrap();
        let cd = &parsed.code_directories[0];
        let special_slots = 7u32;
        let missing_bytes = special_slots * u32::from(cd.hash_size);
        let hash_offset = parsed.length - cd.offset as u32 + missing_bytes;
        signature[cd.offset + 16..cd.offset + 20].copy_from_slice(&hash_offset.to_be_bytes());
        signature[cd.offset + 24..cd.offset + 28].copy_from_slice(&special_slots.to_be_bytes());
        signature[cd.offset + 28..cd.offset + 32].copy_from_slice(&0u32.to_be_bytes());
        // Stored special hashes start at the superblob's end, inside LC_CODE_SIGNATURE only.
        signature.resize(signature.len() + missing_bytes as usize, 0);
        let e = engine_with("external-special-hashes", &signature_file(&signature));
        let r = call(&e, "apple_signature_show", json!({}));
        let checks = &r["result"]["hash_checks"][0]["result"];
        assert_eq!(checks["checked"], true);
        let special = checks["special_slots"].as_array().unwrap();
        let expected = [(-1, "info-plist"), (-2, "requirements"), (-5, "entitlements"), (-7, "der-entitlements"), (-3, "resources")];
        assert_eq!(special.len(), expected.len());
        for (slot, what) in expected {
            let entry = special.iter().find(|s| s["slot"] == slot).unwrap();
            assert_eq!(entry, &json!({"slot": slot, "what": what, "status": "not-checked", "stored": null}));
        }
    }

    #[test]
    fn signature_stored_hashes_stay_inside_code_directory() {
        let mut signature = fx::code_signature_blob();
        let parsed = codesign::parse(&signature).unwrap();
        let cd = &parsed.code_directories[0];
        let hash_offset = cd.length + u32::from(cd.hash_size);
        // Both stored hashes lie beyond the CodeDirectory, inside the complete superblob.
        assert!(cd.offset + hash_offset as usize + usize::from(cd.hash_size) <= signature.len());
        signature[cd.offset + 16..cd.offset + 20].copy_from_slice(&hash_offset.to_be_bytes());
        signature[cd.offset + 24..cd.offset + 28].copy_from_slice(&1u32.to_be_bytes());
        let e = engine_with("hashes-past-code-directory", &signature_file(&signature));
        let r = call(&e, "apple_signature_show", json!({}));
        let checks = &r["result"]["hash_checks"][0]["result"];
        assert_eq!(checks["checked"], true);
        assert_eq!(checks["pages_unchecked"], 1);
        assert_eq!(checks["pages_matched"], 0);
        assert!(checks["pages_mismatched"].as_array().unwrap().is_empty());
        assert_eq!(checks["special_slots"], json!([{"slot": -1, "what": "info-plist", "status": "not-checked", "stored": null}]));
    }

    #[test]
    fn signature_special_hashes_cannot_precede_code_directory() {
        let mut signature = fx::code_signature_blob();
        let parsed = codesign::parse(&signature).unwrap();
        let cd = &parsed.code_directories[0];
        // Absolute subtraction would stay inside the superblob but precede this CodeDirectory.
        assert!(cd.offset >= usize::from(cd.hash_size));
        signature[cd.offset + 16..cd.offset + 20].copy_from_slice(&0u32.to_be_bytes());
        signature[cd.offset + 24..cd.offset + 28].copy_from_slice(&1u32.to_be_bytes());
        signature[cd.offset + 28..cd.offset + 32].copy_from_slice(&0u32.to_be_bytes());
        let e = engine_with("hash-before-code-directory", &signature_file(&signature));
        let r = call(&e, "apple_signature_show", json!({}));
        let checks = &r["result"]["hash_checks"][0]["result"];
        assert_eq!(checks["checked"], true);
        assert_eq!(checks["special_slots"], json!([{"slot": -1, "what": "info-plist", "status": "not-checked", "stored": null}]));
    }

    #[test]
    fn signature_cms_is_verified() {
        // A Mach-O whose CMS genuinely signs its CodeDirectory verifies cryptographically.
        let e = engine_with("cms", &fx::macho_cms_signed());
        let r = call(&e, "apple_signature_show", json!({}));
        let v = &r["result"]["cms_verification"];
        assert_eq!(v["signature_valid"]["status"], "valid", "{v}");
        assert_eq!(v["binds_code_directory"], true);
        assert_eq!(v["authenticated"], true);
        // The signer is self-signed and NOT a bundled Apple root, reported honestly.
        assert!(v["chain"]["trusted_root"].is_null());
        assert!(r["summary"].as_str().unwrap().contains("CMS signature VALID and binds"));
        // Tamper detection is covered at the formats layer (verify::tests::macho_cms_verifies_and_detects_tamper).
    }

    #[test]
    fn plists() {
        let e = Engine::new(crate::testing::session());
        let x = tmp("Info.plist", fx::to_xml(&fx::sample_plist()).as_bytes());
        let r = call(&e, "apple_plist_show", json!({"path": x}));
        assert_eq!(r["result"]["format"], "xml");
        assert_eq!(r["result"]["plist"]["CFBundleIdentifier"], "com.example.notes");
        let b = tmp("Info.bplist", &fx::to_bplist(&fx::sample_plist()));
        assert_eq!(call(&e, "apple_plist_show", json!({"path": b}))["result"]["format"], "binary");
        let m = tmp("exe", &fx::macho_with_info_plist());
        let r = call(&e, "apple_plist_show", json!({"path": m}));
        assert_eq!(r["result"]["source"], "embedded-info-plist");
        let dir = tempfile::tempdir().unwrap();
        let app = fx::write_app_bundle(dir.path());
        let r = call(&e, "apple_plist_show", json!({"path": app}));
        assert_eq!(r["result"]["source"], "bundle-info-plist");
        assert_eq!(r["result"]["plist"]["CFBundleExecutable"], "Notes");
        let ka = tmp("doc.archive", &fx::keyed_archive());
        assert_eq!(call(&e, "apple_plist_show", json!({"path": ka}))["result"]["keyed_archive"], true);
        assert!(call_err(&e, "apple_plist_show", json!({"path": "relative.plist"})).message.contains("absolute"));
    }

    #[test]
    fn demangle() {
        let e = Engine::new(crate::testing::session());
        let r = call(&e, "apple_swift_symbols_demangle", json!({"symbols": ["$s4main6WidgetCMa", "_main", "$s4mai"]}));
        let rows = r["result"]["results"].as_array().unwrap();
        assert_eq!(rows[0]["status"], "demangled");
        assert_eq!(rows[0]["demangled"], "type metadata accessor for main.Widget");
        assert_eq!(rows[1]["status"], "unchanged");
        assert_eq!(rows[2]["status"], "invalid");
        assert!(call_err(&e, "apple_swift_symbols_demangle", json!({"symbols": []})).message.contains("1–10000"));
        assert!(call_err(&e, "apple_swift_symbols_demangle", json!({"symbols": ["a\nb"]})).message.contains("line break"));
    }

    #[test]
    fn interface_builder_and_archives() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let sb = dir.path().join("Main.storyboardc");
        std::fs::create_dir_all(sb.join("UIViewController-abc.nib")).unwrap();
        std::fs::write(sb.join("UIViewController-abc.nib/runtime.nib"), fx::nib_archive()).unwrap();
        std::fs::write(sb.join("UIViewController-abc.nib/objects-13.0+.nib"), fx::nib_archive()).unwrap();
        std::fs::write(sb.join("Window.nib"), fx::keyed_nib()).unwrap();
        std::fs::write(
            sb.join("Info.plist"),
            fx::to_xml(&fx::dict(vec![
                ("UIStoryboardDesignatedEntryPointIdentifier", fx::s("abc")),
                ("UIViewControllerIdentifiersToNibNames", fx::dict(vec![("abc", fx::s("UIViewController-abc"))])),
            ])),
        )
        .unwrap();
        let r = call(&e, "apple_nib_decode", json!({"path": sb}));
        assert_eq!(r["result"]["documents"].as_array().unwrap().len(), 2, "{}", r["result"]);
        assert_eq!(r["result"]["storyboards"][0]["entry_point"], "abc");
        let docs = r["result"]["documents"].as_array().unwrap();
        let ui = docs.iter().find(|d| d["encoding"] == "nib-archive").unwrap();
        assert_eq!(ui["connection_count"], 2);
        let capped = call(&e, "apple_nib_decode", json!({"path": sb, "max_documents": 1, "max_objects": 1}));
        assert_eq!(capped["coverage"]["status"], "partial");
        assert!(call_err(&e, "apple_nib_decode", json!({"path": sb, "max_documents": 65})).message.contains("max_documents"));
        let ka = tmp("doc.archive", &fx::keyed_archive());
        let k = call(&e, "apple_archive_decode", json!({"path": ka, "limit": 3}));
        assert_eq!(k["result"]["tree"]["title"], "Groceries");
        assert_eq!(k["result"]["objects"].as_array().unwrap().len(), 3);
        assert_eq!(k["coverage"]["next_offset"], 3);
        assert!(call_err(&e, "apple_archive_decode", json!({"path": ka, "root": "nope"})).message.contains("root"));
    }

    /// `encodeInteger:forKey:` on the archiver itself puts the number in `$top`, not among the objects.
    #[test]
    fn a_value_the_archiver_was_given_itself_is_read() {
        let e = Engine::new(crate::testing::session());
        let archive = |top: Vec<(&str, fx::P)>| {
            let fx::P::Dict(mut entries) = fx::keyed_archive_value() else { panic!("a dictionary") };
            entries.retain(|(k, _)| k != "$top");
            entries.push(("$top".into(), fx::dict(top)));
            tmp("values.archive", &fx::to_bplist(&fx::P::Dict(entries)))
        };
        let path = archive(vec![("version", fx::P::Int(42)), ("root", fx::P::Uid(1))]);
        let r = call(&e, "apple_archive_decode", json!({"path": path}))["result"].clone();
        assert_eq!((&r["top"], &r["tree"]["title"]), (&json!([{"name": "root", "object": 1}, {"name": "version", "value": 42}]), &json!("Groceries")));
        assert_eq!(call(&e, "apple_archive_decode", json!({"path": path, "root": "version"}))["result"]["tree"], 42);
        assert!(call_err(&e, "apple_archive_decode", json!({"path": path, "root": "nope"})).message.ends_with("root, version"));
        let path = archive(vec![("flag", fx::P::Bool(true))]);
        assert_eq!(call(&e, "apple_archive_decode", json!({"path": path}))["result"]["tree"], true);
        // The entry `root` is the one to start from, also when it is a value. Data isn't listed twice.
        let path = archive(vec![("other", fx::P::Uid(1)), ("root", fx::P::Data(vec![7; 3]))]);
        let r = call(&e, "apple_archive_decode", json!({"path": path}))["result"].clone();
        assert_eq!((&r["root"], &r["tree"]["$data"], r["top"].to_string().contains("BwcH")), (&json!("root"), &json!("BwcH"), false));
        // A list leads to its objects, and stops where a saved answer couldn't be read back.
        let path = archive(vec![("list", (0..140).fold(fx::P::Uid(1), |inner, _| fx::P::Array(vec![inner])))]);
        let deep = call(&e, "apple_archive_decode", json!({"path": path}));
        assert!(serde_json::from_str::<serde_json::Value>(&deep.to_string()).is_ok_and(|read| read["result"]["tree"][0][0].is_array()));
        let path = archive(vec![("list", fx::P::Array(vec![fx::P::Uid(1)]))]);
        assert_eq!(call(&e, "apple_archive_decode", json!({"path": path}))["result"]["tree"][0]["title"], "Groceries");
    }

    #[test]
    fn asset_catalog() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let res = dir.path().join("X.app/Contents/Resources");
        std::fs::create_dir_all(&res).unwrap();
        std::fs::write(res.join("Assets.car"), fx::assets_car()).unwrap();
        let r = call(&e, "apple_assets_list", json!({"path": dir.path().join("X.app"), "limit": 1}));
        assert_eq!(r["result"]["renditions_total"], 2);
        assert_eq!(r["result"]["renditions"].as_array().unwrap().len(), 1);
        assert_eq!(r["result"]["facets"].as_array().unwrap().len(), 2);
        assert_eq!(r["coverage"]["next_offset"], 1);
    }

    #[test]
    fn dylib_resolution() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let app = fx::write_app_bundle(dir.path());
        let r = call(&e, "apple_dylibs_resolve", json!({"path": app}));
        let res = &r["result"];
        let images = res["images"].as_array().unwrap();
        let exe = images.iter().find(|i| i["path"] == "Contents/MacOS/Notes").unwrap();
        let dep = |n: &str| exe["dependencies"].as_array().unwrap().iter().find(|d| d["name"] == n).unwrap().clone();
        assert_eq!(dep("/usr/lib/libSystem.B.dylib")["outcome"], "system");
        let foo = dep("@rpath/Foo.framework/Versions/A/Foo");
        assert_eq!(foo["outcome"], "resolved");
        assert_eq!(foo["resolved_path"], "Contents/Frameworks/Foo.framework/Versions/A/Foo");
        assert_eq!(dep("@rpath/Gone.dylib")["outcome"], "unresolved");
        assert_eq!(dep("@rpath/Optional.dylib")["outcome"], "unresolved-weak");
        let findings = res["findings"].as_array().unwrap();
        assert!(findings.iter().any(|f| f["finding"] == "skipped-rpath-entry"));
        #[cfg(unix)]
        {
            assert_eq!(dep("@rpath/Evil.dylib")["outcome"], "unresolved");
            assert!(findings.iter().any(|f| f["finding"] == "symlink-escapes-bundle"));
        }
        // Bar is loaded once even though Foo names it twice; the plug-in resolves through @executable_path.
        assert_eq!(images.iter().filter(|i| i["path"] == "Contents/Frameworks/Bar.dylib").count(), 1);
        let plugin = images.iter().find(|i| i["path"] == "Contents/PlugIns/Helper.bundle/Contents/MacOS/Helper").unwrap();
        assert_eq!(plugin["dependencies"][0]["outcome"], "resolved");
        assert_eq!(res["unreferenced_images"], json!(["Contents/Frameworks/Unused.dylib"]));
        let foo_img = images.iter().find(|i| i["path"] == "Contents/Frameworks/Foo.framework/Versions/A/Foo").unwrap();
        assert_eq!(foo_img["dependencies"][0]["via_rpath"], "@loader_path/../../..");
        // Starting from the executable inside the bundle gives the same main image.
        let r2 = call(&e, "apple_dylibs_resolve", json!({"path": app.join("Contents/MacOS/Notes"), "architecture": "arm64e"}));
        assert_eq!(r2["result"]["main_executable"], "Contents/MacOS/Notes");
        // The bundle tools also accept the bundle folder.
        let m = call(&e, "apple_macho_show", json!({"path": app}));
        assert_eq!(m["result"]["selected"]["arch"], "arm64");
    }

    /// Write an app bundle: its main program's load commands, then its other Mach-O files (path in
    /// `Contents`, file type, load commands).
    fn app_with(app: &std::path::Path, main: &[Vec<u8>], others: &[(&str, u32, Vec<Vec<u8>>)]) {
        let write = |rel: &str, bytes: &[u8]| {
            let p = app.join("Contents").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        };
        write("Info.plist", fx::to_xml(&fx::dict(vec![("CFBundleExecutable", fx::s("Main"))])).as_bytes());
        write("MacOS/Main", &fx::macho_min(fx::CPU_ARM64, 2, main, &[]));
        for (rel, filetype, commands) in others {
            write(rel, &fx::macho_min(fx::CPU_ARM64, *filetype, commands, &[]));
        }
    }

    /// The loader also looks in run paths that lead out of the bundle. Those folders aren't read, so a
    /// library that may be there isn't missing, and the answer doesn't depend on this computer.
    #[test]
    fn a_library_that_may_be_outside_the_bundle_is_not_called_missing() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Outside.app");
        let load = |name| fx::lc_dylib(0xc, name);
        let main = [
            fx::lc_rpath("/usr/lib/swift"),
            fx::lc_rpath("@executable_path/../Frameworks"),
            fx::lc_dylib(0x8000_0018, "@rpath/libruntime.dylib"),
            load("@rpath/Inside.dylib"),
            load("@rpath/Lost.framework/Lost"),
            load("@rpath/Leaving.dylib"),
            load("@rpath/Folder/Leaving.dylib"),
            load("@loader_path/../../../Shared/Present.dylib"),
            load("@loader_path/../../../Shared/Absent.dylib"),
        ];
        let tool = |run_paths: &[&str]| -> Vec<_> {
            let libraries = ["@rpath/libkit.dylib", "@rpath/libother.dylib", "@rpath/Leaving.dylib"];
            run_paths.iter().map(|p| fx::lc_rpath(p)).chain(libraries.map(load)).collect()
        };
        let first = tool(&["/opt/kit/lib", "/usr/lib/swift", "@executable_path/../Frameworks", "/usr/lib"]);
        let last = tool(&["/usr/lib/swift", "@executable_path/../Frameworks", "/opt/kit/lib"]);
        // The run path itself could be opened, the library in it no longer.
        let deep = format!("/opt/{}", "a/".repeat(505));
        // The loader opens this one, though it is as long: it tries again without the `..`.
        let winding = format!("/opt/{}libkit.dylib", "a/../".repeat(205));
        let long = vec![fx::lc_rpath(&deep), load("@rpath/libkit.dylib"), load(&format!("{deep}libkit.dylib")), load(&winding)];
        app_with(&app, &main, &[("Frameworks/Inside.dylib", 6, vec![]), ("Helpers/First", 2, first), ("Helpers/Last", 2, last), ("Helpers/Long", 2, long)]);
        let library = fx::macho_min(fx::CPU_ARM64, 6, &[], &[]);
        let root = dir.path().join("root");
        for folder in [dir.path().join("Shared"), root.join("opt/kit/lib")] {
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("Present.dylib"), &library).unwrap();
            std::fs::write(folder.join("libkit.dylib"), &library).unwrap();
        }

        let outcomes = |r: &serde_json::Value, image: &str| -> Vec<String> {
            let image = r["result"]["images"].as_array().unwrap().iter().find(|i| i["path"] == image).unwrap();
            image["dependencies"].as_array().unwrap().iter().map(|d| d["outcome"].as_str().unwrap().to_string()).collect()
        };
        let r = call(&e, "apple_dylibs_resolve", json!({"path": app}));
        // The system keeps no frameworks where the first run path leads, so the lost one is still found out.
        let expected = ["system", "resolved", "unresolved", "system", "system", "undetermined", "undetermined"];
        assert_eq!(outcomes(&r, "Contents/MacOS/Main"), expected, "{}", r["result"]);
        let helpers = ["Contents/Helpers/First", "Contents/Helpers/Last"];
        for helper in helpers {
            assert_eq!(outcomes(&r, helper), ["undetermined"; 3], "{helper}");
        }
        assert_eq!(outcomes(&r, "Contents/Helpers/Long"), ["unresolved", "unresolved", "undetermined"]);
        assert_eq!(r["result"]["findings"], json!([]));
        assert!(r["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "outside_bundle"));
        // With a copy of the other folder at hand, what that lacks is left to the system folders.
        let with_root = |root: std::path::PathBuf| call(&e, "apple_dylibs_resolve", json!({"path": app, "roots": [root]}));
        let r = with_root(root);
        for helper in helpers {
            assert_eq!(outcomes(&r, helper), ["resolved", "system", "system"], "{helper}");
        }
        // The folder outside itself may be looked at, too.
        assert_eq!(outcomes(&with_root(dir.path().into()), "Contents/MacOS/Main")[5..], ["resolved", "unresolved"]);
        #[cfg(unix)]
        {
            // `..` behind a link: this is `root` again.
            std::fs::create_dir(dir.path().join("Links")).unwrap();
            std::os::unix::fs::symlink(dir.path().join("Shared"), dir.path().join("Links/Shared")).unwrap();
            assert_eq!(outcomes(&with_root(dir.path().join("Links/Shared/../root")), helpers[0])[0], "resolved");
            // Behind nothing it is no folder, though there is one without that part.
            let nowhere = json!({"path": app, "roots": [dir.path().join("Gone/../root")]});
            assert!(e.call("apple_dylibs_resolve", nowhere, crate::CallOptions::new(crate::Caller::Mcp)).is_err());
            // And this is the folder the bundle is in, under another name.
            std::os::unix::fs::symlink(dir.path(), dir.path().join("Links/Again")).unwrap();
            assert_eq!(outcomes(&with_root(dir.path().join("Links/Again")), "Contents/MacOS/Main")[5..], ["resolved", "unresolved"]);
        }
        // A link in the bundle that leads out of it isn't taken for a system library, whatever there is
        // at its end. It doesn't settle what another folder may have.
        #[cfg(unix)]
        for (library, links) in [
            (3, &[("Leaving.dylib", dir.path().join("Shared/Present.dylib").to_str().unwrap())][..]),
            (3, &[("Leaving.dylib", dir.path().join("Shared").to_str().unwrap())]),
            (3, &[("Leaving.dylib", dir.path().join("Shared/Absent.dylib").to_str().unwrap())]),
            (3, &[("Leaving.dylib", "Folder/Other.dylib"), ("Folder", "../../../Nowhere")]),
            (4, &[("Folder", "../../../Nowhere")]),
            // The second starts from the bundle itself, not from `Frameworks`.
            (4, &[("Folder", "../.."), ("../../Leaving.dylib", "../Nowhere.dylib")]),
        ] {
            let at = |name: &str| app.join("Contents/Frameworks").join(name);
            for (name, target) in links {
                std::os::unix::fs::symlink(target, at(name)).unwrap();
            }
            let r = call(&e, "apple_dylibs_resolve", json!({"path": app}));
            assert_eq!(outcomes(&r, "Contents/MacOS/Main")[library], "unresolved", "{links:?}");
            assert!(r["result"]["findings"].as_array().unwrap().iter().any(|f| f["finding"] == "symlink-escapes-bundle"), "{links:?}");
            for helper in helpers {
                assert_eq!(outcomes(&r, helper)[2], "undetermined", "{helper} {links:?}");
            }
            for (name, _) in links {
                std::fs::remove_file(at(name)).unwrap();
            }
        }
    }

    /// The loader takes `@loader_path` from the real file, also when a framework is loaded, or
    /// opened here, through its links.
    #[cfg(unix)]
    #[test]
    fn a_framework_reached_through_its_links_finds_the_libraries_next_to_the_real_file() {
        use std::os::unix::fs::symlink;
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Linked.app");
        let load = |name| fx::lc_dylib(0xc, name);
        let kit = "Frameworks/Kit.framework/Versions/A/Kit";
        let helper = "Frameworks/Kit.framework/Versions/A/Libraries/Helper.dylib";
        let main = [
            fx::lc_rpath("@executable_path/../Frameworks"),
            load("@rpath/Kit.framework/Kit"),
            load("@rpath/Kit.framework/Versions/Current/Kit"),
            load("@rpath/Kit.framework/Versions/A/Kit"),
            load("@executable_path/Beside.dylib"),
        ];
        let others = [(kit, 6, vec![load("@loader_path/Libraries/Helper.dylib")]), (helper, 6, vec![]), ("Real/Beside.dylib", 6, vec![])];
        app_with(&app, &main, &others);
        // So does a program started through a link, with `@executable_path`.
        std::fs::rename(app.join("Contents/MacOS/Main"), app.join("Contents/Real/Main")).unwrap();
        symlink("../Real/Main", app.join("Contents/MacOS/Main")).unwrap();
        let framework = app.join("Contents/Frameworks/Kit.framework");
        symlink("A", framework.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Kit", framework.join("Kit")).unwrap();
        // The bundle itself may be given through a link too.
        let linked_app = dir.path().join("Alias.app");
        symlink(&app, &linked_app).unwrap();

        for start in [app, linked_app, framework] {
            let r = call(&e, "apple_dylibs_resolve", json!({"path": start}));
            let r = &r["result"];
            let images: Vec<&str> = r["images"].as_array().unwrap().iter().map(|i| i["path"].as_str().unwrap()).collect();
            let kits = images.iter().filter(|p| p.ends_with("Versions/A/Kit")).count();
            assert_eq!((kits, images.iter().filter(|p| p.ends_with("Helper.dylib")).count()), (1, 1), "{images:?}");
            assert_eq!((&r["outcomes"]["unresolved"], &r["unreferenced_images"]), (&json!(null), &json!([])), "{r}");
        }
    }

    /// Links are followed as the system does: from the front, so that `..` behind one goes up from where it
    /// leads. By its text the path is another one. Links outside the bundle and `roots` aren't looked at.
    #[cfg(unix)]
    #[test]
    fn a_library_named_through_a_link_and_back_up_is_looked_for_behind_the_link() {
        use std::os::unix::fs::symlink;
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        // The bundle and the roots are given by a path through a link.
        std::fs::create_dir(dir.path().join("Place")).unwrap();
        symlink("Place", dir.path().join("Alias")).unwrap();
        let at = |place: &str| format!("{}/Alias/{place}", dir.path().display());
        let (kit, own) = (at("Other/Kit.dylib"), at("Up.app/Contents/Frameworks/Kit.dylib"));
        let (looped, into) = (at("Other/Loop"), at("Into/Kit.dylib"));
        let folders = ["Other/Folder", "Other/1/2/3/4", "Up.app/Contents/1/2/3", "root/opt/kit/lib"];
        let mut links = vec![
            ("Up.app/Contents/Frameworks/Folder".to_string(), at(folders[0])),
            ("Up.app/Contents/Frameworks/Again".into(), "Folder".into()),
            ("Up.app/Contents/Frameworks/Deeper".into(), at(folders[1])),
            ("Up.app/Contents/Frameworks/Deep".into(), "../1/2/3".into()),
            ("Up.app/Contents/Frameworks/Circle".into(), "Circle".into()),
            ("Up.app/Contents/Frameworks/Loop.dylib".into(), looped.clone()),
            ("Other/Loop".into(), "Loop".into()),
            ("Up.app/Contents/Frameworks/Round.dylib".into(), into.clone()),
            ("Into".into(), at("Up.app/Contents/Frameworks")),
            ("Up.app/Contents/Frameworks/Own.dylib".into(), own.clone()),
            ("Up.app/Contents/Frameworks/Disk.dylib".into(), "/Other/Kit.dylib".into()),
            ("root/opt/Link".into(), "kit/lib".into()),
            ("root/opt/Full".into(), "/opt/kit/lib".into()),
            ("root/opt/Over".into(), "../../../opt/kit".into()),
            ("Up.app/Contents/Frameworks/1.dylib".into(), "Kit.dylib".into()),
        ];
        links.extend((2..=33).map(|n| (format!("Up.app/Contents/Frameworks/{n}.dylib"), format!("{}.dylib", n - 1))));
        // Each name with its outcome, and where a link leads out of the bundle.
        let cases = [
            (&*at("Up.app/Contents/Frameworks/Folder/../Kit.dylib"), "unresolved", &*kit),
            // (out of the bundle by its text, too)
            (&*at("Up.app/Contents/Frameworks/Deeper/../../../../Kit.dylib"), "unresolved", &*kit),
            ("@executable_path/../Frameworks/Folder/../Kit.dylib", "unresolved", &*kit),
            ("@rpath/Folder/../Kit.dylib", "unresolved", &*kit),
            ("@rpath/Again/../Kit.dylib", "unresolved", &*kit),
            ("@rpath/Loop.dylib", "unresolved", &*looped),
            ("@rpath/Round.dylib", "unresolved", &*into),
            ("@rpath/Disk.dylib", "unresolved", "/Other/Kit.dylib"),
            ("@rpath/Kit.dylib", "resolved", ""),
            ("@rpath/Own.dylib", "resolved", ""),
            // macOS follows 32 links at most.
            ("@rpath/32.dylib", "resolved", ""),
            ("@rpath/33.dylib", "system", ""),
            // There is no way through a folder that isn't there, or through a file.
            ("@rpath/Gone/../Folder/Kit.dylib", "system", ""),
            ("@rpath/Kit.dylib/../Folder/Kit.dylib", "system", ""),
            // Three folders inside each other, in `Contents`.
            ("@executable_path/../Frameworks/Deep/../../../../Top.dylib", "resolved", ""),
            ("@executable_path/../Frameworks/Deep/../../../../Gone.dylib", "unresolved", ""),
            ("@executable_path/../Frameworks/Circle/Kit.dylib", "unresolved", ""),
            // A root is the `/` of its disk, for a link too.
            ("/opt/Link/../Far.dylib", "resolved", ""),
            ("/../opt/Link/../Far.dylib", "resolved", ""),
            ("/opt/Full/../Far.dylib", "resolved", ""),
            ("/opt/Over/Far.dylib", "resolved", ""),
        ];
        let mut main = vec![fx::lc_rpath("@executable_path/../Frameworks"), fx::lc_rpath("/usr/lib/swift"), fx::lc_dylib(0xc, &into)];
        main.extend(cases.map(|(name, ..)| fx::lc_dylib(0xc, name)));
        main.push(fx::lc_dylib(0xc, "@rpath/kit.dylib"));
        let app = dir.path().join("Alias/Up.app");
        app_with(&app, &main, &[("Frameworks/Kit.dylib", 6, vec![]), ("../Top.dylib", 6, vec![])]);
        let any_case = app.join("contents").exists();
        for folder in folders {
            std::fs::create_dir_all(at(folder)).unwrap();
        }
        for (link, to) in &links {
            symlink(to, at(link)).unwrap();
        }
        let library = fx::macho_min(fx::CPU_ARM64, 6, &[], &[]);
        std::fs::write(at("root/opt/kit/Far.dylib"), fx::macho_min(fx::CPU_ARM64, 6, &[fx::lc_dylib(0xc, "@loader_path/lib/Next.dylib")], &[])).unwrap();
        std::fs::write(at("root/opt/kit/lib/Next.dylib"), &library).unwrap();

        let resolve = |roots: &[&str]| call(&e, "apple_dylibs_resolve", json!({"path": app, "roots": roots}))["result"].take();
        let library_of = |r: &serde_json::Value, name: &str| -> serde_json::Value {
            r["images"][0]["dependencies"].as_array().unwrap().iter().find(|d| d["name"] == name).unwrap().clone()
        };
        for there in [false, true] {
            if there {
                std::fs::write(&kit, &library).unwrap();
            }
            let r = resolve(&[&at("root")]);
            for (name, outcome, _) in cases {
                assert_eq!(library_of(&r, name)["outcome"], outcome, "{name}: {r}");
            }
            let left: Vec<_> = r["findings"].as_array().unwrap().iter().map(|f| (f["dependency"].as_str().unwrap(), f["target"].as_str().unwrap())).collect();
            let expected: Vec<_> = cases.iter().filter(|(.., to)| !to.is_empty()).map(|(name, _, to)| (*name, *to)).collect();
            assert_eq!(left, expected);
            let places = |name: &str| library_of(&r, name)["candidates"].clone();
            assert_eq!(places(cases[14].0), json!([{"path": "Top.dylib", "status": "present"}]));
            assert_eq!(places(cases[12].0)[0]["path"], "Contents/Frameworks/Gone/../Folder/Kit.dylib");
            // Each file once, under its real name, also where another case (`kit.dylib`) opens it.
            assert_eq!(library_of(&r, "@rpath/kit.dylib")["outcome"], if any_case { "resolved" } else { "system" });
            let images: Vec<_> = r["images"].as_array().unwrap().iter().map(|i| i["path"].as_str().unwrap()).collect();
            let far = [at("root/opt/kit/Far.dylib"), at("root/opt/kit/lib/Next.dylib")];
            assert_eq!(images, ["Contents/MacOS/Main", "Contents/Frameworks/Kit.dylib", "Top.dylib", &far[0], &far[1]]);
            // The folder that the bundle is in as a copy of a disk, and the other one in it.
            let r = resolve(&[&at(""), &at("root")]);
            for (name, missing) in [("@rpath/Disk.dylib", "system"), (cases[0].0, "unresolved"), ("/opt/Full/../Far.dylib", "resolved")] {
                assert_eq!(library_of(&r, name)["outcome"], if there { "resolved" } else { missing }, "{name}: {r}");
            }
        }
        // A link outside leads into the bundle, on this computer.
        assert_eq!(library_of(&resolve(&[]), &into)["outcome"], "undetermined");
    }

    /// Both bundle walks read only `truncated`: a folder that couldn't be listed was "a limit",
    /// with neither its name nor the reason, and the dylib trace still said it was complete.
    #[test]
    fn a_bundle_folder_that_cant_be_listed_is_named_with_its_reason() {
        use super::super::artifact_tools::walk_testing::{assert_names_unlisted, close, unlisted_message};
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let ui = dir.path().join("Interface");
        std::fs::create_dir_all(ui.join("Closed")).unwrap();
        std::fs::write(ui.join("Window.nib"), fx::keyed_nib()).unwrap();
        std::fs::write(ui.join("Closed/Second.nib"), fx::keyed_nib()).unwrap();
        let app = fx::write_app_bundle(dir.path());
        std::fs::create_dir_all(app.join("Contents/Closed")).unwrap();
        std::fs::write(app.join("Contents/Closed/Tool"), fx::macho_min(fx::CPU_ARM64, 2, &[], &[])).unwrap();

        let nibs = call(&e, "apple_nib_decode", json!({"path": ui}));
        assert_eq!(
            (nibs["result"]["documents_total"].clone(), nibs["coverage"]["status"].clone(), unlisted_message(&nibs)),
            (json!(2), json!("complete"), None)
        );
        let dylibs = call(&e, "apple_dylibs_resolve", json!({"path": app}));
        assert_eq!((dylibs["coverage"]["status"].clone(), unlisted_message(&dylibs)), (json!("complete"), None));
        assert!(dylibs["result"]["images"].as_array().unwrap().iter().any(|i| i["path"] == "Contents/Closed/Tool"), "{}", dylibs["result"]);

        let Some(closed_ui) = close(&ui.join("Closed")) else { return };
        let Some(closed_app) = close(&app.join("Contents/Closed")) else { return };
        let nibs = e.call("apple_nib_decode", json!({"path": ui}), crate::CallOptions::new(crate::Caller::Mcp));
        let dylibs = e.call("apple_dylibs_resolve", json!({"path": app}), crate::CallOptions::new(crate::Caller::Mcp));
        drop((closed_ui, closed_app));
        let (nibs, dylibs) = (nibs.unwrap().to_json(), dylibs.unwrap().to_json());
        assert_eq!(nibs["result"]["documents_total"], 1, "{nibs}");
        assert_names_unlisted(&nibs, "Closed");
        assert!(!dylibs["result"]["images"].as_array().unwrap().iter().any(|i| i["path"] == "Contents/Closed/Tool"));
        assert_names_unlisted(&dylibs, "Contents/Closed");
        assert!(dylibs["limitations"].as_array().unwrap().iter().any(|l| l["code"] == "truncated"), "{dylibs}");
    }

    #[test]
    fn dylib_resolution_discovers_universal_helper() {
        let e = Engine::new(crate::testing::session());
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("UniversalHelper.app");
        let contents = app.join("Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        std::fs::create_dir_all(contents.join("Helpers")).unwrap();
        std::fs::create_dir_all(contents.join("Frameworks")).unwrap();
        std::fs::write(contents.join("Info.plist"), fx::to_xml(&fx::dict(vec![("CFBundleExecutable", fx::s("Main"))]))).unwrap();

        let main = fx::macho_min(fx::CPU_ARM64, 2, &[], &[]);
        let helper = |cpu| fx::macho_min(cpu, 2, &[fx::lc_rpath("@executable_path/../Frameworks"), fx::lc_dylib(0xc, "@rpath/OnlyHelper.dylib")], &[]);
        let universal = craft_anything_testkit::macho_fat(&[helper(fx::CPU_ARM64), helper(fx::CPU_X86_64)]);
        let library = craft_anything_testkit::macho_fat(&[
            fx::macho_min(fx::CPU_ARM64, 6, &[fx::lc_dylib(0xd, "@rpath/OnlyHelper.dylib")], &[]),
            fx::macho_min(fx::CPU_X86_64, 6, &[fx::lc_dylib(0xd, "@rpath/OnlyHelper.dylib")], &[]),
        ]);
        std::fs::write(contents.join("MacOS/Main"), main).unwrap();
        std::fs::write(contents.join("Helpers/Worker"), universal).unwrap();
        std::fs::write(contents.join("Frameworks/OnlyHelper.dylib"), library).unwrap();

        let result = call(&e, "apple_dylibs_resolve", json!({"path": app, "architecture": "arm64"}));
        let images = result["result"]["images"].as_array().unwrap();
        let worker = images.iter().find(|image| image["path"] == "Contents/Helpers/Worker").unwrap();
        assert_eq!(worker["executable_path"], "Contents/Helpers/Worker");
        assert_eq!(worker["dependencies"][0]["outcome"], "resolved");
        assert_eq!(worker["dependencies"][0]["resolved_path"], "Contents/Frameworks/OnlyHelper.dylib");
    }
}
