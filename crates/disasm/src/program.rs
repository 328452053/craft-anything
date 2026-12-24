//! Whole-program analysis: function discovery, basic blocks and control flow, jump tables,
//! cross-references, strings and their uses, import thunks, and the call graph.

use crate::decode::{ArmConsts, Flow, Insn, Kind, Mode, Op, canonical_reg};
use crate::image::Image;
use crate::{Control, DisasmError, is_objc_message, objc_stubs};
use craft_anything_formats::hex_addr;
use craft_anything_formats::strings::Encoding;
use craft_anything_formats::{Format, SymbolKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Bounds on one analysis run.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_functions: usize,
    pub max_insns_per_function: usize,
    pub max_total_insns: usize,
    pub max_xrefs: usize,
    pub max_strings: usize,
    pub string_min_len: usize,
    /// Bytes of data sections scanned for strings and pointers.
    pub max_data_scan: usize,
    pub scan_prologues: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_functions: 50_000,
            max_insns_per_function: 60_000,
            max_total_insns: 6_000_000,
            max_xrefs: 4_000_000,
            max_strings: 200_000,
            string_min_len: 4,
            max_data_scan: 96 << 20,
            scan_prologues: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call,
    Jump,
    Data,
    String,
    /// A pointer stored in data (vtables, callback tables, string tables).
    Pointer,
    /// Through an import slot.
    Import,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Xref {
    #[serde(with = "hex_addr")]
    pub from: u64,
    #[serde(with = "hex_addr")]
    pub to: u64,
    pub kind: XrefKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Term {
    /// Falls into the next block.
    Fall,
    Jump,
    Cond,
    Return,
    /// Indirect jump (a resolved jump table lists its successors).
    Indirect,
    Stop,
    /// Jumps to another function.
    Tail,
    /// Code ran off the end of what we could decode.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Block {
    #[serde(with = "hex_addr")]
    pub start: u64,
    #[serde(with = "hex_addr")]
    pub end: u64,
    pub insns: u32,
    #[serde(with = "hex_addr::vec")]
    pub succs: Vec<u64>,
    pub term: Term,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallSite {
    #[serde(with = "hex_addr")]
    pub site: u64,
    #[serde(with = "hex_addr::opt")]
    pub target: Option<u64>,
    /// Import called through a slot or stub.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import: Option<String>,
    pub indirect: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JumpTable {
    #[serde(with = "hex_addr")]
    pub site: u64,
    #[serde(with = "hex_addr")]
    pub table: u64,
    pub entry_size: u8,
    #[serde(with = "hex_addr::vec")]
    pub targets: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Function {
    #[serde(with = "hex_addr")]
    pub entry: u64,
    pub name: String,
    /// symbol, export, objc, go_pclntab, import_thunk, entry_point, heuristic, generated
    pub name_source: &'static str,
    /// entry_point, symbol, export, function_starts, objc, go_pclntab, stub, call, code_pointer, prologue
    pub discovered_by: &'static str,
    pub blocks: Vec<Block>,
    pub calls: Vec<CallSite>,
    pub insn_count: u32,
    /// Instructions the decoder doesn't know, and the address of the first.
    pub undecoded: u32,
    #[serde(with = "hex_addr::opt")]
    pub first_undecoded: Option<u64>,
    /// Those of them where reading stopped: they aren't in the body.
    #[serde(skip)]
    pub stopped_at: Vec<u64>,
    #[serde(with = "hex_addr")]
    pub end: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thunk_of: Option<String>,
    pub truncated: bool,
    pub jump_tables: Vec<JumpTable>,
    pub unresolved_indirect_jumps: u32,
    #[serde(with = "hex_addr::vec")]
    pub tail_calls: Vec<u64>,
    /// The instruction that leaves for each of `tail_calls`, in the same order.
    #[serde(with = "hex_addr::vec")]
    pub tail_sites: Vec<u64>,
    /// At least one return instruction was reached.
    pub returns: bool,
}

impl Function {
    pub fn size(&self) -> u64 {
        self.blocks.iter().map(|b| b.end.saturating_sub(b.start)).sum()
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.blocks.iter().any(|b| addr >= b.start && addr < b.end)
    }

    /// Bounds enclosing all nonempty body blocks, including code below the entry.
    /// Addresses in gaps still need to be checked with `contains`.
    pub fn address_bounds(&self) -> Option<std::ops::Range<u64>> {
        self.blocks.iter().filter(|b| b.start < b.end).map(|b| b.start..b.end).reduce(|a, b| a.start.min(b.start)..a.end.max(b.end))
    }

    /// (code, message) when instructions of the function couldn't be read.
    pub fn undecoded_limitation(&self) -> Option<(String, String)> {
        undecoded_in([self])
    }

    pub fn block_at(&self, addr: u64) -> Option<&Block> {
        self.blocks.iter().find(|b| addr >= b.start && addr < b.end)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProgString {
    #[serde(with = "hex_addr")]
    pub addr: u64,
    pub file_offset: u64,
    pub byte_len: u64,
    pub encoding: Encoding,
    pub text: String,
    pub section: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SlotInfo {
    pub name: String,
    pub library: Option<String>,
    /// slot or stub
    pub kind: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub functions: usize,
    pub blocks: usize,
    pub instructions: usize,
    pub xrefs: usize,
    pub strings: usize,
    pub discovered_by: BTreeMap<String, usize>,
    pub unresolved_indirect_jumps: usize,
    pub jump_tables: usize,
    pub truncated_functions: usize,
}

/// The analysed program.
#[derive(Debug, Clone)]
pub struct Program {
    pub mode: Mode,
    pub functions: BTreeMap<u64, Function>,
    pub strings: Vec<ProgString>,
    pub xrefs_to: BTreeMap<u64, Vec<Xref>>,
    pub xrefs_from: BTreeMap<u64, Vec<Xref>>,
    pub import_slots: BTreeMap<u64, SlotInfo>,
    pub data_names: BTreeMap<u64, String>,
    pub stats: Stats,
    /// (code, message) pairs: what the analysis couldn't do.
    pub limitations: Vec<(String, String)>,
    /// block start → (end, function entry)
    block_index: BTreeMap<u64, (u64, u64)>,
    name_index: BTreeMap<String, u64>,
    symbol_noreturn: BTreeSet<u64>,
    /// The stub of each import, by its address.
    stubs: BTreeMap<u64, String>,
}

const NORETURN: &[&str] = &[
    "exit",
    "_exit",
    "_Exit",
    "abort",
    "__stack_chk_fail",
    "__assert_fail",
    "__assert_rtn",
    "__cxa_throw",
    "__cxa_rethrow",
    "_Unwind_Resume",
    "longjmp",
    "siglongjmp",
    "pthread_exit",
    "err",
    "errx",
    "verr",
    "verrx",
    "__libc_start_main",
    "__fortify_fail",
    "__chk_fail",
    "ExitProcess",
    "ExitThread",
    "FatalExit",
    "RaiseFailFastException",
    "_invalid_parameter_noinfo_noreturn",
    "__report_gsfailure",
    "_CxxThrowException",
    "objc_exception_throw",
    "swift_unexpectedError",
    "_ZSt9terminatev",
];

const UNDECODED: &str = "instructions_not_decoded";

/// More unknown instructions than this in a row are taken for data. Floating-point code can be
/// long, and the decoder knows little of it.
const MAX_UNDECODED_RUN: usize = 64;

/// (code, message) when instructions of these functions couldn't be read.
pub fn undecoded_in<'a>(functions: impl IntoIterator<Item = &'a Function>) -> Option<(String, String)> {
    let (mut count, mut first) = (0u64, None);
    for f in functions {
        count += u64::from(f.undecoded);
        first = first.into_iter().chain(f.first_undecoded).min();
    }
    let first = first?;
    Some((
        UNDECODED.into(),
        format!("instructions the built-in disassembler doesn't know: {count}, the first at {first:#x}; what they do, and code after them, may be missing"),
    ))
}

fn bare(name: &str) -> &str {
    let n = name.split('@').next().unwrap_or(name);
    n.strip_prefix("__imp_").unwrap_or(n)
}

fn is_noreturn(name: &str) -> bool {
    if is_objc_message(name) {
        return false;
    }
    let b = bare(name);
    NORETURN.contains(&b) || NORETURN.contains(&b.strip_prefix('_').unwrap_or(b)) || b.contains("panicking5panic") || b.starts_with("core::panicking::")
}

/// These do have a return instruction, but it returns to another place: they load a saved stack first.
fn returns_elsewhere(name: &str) -> bool {
    matches!(bare(name).trim_start_matches('_'), "longjmp" | "siglongjmp" | "Unwind_Resume")
}

/// The program's own functions that never return. A name alone doesn't say so: a program can have an
/// `err` of its own. So the bodies are read before any caller is, and a name goes when its body can
/// return. The names left when the reading reaches a limit keep their answer.
fn own_noreturn(ctx: &Ctx<'_>, known: &BTreeSet<u64>, ctl: &dyn Control) -> Result<BTreeSet<u64>, DisasmError> {
    let mut never = BTreeSet::new();
    // Where a body starts, and its size when the file says it.
    let mut named: BTreeMap<u64, u64> = BTreeMap::new();
    let mut elsewhere = BTreeSet::new();
    for s in ctx.img.bin.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Function && is_noreturn(&s.name)) {
        let entry = clean_code_addr(ctx.mode, s.addr);
        never.insert(entry);
        if returns_elsewhere(&s.name) {
            elsewhere.insert(entry);
        } else {
            let size = named.entry(entry).or_default();
            *size = s.size.max(*size);
        }
    }
    named.retain(|entry, _| !elsewhere.contains(entry));
    let mut room = ctx.limits.max_total_insns;
    // A name that goes can be what another one rested on. The rounds are few because a file could
    // hold a chain of any length.
    for _ in 0..8 {
        let before = never.len();
        for (&entry, &size) in &named {
            if !never.contains(&entry) {
                continue;
            }
            match can_return(ctx, known, &never, (entry, size), &mut room, ctl)? {
                Some(true) => never.remove(&entry),
                Some(false) => false,
                None => return Ok(never),
            };
        }
        if never.len() == before {
            break;
        }
    }
    Ok(never)
}

/// Whether a function can return to its caller: it holds a return, leaves the rest to code that can,
/// or can't be read in full. `None` when there is no `room` left to read it.
fn can_return(
    ctx: &Ctx<'_>,
    known: &BTreeSet<u64>,
    never: &BTreeSet<u64>,
    function: (u64, u64),
    room: &mut usize,
    ctl: &dyn Control,
) -> Result<Option<bool>, DisasmError> {
    let mut work = vec![function];
    let mut seen = BTreeSet::new();
    while let Some((entry, size)) = work.pop() {
        if never.contains(&entry) && entry != function.0 || !seen.insert(entry) {
            continue;
        }
        if ctl.cancelled() {
            return Err(DisasmError::Cancelled);
        }
        let limits = Limits { max_insns_per_function: ctx.limits.max_insns_per_function.min(*room), ..ctx.limits.clone() };
        let scan = scan_function(&Ctx { limits: &limits, sym_noreturn: never, ..*ctx }, entry, known);
        *room = room.saturating_sub(scan.insns.len());
        if scan.truncated && *room == 0 {
            return Ok(None);
        }
        if !scan.insns.contains_key(&entry) {
            return Ok(Some(true));
        }
        // After its last call, one that never returns seems to run on into what stands behind it.
        let body = entry..if size == 0 { u64::MAX } else { entry.saturating_add(size) };
        let inside = |a: u64| body.contains(&a) && scan.insns.contains_key(&a);
        for (&a, &(len, flow)) in scan.insns.range(body.clone()) {
            let mut import = None;
            let mut goes_on = false;
            match flow {
                Flow::Return => return Ok(Some(true)),
                Flow::Stop => {}
                Flow::Next => {
                    goes_on = true;
                    // In 32-bit ARM code a return, or a jump through a register, can have a condition.
                    let leaves = |i: Insn| i.kind == Kind::Branch || i.writes.iter().any(|w| w == "r15");
                    if matches!(ctx.mode, Mode::A32 | Mode::T32) && ctx.img.decode(a, false).is_some_and(leaves) {
                        return Ok(Some(true));
                    }
                }
                Flow::Jump { target } | Flow::Cond { target } => {
                    goes_on = matches!(flow, Flow::Cond { .. });
                    import = ctx.stubs.get(&target);
                    work.extend((import.is_none() && !inside(target)).then_some((target, 0)));
                }
                Flow::Call { target } => goes_on = !never.contains(&target) && !ctx.stubs.get(&target).is_some_and(|name| is_noreturn(name)),
                Flow::IndirectCall { slot } => goes_on = !slot.and_then(|s| ctx.slots.get(&s)).is_some_and(|s| is_noreturn(&s.name)),
                Flow::IndirectJump { slot } => {
                    import = slot.and_then(|s| ctx.slots.get(&s)).map(|s| &s.name);
                    let table = scan.jump_tables.iter().find(|t| t.site == a);
                    if import.is_none() && table.is_none() {
                        return Ok(Some(true));
                    }
                    work.extend(table.iter().flat_map(|t| &t.targets).filter(|t| !inside(**t)).map(|&t| (t, 0)));
                }
            }
            // Reading stopped inside the body: at bytes that are no known instruction, or at the limit.
            let next = a.saturating_add(u64::from(len));
            let unread = goes_on && body.contains(&next) && !scan.insns.contains_key(&next) && !known.contains(&next) && ctx.img.is_exec(next);
            if unread || import.is_some_and(|name| !is_noreturn(name)) {
                return Ok(Some(true));
            }
        }
    }
    Ok(Some(false))
}

/// Clear the ARM interworking Thumb bit (`addr | 1`) when analysing Thumb (`Mode::T32`) code,
/// leaving addresses on every other ISA unchanged.
fn clean_code_addr(mode: Mode, addr: u64) -> u64 {
    if mode == Mode::T32 { addr & !1 } else { addr }
}

struct Scan {
    insns: BTreeMap<u64, (u32, Flow)>,
    /// Where instructions the decoder doesn't know are.
    undecoded: BTreeSet<u64>,
    leaders: BTreeSet<u64>,
    calls: Vec<CallSite>,
    xrefs: Vec<Xref>,
    jump_tables: Vec<JumpTable>,
    /// (where it leaves, where to)
    tails: Vec<(u64, u64)>,
    code_ptrs: Vec<u64>,
    truncated: bool,
    unresolved: u32,
    thunk_of: Option<String>,
    /// Returns and indirect jumps that run only under a condition.
    skippable: BTreeSet<u64>,
    returns: bool,
    /// Addresses a computed jump counts from: not entries, though the code takes them.
    jump_bases: BTreeSet<u64>,
}

struct Ctx<'a> {
    img: &'a Image,
    mode: Mode,
    limits: &'a Limits,
    slots: &'a BTreeMap<u64, SlotInfo>,
    stubs: &'a BTreeMap<u64, String>,
    sym_noreturn: &'a BTreeSet<u64>,
    /// Where a further part of a listed function is.
    parts: &'a BTreeSet<u64>,
    /// See `address_fields`.
    address_fields: Option<&'a BTreeSet<u64>>,
}

impl Program {
    /// Analyse a whole image.
    pub fn analyze(img: &Image, limits: &Limits, ctl: &dyn Control) -> Result<Program, DisasmError> {
        let mode = img.mode.ok_or_else(|| DisasmError::Unsupported(format!("{} code isn't supported by the built-in decoder yet", img.bin.arch_name)))?;
        let bin = &img.bin;
        let mut limitations: Vec<(String, String)> = Vec::new();
        // Import slots and stubs.
        let mut slots: BTreeMap<u64, SlotInfo> = BTreeMap::new();
        for s in &bin.import_slots {
            slots.entry(s.addr).or_insert(SlotInfo { name: s.name.clone(), library: s.library.clone(), kind: s.kind });
        }
        let (messages, every_message) = objc_stubs::messages(img, mode, &slots);
        for m in &messages {
            slots.entry(m.stub).or_insert(SlotInfo { name: m.name.clone(), library: m.library.clone(), kind: "stub" });
        }
        if !every_message {
            limitations.push((
                "objc_messages_incomplete".into(),
                "some of the small functions this program sends Objective-C messages with couldn't be read; calls to them don't show the message".into(),
            ));
        }
        ctl.progress(0.02, "finding strings");
        let strings = collect_strings(img, limits);
        if strings.len() >= limits.max_strings {
            limitations.push(("strings_capped".into(), format!("kept the first {} strings", limits.max_strings)));
        }
        // Stubs: Mach-O stub entries from the indirect symbol table, plus PLT entries.
        let mut stubs: BTreeMap<u64, String> = BTreeMap::new();
        for (a, s) in &slots {
            if s.kind == "stub" {
                stubs.insert(*a, s.name.clone());
            }
        }
        scan_plt(img, mode, &slots, &mut stubs);
        let clean = |a: u64| clean_code_addr(mode, a);
        // Filled below, once the entries that end a body are known.
        let sym_noreturn = BTreeSet::new();
        // Seeds.
        let mut seeds: Vec<(u64, &'static str)> = Vec::new();
        if let Some(e) = bin.entry {
            seeds.push((clean(e), "entry_point"));
        }
        for s in &bin.symbols {
            if s.defined && s.kind == SymbolKind::Function && s.addr != 0 {
                seeds.push((clean(s.addr), "symbol"));
            }
        }
        for e in &bin.exports {
            seeds.push((clean(e.addr), "export"));
        }
        for &f in &bin.function_starts {
            seeds.push((clean(f), "function_starts"));
        }
        for a in stubs.keys() {
            seeds.push((*a, "stub"));
        }
        // Names a language's own metadata keeps even in a stripped program, with where they came from.
        let mut meta_names: BTreeMap<u64, (String, &'static str)> = BTreeMap::new();
        for f in craft_anything_formats::go::functions(&img.data) {
            if f.entry != 0 {
                let entry = clean(f.entry);
                meta_names.entry(entry).or_insert((f.name, "go_pclntab"));
                seeds.push((entry, "go_pclntab"));
            }
        }
        if bin.format == Format::MachO {
            let meta = craft_anything_formats::macho::objc_metadata(&img.data, bin);
            for c in &meta.classes {
                for m in &c.methods {
                    if let Some(imp) = m.imp {
                        let entry = clean(imp);
                        let class = match &c.category {
                            Some(cat) => format!("{}({cat})", c.name),
                            None => c.name.clone(),
                        };
                        meta_names.entry(entry).or_insert_with(|| (format!("{}[{class} {}]", m.kind, m.selector), "objc"));
                        seeds.push((entry, "objc"));
                    }
                }
            }
        }
        let all_parts: BTreeSet<u64> = bin.function_parts.iter().map(|&a| clean(a)).filter(|&a| img.is_exec(a)).collect();
        let fields = address_fields(bin);
        let ctx = Ctx { img, mode, limits, slots: &slots, stubs: &stubs, sym_noreturn: &sym_noreturn, parts: &all_parts, address_fields: fields.as_ref() };
        // Where the file lists every function of a section, any other address there is not one.
        let listed: BTreeSet<u64> = if bin.function_starts_complete { bin.function_starts.iter().map(|&f| clean(f)).collect() } else { BTreeSet::new() };
        let may_start = |a: u64| {
            let section = |s: &craft_anything_formats::Section| listed.range(s.addr..s.addr.saturating_add(s.size)).next().is_some();
            listed.is_empty() || listed.contains(&a) || !bin.section_at(a).is_some_and(section)
        };
        let mut known: BTreeSet<u64> = BTreeSet::new();
        let mut queue: VecDeque<(u64, &'static str)> = VecDeque::new();
        for (a, src) in seeds {
            if img.is_exec(a) && known.insert(a) {
                queue.push_back((a, src));
            }
        }
        let sym_noreturn = own_noreturn(&ctx, &known, ctl)?;
        let ctx = Ctx { sym_noreturn: &sym_noreturn, ..ctx };
        struct XrefSlot {
            entry: u64,
            xrefs: Vec<Xref>,
            clipped: bool,
        }
        let mut functions: BTreeMap<u64, Function> = BTreeMap::new();
        let mut xref_slots: Vec<XrefSlot> = Vec::new();
        let mut xref_slot_of: BTreeMap<u64, usize> = BTreeMap::new();
        let mut total_xrefs = 0usize;
        let mut total_insns = 0usize;
        let mut hit_function_cap = false;
        let mut hit_insn_cap = false;
        let mut covered: BTreeMap<u64, u64> = BTreeMap::new();
        let mut parts = all_parts.iter().copied();
        let mut looked_again = 0usize;
        for round in 0.. {
            loop {
                // A part belongs to its function. One that isn't reached from there, as when a
                // switch isn't resolved, is listed on its own.
                let next = queue.pop_front().or_else(|| parts.find(|&a| !is_covered(&covered, a) && known.insert(a)).map(|a| (a, "function_starts")));
                let Some((entry, src)) = next else { break };
                if functions.len().is_multiple_of(64) {
                    if ctl.cancelled() {
                        return Err(DisasmError::Cancelled);
                    }
                    let done = functions.len() as f32;
                    ctl.progress(0.05 + 0.85 * done / (done + queue.len() as f32 + 1.0), &format!("{} functions", functions.len()));
                }
                if functions.len() >= limits.max_functions {
                    hit_function_cap = true;
                    break;
                }
                if total_insns >= limits.max_total_insns {
                    hit_insn_cap = true;
                    break;
                }
                let scan = scan_function(&ctx, entry, &known);
                total_insns += scan.insns.len();
                for c in &scan.calls {
                    if let Some(t) = c.target
                        && img.is_exec(t)
                        && known.insert(t)
                    {
                        queue.push_back((t, "call"));
                    }
                }
                for &(_, t) in &scan.tails {
                    if img.is_exec(t) && known.insert(t) {
                        queue.push_back((t, "call"));
                    }
                }
                for &raw_p in &scan.code_ptrs {
                    let p = clean(raw_p);
                    if !scan.insns.contains_key(&p) && !scan.jump_bases.contains(&raw_p) && p % mode.align() == 0 && may_start(p) && known.insert(p) {
                        queue.push_back((p, "code_pointer"));
                    }
                }
                let room = limits.max_xrefs.saturating_sub(total_xrefs);
                let (f, xrefs, clipped) = build_function(entry, src, scan, room);
                for b in &f.blocks {
                    cover(&mut covered, b);
                }
                total_xrefs += xrefs.len();
                let idx = xref_slots.len();
                xref_slot_of.insert(entry, idx);
                xref_slots.push(XrefSlot { entry, xrefs, clipped });
                functions.insert(entry, f);
            }
            if hit_function_cap || hit_insn_cap {
                break;
            }
            if round == 0 && limits.scan_prologues {
                if ctl.cancelled() {
                    return Err(DisasmError::Cancelled);
                }
                ctl.progress(0.9, "scanning for functions nothing calls");
                for a in prologue_scan(img, mode, &covered) {
                    if may_start(a) && known.insert(a) {
                        queue.push_back((a, "prologue"));
                    }
                }
            }
            if round > 0 {
                if all_parts.is_empty() {
                    break;
                }
                // Only a table read past its end may have led to a part, or to where a jump goes.
                // The scan below leaves that out, so go on with what no function holds then. Each
                // round finds at least one more, and all of them together may look at as much as
                // the first scan.
                covered.clear();
                looked_again += all_parts.len();
                let mut tails = Vec::new();
                for f in functions.values() {
                    if looked_again >= limits.max_total_insns {
                        hit_insn_cap = true;
                        break;
                    }
                    if overran(f, &known) {
                        if ctl.cancelled() {
                            return Err(DisasmError::Cancelled);
                        }
                        let (now, ..) = build_function(f.entry, f.discovered_by, scan_function(&ctx, f.entry, &known), 0);
                        looked_again += now.insn_count as usize;
                        now.blocks.iter().for_each(|b| cover(&mut covered, b));
                        tails.extend(now.tail_calls);
                    } else {
                        looked_again += f.blocks.len();
                        f.blocks.iter().for_each(|b| cover(&mut covered, b));
                    }
                }
                if hit_insn_cap {
                    break;
                }
                let lost = |&t: &u64| img.is_exec(t) && !is_covered(&covered, t) && known.insert(t);
                queue.extend(tails.into_iter().filter(lost).map(|t| (t, "call")));
                parts = all_parts.iter().copied();
                if queue.is_empty() && !parts.clone().any(|a| !is_covered(&covered, a) && !known.contains(&a)) {
                    break;
                }
            }
        }
        // A function scanned before a later-found entry was known may have run on into it, or read
        // a switch table past its end into the next function; scan those again now that every
        // entry is known, so each keeps only its own body.
        let overran: Vec<(usize, &'static str)> =
            functions.values().filter(|f| overran(f, &known)).filter_map(|f| xref_slot_of.get(&f.entry).map(|&idx| (idx, f.discovered_by))).collect();
        // Release all overran slots first, then reconcile overran rescans and clipped-slot
        // refills in a single discovery-order pass so later rescans never jump ahead of earlier
        // clipped slots for freed budget.
        let mut overran_src: Vec<Option<&'static str>> = vec![None; xref_slots.len()];
        for &(idx, src) in &overran {
            if let Some(s) = overran_src.get_mut(idx) {
                *s = Some(src);
            }
            if let Some(slot) = xref_slots.get_mut(idx) {
                total_xrefs = total_xrefs.saturating_sub(slot.xrefs.len());
                drop(std::mem::take(&mut slot.xrefs));
                slot.clipped = false;
            }
        }
        if !overran.is_empty() {
            let mut checks = 0usize;
            for (slot, src) in xref_slots.iter_mut().zip(overran_src) {
                let need_refill = slot.clipped && total_xrefs < limits.max_xrefs;
                if src.is_none() && !need_refill {
                    continue;
                }
                if checks.is_multiple_of(64) && ctl.cancelled() {
                    return Err(DisasmError::Cancelled);
                }
                checks += 1;
                if let Some(src) = src {
                    let scan = scan_function(&ctx, slot.entry, &known);
                    let room = limits.max_xrefs.saturating_sub(total_xrefs);
                    let (f, xrefs, clipped) = build_function(slot.entry, src, scan, room);
                    total_xrefs += xrefs.len();
                    slot.xrefs = xrefs;
                    slot.clipped = clipped;
                    functions.insert(slot.entry, f);
                } else {
                    let prev_len = slot.xrefs.len();
                    let room = limits.max_xrefs.saturating_sub(total_xrefs);
                    let scan = scan_function(&ctx, slot.entry, &known);
                    let extra: Vec<Xref> = scan.xrefs.iter().skip(prev_len).take(room).copied().collect();
                    slot.clipped = scan.xrefs.len() > prev_len.saturating_add(extra.len());
                    drop(scan.xrefs);
                    total_xrefs += extra.len();
                    slot.xrefs.extend(extra);
                }
            }
        }
        let mut all_xrefs: Vec<Xref> = Vec::with_capacity(total_xrefs);
        for slot in xref_slots {
            all_xrefs.extend(slot.xrefs);
        }
        // A message stub loads its selector through a slot; the text it uses is the selector's.
        let room = limits.max_xrefs.saturating_sub(all_xrefs.len());
        all_xrefs.extend(messages.iter().take(room).map(|m| Xref { from: m.load, to: m.selector, kind: XrefKind::Data }));
        if hit_function_cap {
            limitations.push((
                "function_limit".into(),
                format!("function discovery stopped after {} functions; the function list is incomplete and some code is not analysed", limits.max_functions),
            ));
        }
        if hit_insn_cap {
            limitations.push((
                "instruction_limit".into(),
                format!(
                    "function discovery stopped after {} instructions; the function list is incomplete and some code is not analysed",
                    limits.max_total_insns
                ),
            ));
        }
        // Data → code and data → string pointers.
        ctl.progress(0.93, "scanning data for pointers");
        let string_index: BTreeMap<u64, usize> = strings.iter().enumerate().map(|(i, s)| (s.addr, i)).collect();
        pointer_scan(img, mode, limits, &functions, &string_index, &mut all_xrefs);
        let strings = split_at_references(strings, &all_xrefs);
        let string_index: BTreeMap<u64, usize> = strings.iter().enumerate().map(|(i, s)| (s.addr, i)).collect();
        // Re-classify references that land on strings.
        for x in all_xrefs.iter_mut() {
            if matches!(x.kind, XrefKind::Data)
                && let Some((&start, &i)) = string_index.range(..=x.to).next_back()
                && let Some(s) = strings.get(i)
                && x.to < start.saturating_add(s.byte_len.max(1))
            {
                x.kind = XrefKind::String;
                x.to = start;
            }
        }
        all_xrefs.sort_unstable();
        all_xrefs.dedup();
        if all_xrefs.len() >= limits.max_xrefs {
            limitations.push(("xref_limit".into(), format!("kept the first {} cross-references", limits.max_xrefs)));
        }
        let mut xrefs_to: BTreeMap<u64, Vec<Xref>> = BTreeMap::new();
        let mut xrefs_from: BTreeMap<u64, Vec<Xref>> = BTreeMap::new();
        for x in &all_xrefs {
            xrefs_to.entry(x.to).or_default().push(*x);
            xrefs_from.entry(x.from).or_default().push(*x);
        }
        // Names.
        let mut data_names = BTreeMap::new();
        for s in bin.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Data && s.addr != 0) {
            data_names.entry(s.addr).or_insert_with(|| s.name.clone());
        }
        let main_guess = guess_main(img, mode, &functions, &slots);
        let mut names_taken: BTreeSet<String> = BTreeSet::new();
        for f in functions.values_mut() {
            let (name, source) = function_name(img, mode, f, &stubs, &meta_names, main_guess);
            f.name = name;
            f.name_source = source;
            names_taken.insert(f.name.clone());
        }
        let mut name_index = BTreeMap::new();
        for f in functions.values() {
            name_index.entry(f.name.clone()).or_insert(f.entry);
        }
        for s in bin.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Function) {
            if functions.contains_key(&clean(s.addr)) {
                name_index.entry(s.name.clone()).or_insert(clean(s.addr));
                if let Some(d) = &s.demangled {
                    name_index.entry(d.clone()).or_insert(clean(s.addr));
                }
            }
        }
        for e in &bin.exports {
            let addr = clean(e.addr);
            if functions.contains_key(&addr) {
                name_index.entry(e.name.clone()).or_insert(addr);
            }
        }
        let mut block_index = BTreeMap::new();
        let mut stats = Stats { functions: functions.len(), strings: strings.len(), xrefs: all_xrefs.len(), ..Default::default() };
        for f in functions.values() {
            *stats.discovered_by.entry(f.discovered_by.to_string()).or_default() += 1;
            stats.blocks += f.blocks.len();
            stats.instructions += f.insn_count as usize;
            stats.unresolved_indirect_jumps += f.unresolved_indirect_jumps as usize;
            stats.jump_tables += f.jump_tables.len();
            stats.truncated_functions += usize::from(f.truncated);
            for b in &f.blocks {
                block_index.entry(b.start).or_insert((b.end, f.entry));
            }
        }
        if stats.unresolved_indirect_jumps > 0 {
            limitations.push((
                "indirect_jumps_unresolved".into(),
                format!("{} indirect jumps could not be resolved; code they reach may be missing", stats.unresolved_indirect_jumps),
            ));
        }
        limitations.extend(undecoded_in(functions.values()));
        if stats.truncated_functions > 0 {
            limitations.push(("functions_truncated".into(), format!("{} functions hit the per-function instruction limit", stats.truncated_functions)));
        }
        if bin.mitigations.stripped {
            limitations.push(("stripped_binary".into(), "no local symbols: most function names are generated (sub_…)".into()));
        }
        limitations.push((
            "static_analysis_only".into(),
            "functions reached only through computed pointers or at run time may be missing; absence is not proof".into(),
        ));
        ctl.progress(1.0, "done");
        Ok(Program {
            mode,
            functions,
            strings,
            xrefs_to,
            xrefs_from,
            import_slots: slots,
            data_names,
            stats,
            limitations,
            block_index,
            name_index,
            symbol_noreturn: sym_noreturn,
            stubs,
        })
    }

    /// True when function discovery stopped at the function or instruction cap, so the function
    /// list (and everything derived from it) is incomplete.
    pub fn discovery_capped(&self) -> bool {
        self.limitations.iter().any(|(c, _)| c == "function_limit" || c == "instruction_limit")
    }

    /// (code, message) when instructions of any function couldn't be read.
    pub fn undecoded_limitation(&self) -> Option<&(String, String)> {
        self.limitations.iter().find(|(code, _)| code == UNDECODED)
    }

    /// The same known targets used to stop function scanning, independent of call conditions.
    pub(crate) fn call_is_noreturn(&self, call: &CallSite) -> bool {
        call.import.as_deref().is_some_and(is_noreturn) || call.target.is_some_and(|target| self.symbol_noreturn.contains(&target))
    }

    /// The function whose blocks contain `addr` (or whose range does).
    pub fn function_containing(&self, addr: u64) -> Option<&Function> {
        if let Some((_, &(end, f))) = self.block_index.range(..=addr).next_back()
            && addr < end
        {
            return self.functions.get(&f);
        }
        self.functions.range(..=addr).next_back().map(|(_, f)| f).filter(|f| f.contains(addr))
    }

    pub fn function_by_name(&self, name: &str) -> Option<&Function> {
        self.name_index.get(name).and_then(|e| self.functions.get(e))
    }

    /// The string whose bytes contain `addr`.
    pub fn string_at(&self, addr: u64) -> Option<&ProgString> {
        let i = self.strings.partition_point(|s| s.addr <= addr);
        let s = self.strings.get(i.checked_sub(1)?)?;
        (addr < s.addr.saturating_add(s.byte_len.max(1))).then_some(s)
    }

    /// The default name of an address: function, data symbol, import slot, string label.
    pub fn name_at(&self, addr: u64) -> Option<String> {
        if let Some(f) = self.functions.get(&addr) {
            return Some(f.name.clone());
        }
        if let Some(n) = self.data_names.get(&addr) {
            return Some(n.clone());
        }
        if let Some(s) = self.import_slots.get(&addr) {
            return Some(slot_label(s));
        }
        None
    }

    /// Calls and tail jumps into `entry`: (call site, caller function entry).
    pub fn callers(&self, entry: u64) -> Vec<(u64, Option<u64>)> {
        let mut out: Vec<(u64, Option<u64>)> = self
            .xrefs_to
            .get(&entry)
            .map(|v| {
                v.iter()
                    .filter(|x| matches!(x.kind, XrefKind::Call | XrefKind::Jump))
                    .map(|x| (x.from, self.function_containing(x.from).map(|f| f.entry)))
                    .collect()
            })
            .unwrap_or_default();
        // Jumps inside the function itself are not callers.
        out.retain(|(_, f)| *f != Some(entry));
        out.dedup();
        out
    }

    /// Direct callees of a function: (site, target function or import name).
    pub fn callees(&self, f: &Function) -> Vec<Callee> {
        let mut out = Vec::new();
        for c in &f.calls {
            let name = match (c.target, &c.import) {
                (_, Some(i)) => Some(i.clone()),
                (Some(t), None) => self.name_at(t),
                _ => None,
            };
            out.push(Callee { site: c.site, target: c.target, name, import: c.import.is_some(), indirect: c.indirect && c.import.is_none() });
        }
        for (&t, &site) in f.tail_calls.iter().zip(&f.tail_sites) {
            out.push(Callee { site, target: Some(t), name: self.name_at(t), import: false, indirect: false });
        }
        // A jump to the stub of an import calls the import, as a call to the stub does.
        for c in out.iter_mut().skip(f.calls.len()) {
            if let Some(import) = c.target.and_then(|t| self.stubs.get(&t)) {
                (c.name, c.import) = (Some(import.clone()), true);
            }
        }
        out
    }

    /// Every instruction of a function, in address order, with the given formatting.
    pub fn instructions(&self, img: &Image, f: &Function, fmt: bool) -> Vec<Insn> {
        let mut out = Vec::new();
        let mut it = crate::decode::ItBlock::default();
        for b in &f.blocks {
            let mut consts = ArmConsts::default();
            let mut a = b.start;
            while a < b.end && out.len() < 200_000 {
                let Some(mut i) = img.decode(a, fmt) else { break };
                if self.mode == Mode::A64 {
                    consts.apply(&mut i);
                }
                if self.mode == Mode::T32 {
                    it.apply(&mut i);
                }
                a = i.end();
                if i.len == 0 {
                    break;
                }
                out.push(i);
            }
        }
        out
    }

    pub fn function_names(&self) -> impl Iterator<Item = (&String, &u64)> {
        self.name_index.iter()
    }
}

/// A resolved callee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Callee {
    #[serde(with = "hex_addr")]
    pub site: u64,
    #[serde(with = "hex_addr::opt")]
    pub target: Option<u64>,
    pub name: Option<String>,
    pub import: bool,
    pub indirect: bool,
}

/// Display label of an import slot (`__imp_CreateFileW`, `puts@got`).
pub fn slot_label(s: &SlotInfo) -> String {
    if s.kind == "stub" {
        format!("{}@stub", s.name)
    } else if s.library.as_deref().is_some_and(|l| l.to_ascii_lowercase().ends_with(".dll")) {
        format!("__imp_{}", s.name)
    } else {
        format!("{}@got", s.name)
    }
}

/// Packed strings (Rust and Go keep text without terminators, back to back): where code points
/// into the middle of one, a new string starts there.
fn split_at_references(strings: Vec<ProgString>, xrefs: &[Xref]) -> Vec<ProgString> {
    let targets: BTreeSet<u64> = xrefs.iter().filter(|x| matches!(x.kind, XrefKind::Data | XrefKind::String)).map(|x| x.to).collect();
    let mut out = Vec::with_capacity(strings.len());
    for s in strings {
        let end = s.addr.saturating_add(s.byte_len);
        let mut cuts: Vec<usize> = targets
            .range(s.addr.saturating_add(1)..end.max(s.addr.saturating_add(1)))
            .filter_map(|&t| usize::try_from(t - s.addr).ok())
            .filter(|&at| s.text.is_char_boundary(at) && at < s.text.len())
            .collect();
        if cuts.is_empty() || !matches!(s.encoding, Encoding::Ascii | Encoding::Utf8) || s.text.len() as u64 != s.byte_len {
            out.push(s);
            continue;
        }
        cuts.push(s.text.len());
        let mut from = 0usize;
        for to in cuts {
            let Some(text) = s.text.get(from..to) else { continue };
            let at = from as u64;
            out.push(ProgString {
                addr: s.addr.saturating_add(at),
                file_offset: s.file_offset.saturating_add(at),
                byte_len: (to - from) as u64,
                encoding: if text.is_ascii() { Encoding::Ascii } else { Encoding::Utf8 },
                text: text.to_string(),
                section: s.section.clone(),
            });
            from = to;
        }
    }
    out
}

fn collect_strings(img: &Image, limits: &Limits) -> Vec<ProgString> {
    let bin = &img.bin;
    let mut out = Vec::new();
    let raw = matches!(bin.format, Format::Raw | Format::DosCom | Format::DosMz);
    let mut budget = limits.max_data_scan;
    // (name, address, file offset, bytes in the file) of each region to read strings from.
    let regions: Vec<(&str, u64, Option<u64>, u64)> = if bin.sections.is_empty() {
        // No section headers (firmware, or headers removed): every loaded segment, code ones too,
        // as for a raw image, because read-only data often shares the code's segment then.
        // Bytes past the segment's size in memory are not mapped, so they are not read.
        bin.segments.iter().map(|g| (g.name.as_str(), g.addr, Some(g.file_offset), g.file_size.min(g.size))).filter(|&(_, _, _, n)| n > 0).collect()
    } else {
        bin.sections
            .iter()
            .filter(|s| !((s.exec && !raw) || !s.alloc || matches!(s.kind, "debug" | "bss")))
            .map(|s| (s.name.as_str(), s.addr, s.file_offset, s.file_size))
            .collect()
    };
    for (name, addr, file_offset, file_size) in regions {
        if out.len() >= limits.max_strings || budget == 0 {
            break;
        }
        let Some(off) = file_offset.and_then(|o| usize::try_from(o).ok()) else { continue };
        let n = usize::try_from(file_size).unwrap_or(0).min(budget);
        budget -= n;
        let Some(bytes) = img.data.get(off..off.saturating_add(n).min(img.data.len())) else { continue };
        for f in craft_anything_formats::strings::extract(bytes, 0, limits.string_min_len, limits.max_strings - out.len()) {
            out.push(ProgString {
                addr: addr.wrapping_add(f.offset),
                file_offset: off as u64 + f.offset,
                byte_len: f.byte_len,
                encoding: f.encoding,
                text: f.text,
                section: name.to_string(),
            });
        }
    }
    out.sort_by_key(|s| s.addr);
    out.dedup_by_key(|s| s.addr);
    out
}

/// Name PLT-style stubs: each `jmp [slot]` in a `.plt*` section is the stub for that import.
fn scan_plt(img: &Image, mode: Mode, slots: &BTreeMap<u64, SlotInfo>, stubs: &mut BTreeMap<u64, String>) {
    for s in img.bin.sections.iter().filter(|s| s.exec && (s.name.starts_with(".plt") || s.name == "__stubs" || s.name == "__auth_stubs")) {
        let mut a = s.addr;
        let end = s.addr.saturating_add(s.size.min(4 << 20));
        let mut consts = ArmConsts::default();
        let mut it = crate::decode::ItBlock::default();
        let mut stub_start = a;
        while a < end {
            let Some(mut i) = img.decode(a, false).filter(|i| i.kind != Kind::Undecoded) else {
                // At the top of the address space the step would wrap to 0 and walk it all again.
                let Some(next) = a.checked_add(mode.align().max(1)) else { break };
                a = next;
                stub_start = a;
                continue;
            };
            if mode == Mode::A64 {
                consts.apply(&mut i);
            }
            if mode == Mode::T32 {
                it.apply(&mut i);
            }
            if i.cond.is_some() && matches!(i.flow, Flow::Return | Flow::IndirectJump { .. }) {
                // Skipped, it goes on to the next instruction: no stub ends here.
            } else if let Flow::IndirectJump { slot: Some(slot) } = i.flow {
                if let Some(si) = slots.get(&slot) {
                    let start = if s.name.starts_with(".plt") && mode.is_x86() { a & !0xf } else { stub_start };
                    stubs.entry(start.max(s.addr)).or_insert_with(|| si.name.clone());
                }
                stub_start = i.end();
                consts.reset();
            } else if i.flow.ends_block() {
                stub_start = i.end();
                consts.reset();
            }
            a = i.end().max(a + 1);
        }
    }
}

/// Where the code of an image that can be moved holds addresses: the fields its relocations cover.
/// Any other number in such code is only a number, even when the image has code at that address.
/// `None` when numbers have to be taken for addresses.
fn address_fields(bin: &craft_anything_formats::Binary) -> Option<BTreeSet<u64>> {
    // A core file holds a program where it was loaded, with the addresses in place.
    let stays = bin.kind == "core" || bin.kind == "executable" && bin.mitigations.pie != Some(true);
    // PE relocations aren't in `relocations`, and 32-bit PE code does hold addresses as numbers.
    let moved = matches!(bin.format, Format::Elf | Format::MachO) && !stays;
    (moved && bin.relocations.len() == bin.relocation_count).then(|| bin.relocations.iter().map(|r| r.addr).collect())
}

/// `r` is only written in the instruction as a number, in an image whose code holds no address there.
fn is_plain_number(ctx: &Ctx<'_>, ins: &Insn, r: u64) -> bool {
    let Some(fields) = ctx.address_fields else { return false };
    let end = ins.addr.saturating_add(u64::from(ins.len));
    // The number stands last. A relocation before it is the memory operand's.
    let memory = ins.ops.iter().any(|o| matches!(o, Op::Mem(_)));
    let number = if memory { end.saturating_sub(4) } else { ins.addr };
    ctx.mode.is_x86()
        && ins.ops.iter().any(|o| matches!(o, Op::Imm(v) if *v as u64 == r))
        && !ins.ops.iter().any(|o| matches!(o, Op::Mem(m) if m.addr == Some(r)))
        && fields.range(number..end).next().is_none()
}

/// What a register holds that a computed jump's target comes from.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    Base,
    /// Which entry or case: a number, never an address.
    Index,
    /// An address the code reads from.
    Table,
}

/// The addresses a computed jump's target is counted from, each with whether the code reads from it:
/// a switch's table, or a block of the function. An address jumped to as it stands isn't one.
fn jump_bases(ctx: &Ctx<'_>, recent: &VecDeque<Insn>, jmp: &Insn) -> Vec<(u64, bool)> {
    let mut out = Vec::new();
    let mut computed = false;
    let mut from: BTreeMap<String, Part> = BTreeMap::new();
    for i in std::iter::once(jmp).chain(recent.iter().rev()) {
        let mut part = Part::Base;
        if matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. }) {
            // These hold the call's result, not its arguments. Any other register that is used after a call
            // was kept by the callee, as by the functions that compilers make of repeated code.
            let results = match ctx.mode {
                Mode::A64 => ["x0", "x1"],
                Mode::A32 | Mode::T32 => ["r0", "r1"],
                _ => ["rax", "rdx"],
            };
            from.retain(|r, _| !results.contains(&r.as_str()));
        }
        if i.addr != jmp.addr {
            let Some(written) = i.writes.iter().filter_map(|w| from.remove(w)).last() else { continue };
            part = written;
            let refs: Vec<u64> = i.refs.iter().copied().filter(|&r| !is_plain_number(ctx, i, r)).collect();
            if !refs.is_empty() {
                if computed && part != Part::Index && matches!(i.kind, Kind::Lea | Kind::Mov | Kind::Adr | Kind::Add) {
                    out.extend(refs.into_iter().map(|r| (r, part == Part::Table)));
                }
                continue;
            }
        }
        for r in &i.reads {
            from.entry(r.clone()).and_modify(|p| *p = if *p == Part::Table { *p } else { part }).or_insert(part);
        }
        for (k, o) in i.ops.iter().enumerate() {
            match o {
                Op::Mem(m) => {
                    // Unscaled, either of the two registers can hold the address.
                    if let Some(index) = &m.index {
                        computed = true;
                        let scaled = m.scale > 1 || m.index_shift.is_some();
                        let unscaled = if i.kind == Kind::Lea { part } else { Part::Table };
                        from.insert(canonical_reg(index), if scaled { Part::Index } else { unscaled });
                    }
                    if let Some(base) = m.base.as_ref().filter(|_| i.kind != Kind::Lea) {
                        from.insert(canonical_reg(base), Part::Table);
                    }
                }
                Op::Shifted { reg, .. } if i.kind == Kind::Add => {
                    computed = true;
                    from.insert(canonical_reg(reg), Part::Index);
                }
                Op::Reg(_) if i.kind == Kind::Add && k + 1 == i.ops.len() => computed = true,
                _ => {}
            }
        }
    }
    out
}

fn scan_function(ctx: &Ctx<'_>, entry: u64, known: &BTreeSet<u64>) -> Scan {
    let img = ctx.img;
    let mut sc = Scan {
        insns: BTreeMap::new(),
        undecoded: BTreeSet::new(),
        leaders: BTreeSet::new(),
        calls: Vec::new(),
        xrefs: Vec::new(),
        jump_tables: Vec::new(),
        tails: Vec::new(),
        code_ptrs: Vec::new(),
        truncated: false,
        unresolved: 0,
        thunk_of: None,
        skippable: BTreeSet::new(),
        returns: false,
        jump_bases: BTreeSet::new(),
    };
    sc.leaders.insert(entry);
    // Instructions the decoder doesn't know that lead to no code of this function: padding or data.
    let mut data: BTreeSet<u64> = BTreeSet::new();
    // What the function's own instructions load from beside the code.
    let mut literals: BTreeSet<u64> = BTreeSet::new();
    let mut work = vec![entry];
    let mut consts = ArmConsts::default();
    let mut recent: VecDeque<Insn> = VecDeque::new();
    let mut it = crate::decode::ItBlock::default();
    let first = first_real(img, entry);
    // Where each branch leads to and where it stands, for the switches of arm64 and of Visual C++.
    let mut branches: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut proofs = Vec::new();
    // The check and the jump of each switch of Visual C++.
    let mut checks: Vec<(u64, u64)> = Vec::new();
    let visual_cpp = ctx.mode == Mode::X64 && img.bin.format == Format::Pe;
    while let Some(start) = work.pop() {
        let mut a = start;
        // Instructions the decoder doesn't know (true), and padding behind them. The address is what only
        // that one loads.
        let mut gap: Vec<(u64, bool, Option<u64>)> = Vec::new();
        recent.clear();
        consts.reset();
        loop {
            if sc.insns.contains_key(&a) {
                sc.undecoded.extend(gap.drain(..).filter(|g| g.1).map(|g| g.0));
                break;
            }
            if data.contains(&a) {
                // Another way to it, which stops here.
                gap.push((a, true, None));
                break;
            }
            if a != start && literals.contains(&a) {
                break;
            }
            if sc.insns.len() >= ctx.limits.max_insns_per_function {
                sc.truncated = true;
                break;
            }
            if a != entry && a != start && known.contains(&a) && !sc.leaders.contains(&a) {
                if !gap.is_empty() {
                    break;
                }
                // Fell through into another function's entry: treat as a tail.
                sc.tails.push((recent.back().map_or(start, |i| i.addr), a));
                break;
            }
            if !img.is_exec(a) {
                break;
            }
            // Behind padding stands another function, though nothing names it.
            if !gap.is_empty() && img.read(a, 4).is_some_and(|code| arm_prologue(ctx.mode, code)) {
                break;
            }
            let decoded = img.decode(a, false);
            if let Some(i) = decoded.as_ref().filter(|i| i.kind != Kind::Undecoded) {
                let behind = !gap.is_empty() || !sc.undecoded.is_empty();
                if behind && i.end() <= a {
                    // Code doesn't go on to the last address.
                    break;
                }
                if !gap.is_empty() && may_be_padding(i) {
                    gap.push((a, false, None));
                } else {
                    sc.undecoded.extend(gap.drain(..).filter(|g| g.1).map(|g| g.0));
                }
            } else if gap.len() < MAX_UNDECODED_RUN && may_hold_code(img, ctx.mode, a) {
                gap.push((a, true, None));
            } else {
                break;
            }
            let Some(mut ins) = decoded else { break };
            if let Some(literal) = literal_read(ctx.mode, &ins)
                && literals.insert(literal)
                && let Some(last) = gap.last_mut()
            {
                last.2 = Some(literal);
            }
            if ctx.mode == Mode::A64 {
                consts.apply(&mut ins);
            }
            if ctx.mode == Mode::T32 {
                it.apply(&mut ins);
            }
            sc.insns.insert(a, (ins.len, ins.flow));
            for &r in &ins.refs {
                if img.is_mapped(r) && !is_plain_number(ctx, &ins, r) {
                    let kind = if ctx.slots.contains_key(&r) { XrefKind::Import } else { XrefKind::Data };
                    sc.xrefs.push(Xref { from: a, to: r, kind });
                    if matches!(ins.kind, Kind::Lea | Kind::Mov | Kind::Push | Kind::Adr | Kind::Add) && img.is_exec(r) && !ctx.slots.contains_key(&r) {
                        sc.code_ptrs.push(r);
                    }
                }
            }
            let next = ins.end();
            // The table of an arm64 or Visual C++ switch, and whether the check in front of the jump says that these are
            // all of its cases.
            let mut switch = None;
            let mut cases_missing = false;
            if ctx.mode == Mode::A64 || visual_cpp {
                if let Flow::Jump { target } | Flow::Cond { target } = ins.flow {
                    branches.insert((target, a));
                }
                // Real cases are code of their own, so more references than instructions come from a made-up file.
                if ins.flow == (Flow::IndirectJump { slot: None }) && sc.xrefs.len() < ctx.limits.max_insns_per_function {
                    if visual_cpp {
                        if let Some((jt, check)) = image_base_table(img, &recent, &ins) {
                            let whole = matches!(check, Some((_, true)));
                            cases_missing = check.is_some() && !whole;
                            checks.extend(check.filter(|_| whole).map(|(check, _)| (check, a)));
                            switch = Some((jt, whole));
                        }
                    } else if let Some((jt, proof)) = crate::a64_switch::find(img, entry, &sc.insns, &branches, &ins) {
                        branches.extend(jt.targets.iter().map(|&t| (t, a)));
                        switch = Some((jt, true));
                        proofs.push(proof);
                    }
                }
            }
            match ins.flow {
                Flow::Next => {}
                Flow::Jump { target } => {
                    sc.xrefs.push(Xref { from: a, to: target, kind: XrefKind::Jump });
                    if let Some(name) = ctx.stubs.get(&target).filter(|_| a == first) {
                        sc.thunk_of = Some(name.clone());
                    }
                    // An unconditional jump below the entry, to code this function hasn't
                    // reached another way, leaves it: a tail call to a function nothing else
                    // names (a stripped program's `frame_dummy` jumping to `register_tm_clones`,
                    // or a jump to a `.cold` part). Its target is analysed as a function of its own.
                    // The exception table tells of parts, which stay with it.
                    let below = target < entry && !sc.leaders.contains(&target) && !sc.insns.contains_key(&target) && !ctx.parts.contains(&target);
                    if target != entry && (known.contains(&target) || !img.is_exec(target) || below) {
                        sc.tails.push((a, target));
                    } else {
                        sc.leaders.insert(target);
                        work.push(target);
                    }
                    break;
                }
                Flow::Cond { target } => {
                    sc.xrefs.push(Xref { from: a, to: target, kind: XrefKind::Jump });
                    sc.leaders.insert(next);
                    // A branch to another function's entry is a conditional tail call, not this body.
                    if target != entry && known.contains(&target) {
                        sc.tails.push((a, target));
                    } else {
                        sc.leaders.insert(target);
                        work.push(target);
                    }
                }
                Flow::Call { target } => {
                    sc.xrefs.push(Xref { from: a, to: target, kind: XrefKind::Call });
                    let import = ctx.stubs.get(&target).cloned();
                    let noreturn = import.as_deref().is_some_and(is_noreturn) || ctx.sym_noreturn.contains(&target);
                    sc.calls.push(CallSite { site: a, target: Some(target), import, indirect: false });
                    if noreturn && ins.cond.is_none() {
                        break;
                    }
                }
                Flow::IndirectCall { slot } => {
                    let import = slot.and_then(|s| ctx.slots.get(&s)).map(|s| s.name.clone());
                    if let Some(s) = slot {
                        sc.xrefs.push(Xref { from: a, to: s, kind: if import.is_some() { XrefKind::Import } else { XrefKind::Data } });
                    }
                    let noreturn = import.as_deref().is_some_and(is_noreturn);
                    sc.calls.push(CallSite { site: a, target: None, import, indirect: true });
                    if noreturn && ins.cond.is_none() {
                        break;
                    }
                }
                Flow::IndirectJump { slot } => {
                    // The known function starts around the jump. A switch stays between them.
                    let lo = known.range(..=a).next_back().copied().unwrap_or(entry).min(entry);
                    let hi = known.range(a.saturating_add(1)..).next().copied().unwrap_or(u64::MAX);
                    let bases = jump_bases(ctx, &recent, &ins);
                    sc.jump_bases.extend(bases.iter().map(|&(base, _)| base));
                    if let Some(si) = slot.and_then(|s| ctx.slots.get(&s)) {
                        if a == first && ins.cond.is_none() {
                            sc.thunk_of = Some(si.name.clone());
                        }
                        sc.calls.push(CallSite { site: a, target: None, import: Some(si.name.clone()), indirect: true });
                    } else if let Some((mut jt, whole)) = switch.or_else(|| Some((jump_table(img, &recent, &ins)?, false))) {
                        // A switch stays inside its own function: entries outside the known
                        // function starts around the jump were read past the table's end. With a
                        // check in front every entry is a case, wherever the compiler put it.
                        if !whole {
                            jt.targets.retain(|&t| t >= lo && t < hi);
                        }
                        if visual_cpp {
                            branches.extend(jt.targets.iter().map(|&t| (t, a)));
                        }
                        for &t in &jt.targets {
                            sc.xrefs.push(Xref { from: a, to: t, kind: XrefKind::Jump });
                            // A table entry on another function's entry is a tail (or the table was
                            // read past its end): never this function's body.
                            if t != entry && known.contains(&t) {
                                sc.tails.push((a, t));
                            } else {
                                sc.leaders.insert(t);
                                work.push(t);
                            }
                        }
                        if jt.targets.is_empty() || cases_missing {
                            sc.unresolved += 1;
                        }
                        if !jt.targets.is_empty() {
                            sc.jump_tables.push(jt);
                        }
                    } else {
                        sc.unresolved += 1;
                        // The block the distances count from is one of the cases, unless it is another function.
                        for (base, read) in bases {
                            if !read && base >= lo && base < hi && !known.contains(&base) && !sc.insns.contains_key(&base) {
                                sc.leaders.insert(base);
                                work.push(base);
                            }
                        }
                    }
                    if ins.cond.is_none() {
                        break;
                    }
                    sc.skippable.insert(a);
                }
                Flow::Return => {
                    sc.returns = true;
                    if ins.cond.is_none() {
                        break;
                    }
                    sc.skippable.insert(a);
                }
                Flow::Stop => break,
            }
            if recent.len() >= 12 {
                recent.pop_front();
            }
            recent.push_back(ins);
            if next <= a {
                break;
            }
            a = next;
        }
        // Only the first counts: it says where reading stopped.
        sc.undecoded.extend(gap.first().map(|g| g.0));
        // What looked like loads there wasn't.
        while let (Some(x), Some(first), Some(last)) = (sc.xrefs.last(), gap.first(), gap.last())
            && (first.0..=last.0).contains(&x.from)
        {
            sc.xrefs.pop();
        }
        for (a, unknown, literal) in gap {
            sc.insns.remove(&a);
            if let Some(literal) = literal {
                literals.remove(&literal);
            }
            if unknown {
                data.insert(a);
            }
        }
    }
    // The code reads from the one address and counts from the other: they are no functions.
    let data: BTreeSet<u64> = proofs.iter().flat_map(|p| p.data).collect();
    sc.code_ptrs.retain(|p| !data.contains(p));
    let mut steps = sc.insns.len().saturating_mul(8);
    sc.unresolved += proofs.iter().filter(|p| !p.holds(img, entry, &sc.insns, &branches, &mut steps)).count() as u32;
    // When a branch leads to between the check of a switch and its jump, the check says nothing about the values that come
    // that way. The cases it lets through stay, but there may be more.
    let entered = |&&(check, jmp): &&(u64, u64)| branches.range((check + 1, 0)..=(jmp, u64::MAX)).next().is_some();
    sc.unresolved += checks.iter().filter(entered).count() as u32;
    sc
}

/// The first instruction of the function that isn't a landing pad (`endbr64`, `bti`).
fn first_real(img: &Image, entry: u64) -> u64 {
    match img.decode(entry, false) {
        Some(i) if i.kind == Kind::Nop => i.end(),
        _ => entry,
    }
}

/// Where an ARM instruction loads a literal from, which is data and not code.
fn literal_read(mode: Mode, i: &Insn) -> Option<u64> {
    match mode {
        Mode::A64 if i.kind == Kind::Load => i.ops.iter().find_map(|o| if let Op::Addr(a) = o { Some(*a) } else { None }),
        Mode::A32 | Mode::T32 => i.refs.first().copied(),
        _ => None,
    }
}

/// Whether an instruction changes nothing, as those between two functions do (`nop`, `mov r0, r0`).
fn may_be_padding(i: &Insn) -> bool {
    match (i.kind, i.ops.as_slice()) {
        (Kind::Nop, _) => true,
        (Kind::Other, []) => i.flow == Flow::Next && i.writes.is_empty(),
        (Kind::Mov, [to, from]) => to == from,
        _ => false,
    }
}

/// Whether bytes that aren't a known instruction can still be one. A file's headers can be mapped
/// with its code, and a wrong stub size leads between instructions.
fn may_hold_code(img: &Image, mode: Mode, a: u64) -> bool {
    a.is_multiple_of(mode.align()) && (img.bin.sections.is_empty() || img.bin.section_at(a).is_some())
}

/// Recover a jump table for an indirect jump, from the instructions just before it.
fn jump_table(img: &Image, recent: &VecDeque<Insn>, jmp: &Insn) -> Option<JumpTable> {
    let bound = recent
        .iter()
        .rev()
        .find_map(|i| match (i.kind, i.ops.get(1)) {
            (Kind::Cmp, Some(Op::Imm(n))) if *n >= 0 && *n < 4096 => Some(*n as usize + 1),
            _ => None,
        })
        .unwrap_or(256);
    let ptr = img.pointer_size();
    // Absolute table: jmp [table + idx*ptr].
    if let Some(Op::Mem(m)) = jmp.ops.first()
        && m.index.is_some()
        && m.base.is_none()
        && (m.scale as u64 == ptr)
    {
        let table = m.disp as u64;
        return read_table(img, jmp.addr, table, ptr as u8, bound, |v| v);
    }
    let Some(Op::Reg(_)) = jmp.ops.first() else { return None };
    // Absolute table loaded into a register: mov reg, [table + idx*ptr]; jmp reg.
    if let Some(m) = recent.iter().rev().find_map(|i| match (i.kind, i.ops.get(1)) {
        (Kind::Mov, Some(Op::Mem(m))) if m.base.is_none() && m.index.is_some() && u64::from(m.scale) == ptr => Some(m.clone()),
        _ => None,
    }) {
        return read_table(img, jmp.addr, m.disp as u64, ptr as u8, bound, |v| v);
    }
    // Relative table (PIC): lea base, [rip+T]; movsxd r, [base + idx*4]; add r, base; jmp r.
    let has_movsx = recent.iter().any(|i| matches!((i.kind, i.ops.get(1)), (Kind::MovSx, Some(Op::Mem(m))) if m.index.is_some() && m.scale == 4));
    let table = recent.iter().rev().find_map(|i| match (i.kind, i.ops.get(1)) {
        (Kind::Lea, Some(Op::Mem(m))) => m.addr,
        _ => None,
    })?;
    if !has_movsx {
        return None;
    }
    read_table(img, jmp.addr, table, 4, bound, move |v| table.wrapping_add(v as u32 as i32 as i64 as u64))
}

/// A `switch` as Visual C++ writes it for x64: `mov ecx, [rdx + rax*4 + T]; add rcx, rdx; jmp rcx`. `rdx` holds the image
/// base, and T and the entries count from there. When many values share a case, a table of bytes in front of it says
/// which entry each value takes: `movzx eax, byte [rdx + rax + I]`. With a check in front that limits the value, also says
/// where that stands, and whether these are all the cases that it lets through.
fn image_base_table(img: &Image, recent: &VecDeque<Insn>, jmp: &Insn) -> Option<(JumpTable, Option<(u64, bool)>)> {
    let base = img.bin.image_base;
    let at = |rva: i64| u64::try_from(rva).ok().and_then(|r| base.checked_add(r));
    let reg = |i: &Insn, n: usize| if let Some(Op::Reg(r)) = i.ops.get(n) { Some(canonical_reg(r)) } else { None };
    // Whether it's all of a register, not only `cl` or `cx`. `ecx` counts: writing it clears the rest.
    let full = |i: &Insn, n: usize| matches!(i.ops.get(n), Some(Op::Reg(r)) if r.starts_with('e') || r.starts_with('r') && !r.ends_with(['w', 'l']));
    // A function called may change the flags and the registers that it needn't keep.
    let call = |i: &Insn| matches!(i.flow, Flow::Call { .. } | Flow::IndirectCall { .. });
    let writes = |i: &Insn, r: &str| i.writes.iter().any(|w| w == r) || call(i) && matches!(r, "rax" | "rcx" | "rdx" | "r8" | "r9" | "r10" | "r11");
    // The last instruction before the `end`th that writes a register.
    let writer = |r: &str, end: usize| (0..end).rev().find_map(|n| recent.get(n).filter(|i| writes(i, r)).map(|i| (n, i)));
    // How many values of a register reach the `end`th instruction, by the `cmp` and `ja` or the mask in front of it, and
    // where that check stands.
    let values = |mut r: String, end: usize| {
        let mut above = false;
        for i in recent.iter().take(end).rev() {
            let own = full(i, 0) && reg(i, 0).as_ref() == Some(&r);
            match (i.mnemonic.as_str(), i.ops.get(1)) {
                (op @ ("cmp" | "and"), Some(Op::Imm(n @ 0..4096))) if own && (above || op == "and") => {
                    return usize::try_from(n + 1).ok().map(|n| (n, i.addr));
                }
                ("mov" | "movsxd", Some(Op::Reg(from))) if own && full(i, 1) => r = canonical_reg(from),
                ("cdqe", _) => {}
                _ if writes(i, &r) => return None,
                // The branch goes by the flags of the last instruction in front of it that sets them, and keeps no value
                // away from the jump when it leads there itself.
                _ => {
                    let here = matches!(i.flow, Flow::Cond { target } if target > i.addr && target <= jmp.addr);
                    above = i.cond.as_ref().map_or(above && !i.sets_flags && !call(i), |c| *c == crate::decode::Cond::Above && !here);
                }
            }
        }
        None
    };

    // Whether a register can hold the image base at the `end`th instruction: often it's set far in front.
    let is_base =
        |r: &str, end: usize| writer(r, end).is_none_or(|(_, i)| matches!(i.ops.get(1), Some(Op::Mem(m)) if i.kind == Kind::Lea && m.addr == Some(base)));

    let to = reg(jmp, 0)?;
    // `adc` is an addition too, but of one more when the last comparison says so, and `add ecx, edx` loses the upper half.
    let (add, sum) = writer(&to, recent.len()).filter(|(_, i)| i.mnemonic == "add" && matches!(i.ops.first(), Some(Op::Reg(r)) if *r == to))?;
    let other = reg(sum, 1)?;
    // One of the two is the entry, the other holds the image base.
    let (load, entry) = [(&to, &other), (&other, &to)].into_iter().filter(|(_, b)| is_base(b, add)).find_map(|(r, _)| {
        let (n, i) = writer(r, add)?;
        match i.ops.get(1) {
            Some(Op::Mem(m)) if i.mnemonic == "mov" && m.size == 4 && m.scale == 4 && m.base.as_ref().is_some_and(|b| is_base(&canonical_reg(b), n)) => {
                Some((n, m))
            }
            _ => None,
        }
    })?;
    let index = canonical_reg(entry.index.as_deref()?);
    // The entries that the values which reach the jump take, and where the check stands.
    let taken = values(index.clone(), load).map(|(n, check)| ((0..n).collect(), check)).or_else(|| {
        let (n, i) = writer(&index, load)?;
        let Some(Op::Mem(m)) = i.ops.get(1).filter(|_| i.mnemonic == "movzx" && full(i, 0)) else { return None };
        let (one, two) = (canonical_reg(m.base.as_deref()?), canonical_reg(m.index.as_deref()?));
        let (known, check) = [(&one, &two), (&two, &one)].into_iter().filter(|(b, _)| is_base(b, n)).find_map(|(_, value)| values(value.clone(), n))?;
        let bytes = img.read(at(m.disp)?, known).filter(|b| m.size == 1 && m.scale == 1 && b.len() == known)?;
        Some((bytes.iter().map(|&b| usize::from(b)).collect::<BTreeSet<_>>(), check))
    });
    let table = at(entry.disp)?;
    let case = |n: usize| {
        let distance = img.read(table.checked_add(n as u64 * 4)?, 4)?.try_into().ok()?;
        Some(base.wrapping_add(u64::from(u32::from_le_bytes(distance)))).filter(|&t| img.is_exec(t))
    };
    let mut targets: Vec<u64> = match &taken {
        Some((entries, _)) => entries.iter().take(1024).map_while(|&n| case(n)).collect(),
        None => (0..256).map_while(case).collect(),
    };
    let check = taken.map(|(entries, check)| (check, entries.len() == targets.len()));
    targets.sort_unstable();
    targets.dedup();
    (!targets.is_empty()).then_some((JumpTable { site: jmp.addr, table, entry_size: 4, targets }, check))
}

fn read_table(img: &Image, site: u64, table: u64, size: u8, bound: usize, decode: impl Fn(u64) -> u64) -> Option<JumpTable> {
    let mut targets = Vec::new();
    for i in 0..bound.min(1024) as u64 {
        let at = table.checked_add(i * u64::from(size))?;
        let Some(raw) = img.read(at, usize::from(size)) else { break };
        let v = match raw.len() {
            8 => u64::from_le_bytes(raw.try_into().ok()?),
            4 => u64::from(u32::from_le_bytes(raw.try_into().ok()?)),
            _ => break,
        };
        let t = decode(v);
        if !img.is_exec(t) {
            break;
        }
        targets.push(t);
    }
    if targets.is_empty() {
        return None;
    }
    let mut uniq = targets.clone();
    uniq.sort_unstable();
    uniq.dedup();
    Some(JumpTable { site, table, entry_size: size, targets: uniq })
}

fn build_function(entry: u64, src: &'static str, sc: Scan, xref_room: usize) -> (Function, Vec<Xref>, bool) {
    let jt_targets: BTreeMap<u64, Vec<u64>> = sc.jump_tables.iter().map(|j| (j.site, j.targets.clone())).collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut cur: Option<Block> = None;
    let mut prev_end: Option<u64> = None;
    let mut prev_flow = Flow::Next;
    let mut prev_addr = 0u64;
    let finish = |b: &mut Block, flow: Flow, last: u64, contains: &dyn Fn(u64) -> bool| {
        let (succs, term) = match flow {
            Flow::Next | Flow::Call { .. } | Flow::IndirectCall { .. } => {
                if contains(b.end) {
                    (vec![b.end], Term::Fall)
                } else {
                    (vec![], Term::Unknown)
                }
            }
            Flow::Jump { target } => {
                if contains(target) {
                    (vec![target], Term::Jump)
                } else {
                    (vec![], Term::Tail)
                }
            }
            Flow::Cond { target } => {
                let mut s = Vec::new();
                if contains(target) {
                    s.push(target);
                }
                if contains(b.end) && b.end != target {
                    s.push(b.end);
                }
                (s, Term::Cond)
            }
            Flow::IndirectJump { .. } => (jt_targets.get(&last).cloned().unwrap_or_default(), Term::Indirect),
            Flow::Return => (vec![], Term::Return),
            Flow::Stop => (vec![], Term::Stop),
        };
        let mut succs = succs;
        if sc.skippable.contains(&last) && contains(b.end) {
            succs.push(b.end);
        }
        b.succs = succs;
        b.term = term;
    };
    let contains = |a: u64| sc.insns.contains_key(&a);
    for (&a, &(len, flow)) in &sc.insns {
        let new_block = cur.is_none() || sc.leaders.contains(&a) || prev_end != Some(a) || prev_flow.ends_block();
        if new_block {
            if let Some(mut b) = cur.take() {
                finish(&mut b, prev_flow, prev_addr, &contains);
                blocks.push(b);
            }
            cur = Some(Block { start: a, end: a, insns: 0, succs: Vec::new(), term: Term::Fall });
        }
        // Wrapping, as `Insn::end` is: an instruction at the top of the address space ends at 0.
        let end = a.wrapping_add(u64::from(len));
        if let Some(b) = cur.as_mut() {
            b.end = end;
            b.insns += 1;
        }
        prev_end = Some(end);
        prev_flow = flow;
        prev_addr = a;
    }
    if let Some(mut b) = cur.take() {
        finish(&mut b, prev_flow, prev_addr, &contains);
        blocks.push(b);
    }
    let clipped = sc.xrefs.len() > xref_room;
    let xrefs: Vec<Xref> = sc.xrefs.iter().take(xref_room).copied().collect();
    drop(sc.xrefs);
    let end = blocks.iter().map(|b| b.end).max().unwrap_or(entry);
    let (tail_sites, tail_calls) = sc.tails.into_iter().unzip();
    let func = Function {
        entry,
        name: String::new(),
        name_source: "generated",
        discovered_by: src,
        insn_count: sc.insns.len() as u32,
        undecoded: sc.undecoded.len() as u32,
        first_undecoded: sc.undecoded.first().copied(),
        stopped_at: sc.undecoded.iter().filter(|a| !sc.insns.contains_key(a)).copied().collect(),
        blocks,
        calls: sc.calls,
        end,
        thunk_of: sc.thunk_of,
        truncated: sc.truncated,
        jump_tables: sc.jump_tables,
        unresolved_indirect_jumps: sc.unresolved,
        tail_calls,
        tail_sites,
        returns: sc.returns,
    };
    (func, xrefs, clipped)
}

/// Did `f` run on into a function that was found later, or read a switch table on into the next one?
fn overran(f: &Function, known: &BTreeSet<u64>) -> bool {
    let next = known.range(f.entry.saturating_add(1)..).next().copied().unwrap_or(u64::MAX);
    f.blocks.iter().any(|b| known.range(b.start..b.end.max(b.start)).any(|&k| k != f.entry) || (!f.jump_tables.is_empty() && b.start >= next))
        || f.jump_tables.iter().any(|jt| jt.targets.iter().any(|&t| t >= next))
}

/// Adds a block to the code found so far: ranges from a start to the last address, none of which overlap. A block at the
/// top of the address space ends at 0.
fn cover(covered: &mut BTreeMap<u64, u64>, b: &Block) {
    let (mut start, mut last) = (b.start, b.end.wrapping_sub(1));
    while let Some((&s, &l)) = covered.range(..=last).next_back().filter(|(_, l)| **l >= start) {
        covered.remove(&s);
        (start, last) = (start.min(s), last.max(l));
    }
    covered.insert(start, last);
}

/// Whether the code found so far holds this address.
fn is_covered(covered: &BTreeMap<u64, u64>, a: u64) -> bool {
    covered.range(..=a).next_back().is_some_and(|(_, &last)| a <= last)
}

/// Addresses in executable gaps that start like a function.
fn prologue_scan(img: &Image, mode: Mode, covered: &BTreeMap<u64, u64>) -> Vec<u64> {
    let mut out = Vec::new();
    let step = match mode {
        Mode::X64 | Mode::X32 => 16,
        Mode::A64 | Mode::A32 => 4,
        _ => return out,
    };
    // (start, bytes in the file) of each executable range: sections, or the segments when the file has none.
    let mut ranges: Vec<(u64, u64)> = img
        .bin
        .sections
        .iter()
        .filter(|s| s.alloc && s.exec && s.file_offset.is_some())
        .filter(|s| !(s.name.starts_with(".plt") || s.name == "__stubs" || s.name == ".init" || s.name == ".fini"))
        .map(|s| (s.addr, s.file_size))
        .collect();
    if img.bin.sections.is_empty() {
        ranges.extend(img.bin.segments.iter().filter(|s| s.exec && s.file_size > 0).map(|s| (s.addr, s.file_size)));
    }
    for (start, size) in ranges {
        let Some(mut a) = start.checked_add(step - 1).map(|a| a & !(step - 1)) else { continue };
        let end = start.saturating_add(size);
        while a.checked_add(4).is_some_and(|e| e <= end) && out.len() < 200_000 {
            if !is_covered(covered, a)
                && let Some(b) = img.read(a, 8)
            {
                let prev_ok = a == start || img.read(a - 1, 1).is_some_and(|p| matches!(p.first(), Some(0xc3 | 0xcc | 0x90 | 0x00 | 0xc2)));
                let hit = match mode {
                    Mode::X64 => {
                        prev_ok
                            && (b.starts_with(&[0x55, 0x48, 0x89, 0xe5])
                                || b.starts_with(&[0x55, 0x48, 0x8b, 0xec])
                                || b.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa])
                                || b.starts_with(&[0x48, 0x83, 0xec])
                                || b.starts_with(&[0x48, 0x81, 0xec])
                                || b.starts_with(&[0x41, 0x57, 0x41, 0x56])
                                || b.starts_with(&[0x53, 0x48, 0x83, 0xec]))
                    }
                    Mode::X32 => {
                        prev_ok && (b.starts_with(&[0x55, 0x89, 0xe5]) || b.starts_with(&[0x55, 0x8b, 0xec]) || b.starts_with(&[0x8b, 0xff, 0x55, 0x8b, 0xec]))
                    }
                    _ => arm_prologue(mode, b),
                };
                if hit {
                    out.push(a);
                }
            }
            // At the top of the address space the step would wrap to 0 and walk it all again.
            let Some(next) = a.checked_add(step) else { break };
            a = next;
        }
    }
    out
}

/// Whether `code` starts the way compilers start an ARM function.
fn arm_prologue(mode: Mode, code: &[u8]) -> bool {
    let Some(w) = code.first_chunk().map(|w| u32::from_le_bytes(*w)) else { return false };
    match mode {
        Mode::A64 => (w & 0xffc0_7fff) == 0xa980_7bfd || w == 0xd503_233f || w == 0xd503_245f || (w & 0xff80_03ff) == 0xd100_03ff,
        Mode::A32 => (w & 0xffff_4000) == 0xe92d_4000, // push {…, lr}
        _ => false,
    }
}

fn pointer_scan(img: &Image, mode: Mode, limits: &Limits, functions: &BTreeMap<u64, Function>, strings: &BTreeMap<u64, usize>, xrefs: &mut Vec<Xref>) {
    let bin = &img.bin;
    let ptr = img.pointer_size();
    if ptr < 4 {
        return;
    }
    let mut budget = limits.max_data_scan;
    for s in bin.sections.iter().filter(|s| s.alloc && !s.exec && matches!(s.kind, "data" | "rodata" | "other" | "metadata")) {
        let Some(off) = s.file_offset.and_then(|o| usize::try_from(o).ok()) else { continue };
        let n = usize::try_from(s.file_size).unwrap_or(0).min(budget);
        budget -= n;
        let Some(bytes) = img.data.get(off..off.saturating_add(n).min(img.data.len())) else { continue };
        let first = (ptr - (s.addr % ptr)) % ptr;
        let mut i = first as usize;
        while i + ptr as usize <= bytes.len() {
            if xrefs.len() >= limits.max_xrefs {
                return;
            }
            let Some(w) = bytes.get(i..i + ptr as usize) else { break };
            let v = if ptr == 8 { w.try_into().ok().map(u64::from_le_bytes) } else { w.try_into().ok().map(|x| u64::from(u32::from_le_bytes(x))) };
            if let Some(v) = v
                && v != 0
            {
                let Some(from) = s.addr.checked_add(i as u64) else { break };
                let code_target = clean_code_addr(mode, v);
                if functions.contains_key(&code_target) {
                    xrefs.push(Xref { from, to: code_target, kind: XrefKind::Pointer });
                } else if strings.contains_key(&v) {
                    xrefs.push(Xref { from, to: v, kind: XrefKind::String });
                }
            }
            i += ptr as usize;
        }
        if budget == 0 {
            break;
        }
    }
}

/// `_start` passes `main` to `__libc_start_main` in the first argument register.
fn guess_main(img: &Image, mode: Mode, functions: &BTreeMap<u64, Function>, slots: &BTreeMap<u64, SlotInfo>) -> Option<u64> {
    let entry = clean_code_addr(mode, img.bin.entry?);
    let f = functions.get(&entry)?;
    let call = f.calls.iter().find(|c| c.import.as_deref().map(bare) == Some("__libc_start_main"))?;
    let arg = match mode {
        Mode::X64 => "rdi",
        Mode::A64 => "x0",
        _ => return None,
    };
    let _ = slots;
    let mut consts = ArmConsts::default();
    let mut found = None;
    let mut a = entry;
    while a < call.site {
        let mut i = img.decode(a, false)?;
        if mode == Mode::A64 {
            consts.apply(&mut i);
        }
        if i.kind == Kind::Undecoded || i.writes.iter().any(|w| w == arg) {
            found = i.refs.iter().copied().find(|r| functions.contains_key(r));
        }
        a = i.end();
    }
    found
}

fn function_name(
    img: &Image,
    mode: Mode,
    f: &Function,
    stubs: &BTreeMap<u64, String>,
    meta: &BTreeMap<u64, (String, &'static str)>,
    main_guess: Option<u64>,
) -> (String, &'static str) {
    let bin = &img.bin;
    let mut syms: Vec<&craft_anything_formats::Symbol> =
        bin.symbols.iter().filter(|s| s.defined && s.kind == SymbolKind::Function && clean_code_addr(mode, s.addr) == f.entry).collect();
    syms.sort_by_key(|s| (!s.global, s.name.starts_with('$'), s.name.len()));
    if let Some(s) = syms.first() {
        return (s.name.clone(), "symbol");
    }
    if let Some(e) = bin.exports.iter().find(|e| clean_code_addr(mode, e.addr) == f.entry) {
        return (e.name.clone(), "export");
    }
    if let Some((n, source)) = meta.get(&f.entry) {
        return (n.clone(), source);
    }
    let stub = stubs.get(&f.entry).or(f.thunk_of.as_ref());
    if let Some(n) = stub {
        let suffix = match bin.format {
            Format::Elf => "@plt",
            Format::MachO => "@stub",
            _ => "@thunk",
        };
        return (format!("{n}{suffix}"), "import_thunk");
    }
    if Some(f.entry) == main_guess {
        return ("main".into(), "heuristic");
    }
    if bin.entry.map(|e| clean_code_addr(mode, e)) == Some(f.entry) {
        return ("entry".into(), "entry_point");
    }
    (format!("sub_{:x}", f.entry), "generated")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoControl;
    use craft_anything_testkit as tk;
    use std::sync::Arc;

    fn analyze(bytes: Vec<u8>) -> (Image, Program) {
        let img = Image::parse(Arc::from(bytes)).unwrap();
        let p = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        (img, p)
    }

    #[test]
    fn a_stripped_go_program_keeps_its_function_names() {
        let (_, p) = analyze(tk::formats::go_elf());
        for (name, off) in tk::formats::GO_FUNCS {
            let f = p.functions.get(&(tk::formats::GO_TEXT_VA + off)).unwrap_or_else(|| panic!("{name} not found"));
            assert_eq!((f.name.as_str(), f.name_source), (*name, "go_pclntab"));
        }
        // Found through the table itself, not only by being called.
        assert_eq!(p.functions.get(&(tk::formats::GO_TEXT_VA + 0x40)).map(|f| f.discovered_by), Some("go_pclntab"));
    }

    #[test]
    fn elf_functions_calls_strings() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, true);
        let (img, p) = analyze(elf);
        let main = p.function_by_name("main").unwrap();
        assert_eq!(main.entry, l.code_va);
        let helper = p.function_by_name("helper").unwrap();
        let hidden = p.functions.get(&(l.code_va + tk::x64::HIDDEN)).expect("prologue scan finds hidden");
        assert_eq!(hidden.discovered_by, "prologue");
        assert_eq!(hidden.name, format!("sub_{:x}", l.code_va + tk::x64::HIDDEN));
        // helper: entry block, loop body, exit → 3 blocks with a back edge
        assert_eq!(helper.blocks.len(), 3, "{:?}", helper.blocks);
        assert!(helper.blocks.iter().any(|b| b.succs.contains(&b.start)));
        // main calls puts (import), helper and dispatch
        let callees = p.callees(main);
        let names: Vec<_> = callees.iter().filter_map(|c| c.name.clone()).collect();
        assert!(names.contains(&"puts".to_string()), "{names:?}");
        assert!(names.contains(&"helper".to_string()));
        assert!(names.contains(&"dispatch".to_string()));
        // callers
        assert_eq!(p.callers(helper.entry), vec![(l.code_va + 26, Some(main.entry))]);
        // strings and string xrefs
        let hello = p.strings.iter().find(|s| s.text == tk::HELLO).unwrap();
        assert_eq!(hello.addr, l.rodata_va);
        let refs = p.xrefs_to.get(&hello.addr).unwrap();
        assert!(refs.iter().any(|x| x.kind == XrefKind::String && x.from == l.code_va + 8));
        // jump table
        let d = p.function_by_name("dispatch").unwrap();
        assert_eq!(d.jump_tables.len(), 1);
        assert_eq!(d.jump_tables[0].targets, tk::dispatch_cases(l.code_va).to_vec());
        assert_eq!(d.blocks.len(), 6, "{:?}", d.blocks);
        // containing function
        assert_eq!(p.function_containing(l.code_va + 0x45).unwrap().entry, helper.entry);
        let asm = p.instructions(&img, main, true);
        assert_eq!(asm.first().unwrap().text(), "push rbp");
    }

    #[test]
    fn a_jump_below_the_entry_is_a_tail_call_to_a_function_of_its_own() {
        // `start` (the entry point) at 0x1000; an unnamed function at 0x1010 with no prologue
        // (`lea rax, [rip]; ret`) that nothing calls; `thunk` at 0x1020 (`endbr64; jmp 0x1010`).
        let below = vec![0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3];
        let thunk = vec![0xf3, 0x0f, 0x1e, 0xfa, 0xe9, 0xe7, 0xff, 0xff, 0xff];
        let (_, p) = analyze(tk::program_facts::elf_with_functions(&[("start", vec![0xc3]), ("", below), ("thunk", thunk)]));
        let t = p.function_by_name("thunk").unwrap();
        assert_eq!(t.size(), 9, "{:?}", t.blocks);
        assert_eq!(t.tail_calls, [0x1010]);
        let f = p.functions.get(&0x1010).expect("the jump target is a function");
        assert_eq!(f.size(), 8);
        assert_eq!(p.function_containing(0x1010).unwrap().entry, 0x1010);
        assert!(!t.contains(0x1010) && !f.contains(0x1020));
    }

    #[test]
    fn a_branch_back_below_the_entry_stays_in_the_function() {
        // A conditional branch to a block below the entry keeps it in the body, as before; so
        // does a later jump back to it.
        let below = vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        // push rbp; mov rbp, rsp; test edi, edi; je 0x1010; jmp 0x1010
        let hot = vec![0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x0f, 0x84, 0xe4, 0xff, 0xff, 0xff, 0xe9, 0xdf, 0xff, 0xff, 0xff];
        let (_, p) = analyze(tk::program_facts::elf_with_functions(&[("start", vec![0xc3]), ("", below), ("hot", hot)]));
        let h = p.function_by_name("hot").unwrap();
        assert!(h.contains(0x1010), "{:?}", h.blocks);
        assert!(h.tail_calls.is_empty(), "{:?}", h.tail_calls);
        assert!(!p.functions.contains_key(&0x1010));
    }

    #[test]
    fn a_jump_into_a_block_below_the_entry_already_in_the_function_stays_in_it() {
        // `mov eax, 1; ret` at 0x1010, reached first by `je 0x1010`; the later `jmp 0x1015`
        // lands on its `ret`, which is already part of the body.
        let below = vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        // push rbp; mov rbp, rsp; test esi, esi; je 0x1035; test edi, edi; je 0x1010; ret; jmp 0x1015
        let hot = vec![
            0x55, 0x48, 0x89, 0xe5, 0x85, 0xf6, 0x0f, 0x84, 0x09, 0x00, 0x00, 0x00, 0x85, 0xff, 0x0f, 0x84, 0xdc, 0xff, 0xff, 0xff, 0xc3, 0xe9, 0xdb, 0xff,
            0xff, 0xff,
        ];
        let (_, p) = analyze(tk::program_facts::elf_with_functions(&[("start", vec![0xc3]), ("", below), ("hot", hot)]));
        let h = p.function_by_name("hot").unwrap();
        assert!(h.contains(0x1010) && h.contains(0x1015), "{:?}", h.blocks);
        assert!(h.tail_calls.is_empty(), "{:?}", h.tail_calls);
        assert!(!p.functions.contains_key(&0x1015) && !p.functions.contains_key(&0x1010));
    }

    #[test]
    fn a_program_with_no_section_headers_is_found_by_its_dynamic_symbols() {
        for table in [tk::flutter::SymbolTable::DynamicHash, tk::flutter::SymbolTable::DynamicGnuHash] {
            let names = ["inflate", "deflate", "adler32"];
            let (img, p) = analyze(tk::sectionless::sectionless_elf(true, false, &names, table));
            assert!(img.bin.sections.is_empty());
            for name in names {
                let f = p.function_by_name(name).unwrap_or_else(|| panic!("{name} not found"));
                assert_eq!(f.discovered_by, "symbol");
            }
            assert_eq!(p.functions.len(), 3);
        }
    }

    #[test]
    fn strings_are_found_in_the_segments_when_there_are_no_sections() {
        let (mut elf, l) = tk::elf64(tk::ElfArch::X86_64, false);
        let (_, sectioned) = analyze(elf.clone());
        let hello = |p: &Program| p.strings.iter().find(|s| s.text == "Hello, Craft!").map(|s| (s.addr, s.file_offset));
        assert_eq!(hello(&sectioned), Some((l.rodata_va, l.rodata_va - tk::ELF_BASE)));
        // Remove the section header table: offset, count and name-table index.
        elf[40..48].fill(0);
        elf[60..64].fill(0);
        let (img, p) = analyze(elf.clone());
        assert!(img.bin.sections.is_empty());
        assert_eq!(hello(&p), hello(&sectioned), "the same string at the same address");
        let s = p.strings.iter().find(|s| s.text == "Hello, Craft!").unwrap();
        assert!(img.bin.segments.iter().any(|g| g.name == s.section), "named after its segment: {}", s.section);
        // A code segment that claims more file bytes than the file has, and than it has in memory:
        // only the bytes it maps are read. Its header is the second one; the first is PT_INTERP.
        let phoff = usize::try_from(u64::from_le_bytes(elf[32..40].try_into().unwrap())).unwrap();
        let load = phoff + 56;
        assert_eq!(elf[load..load + 4], [1, 0, 0, 0], "PT_LOAD");
        elf[load + 32..load + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        let (img, p) = analyze(elf);
        let code = img.bin.segments.iter().find(|g| g.exec).unwrap();
        assert!(code.file_size > code.size, "file size {} is clamped to the file, not to memory {}", code.file_size, code.size);
        assert_eq!(hello(&p), hello(&sectioned));
        for s in &p.strings {
            let g = img.bin.segments.iter().find(|g| g.name == s.section).unwrap();
            assert!(s.addr >= g.addr && s.addr + s.byte_len <= g.addr + g.size, "{s:?} is inside {} as mapped", g.name);
        }
    }

    #[test]
    fn the_prologue_scan_walks_executable_segments_when_there_are_no_sections() {
        let (mut elf, l) = tk::elf64(tk::ElfArch::X86_64, false);
        // Remove the section header table: offset, count and name-table index.
        elf[40..48].fill(0);
        elf[60..64].fill(0);
        let (img, p) = analyze(elf);
        assert!(img.bin.sections.is_empty());
        let hidden = p.functions.get(&(l.code_va + tk::x64::HIDDEN)).expect("the scan finds it without sections");
        assert_eq!(hidden.discovered_by, "prologue");
    }

    #[test]
    fn instruction_cap_marks_discovery_incomplete() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let img = Image::parse(Arc::from(elf)).unwrap();
        let full = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        assert!(!full.discovery_capped());
        let tiny = Limits { max_total_insns: 3, ..Limits::default() };
        let p = Program::analyze(&img, &tiny, &NoControl).unwrap();
        assert!(p.discovery_capped());
        let (_, msg) = p.limitations.iter().find(|(c, _)| c == "instruction_limit").unwrap();
        assert!(msg.contains("function list is incomplete"), "{msg}");
    }

    #[test]
    fn stripped_elf_and_entry() {
        let (elf, l) = tk::elf64(tk::ElfArch::X86_64, false);
        let (_, p) = analyze(elf);
        let e = p.functions.get(&l.entry).unwrap();
        assert_eq!(e.name, "entry");
        assert!(p.limitations.iter().any(|(c, _)| c == "stripped_binary"));
        assert!(p.functions.contains_key(&(l.code_va + tk::x64::HELPER)));
    }

    #[test]
    fn pe_imports_and_exports() {
        let (_, p) = analyze(tk::pe64());
        let code = tk::PE_BASE + tk::PE_TEXT_RVA;
        assert_eq!(p.functions.get(&(code + tk::x64::HELPER)).unwrap().name, "helper");
        let main = p.functions.get(&code).unwrap();
        assert!(main.calls.iter().any(|c| c.import.as_deref() == Some("puts")));
        let slot = tk::PE_BASE + tk::PE_IAT_RVA;
        assert_eq!(p.name_at(slot).as_deref(), Some("__imp_puts"));
        assert!(p.xrefs_to.get(&slot).unwrap().iter().any(|x| x.kind == XrefKind::Import));
    }

    #[test]
    fn macho_objc_and_function_starts() {
        let (_, p) = analyze(tk::macho64());
        let code = tk::MACHO_BASE + tk::MACHO_TEXT_OFF;
        assert_eq!(p.functions.get(&code).unwrap().name, "_main");
        let hidden = p.functions.get(&(code + tk::x64::HIDDEN)).unwrap();
        assert_eq!(hidden.name, "-[CAWidget tapButton:]");
        let main = p.functions.get(&code).unwrap();
        assert!(main.calls.iter().any(|c| c.import.as_deref() == Some("_puts")));
    }

    #[test]
    fn aarch64_adrp_strings_and_got_calls() {
        let (elf, l) = tk::elf64(tk::ElfArch::Aarch64, true);
        let (img, p) = analyze(elf);
        let main = p.function_by_name("main").unwrap();
        assert!(main.calls.iter().any(|c| c.import.as_deref() == Some("puts")), "{:?}", main.calls);
        assert!(main.calls.iter().any(|c| c.target == Some(l.code_va + tk::a64::HELPER)));
        let hello = p.strings.iter().find(|s| s.text == tk::HELLO).unwrap();
        assert!(p.xrefs_to.get(&hello.addr).is_some_and(|v| v.iter().any(|x| x.from == l.code_va + 0xc)));
        let helper = p.function_by_name("helper").unwrap();
        assert_eq!(helper.blocks.len(), 3);
        assert!(!p.instructions(&img, helper, true).is_empty());
    }

    #[test]
    fn dos_com_and_raw() {
        let img = Image::dos_com(Arc::from(tk::dos_com())).unwrap();
        let p = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        let f = p.functions.get(&0x100).unwrap();
        assert!(f.insn_count >= 4);
        let raw = Image::raw(Arc::from(tk::x86_64_code(0x1000, 0x2000, 0x3000)), craft_anything_formats::Arch::X86_64, 0x1000);
        let p = Program::analyze(&raw, &Limits::default(), &NoControl).unwrap();
        assert!(p.functions.contains_key(&0x1000));
        assert!(p.functions.contains_key(&(0x1000 + tk::x64::HELPER)));
    }

    #[test]
    fn a_branch_to_another_functions_entry_ends_at_it() {
        // 0x1000: test eax,eax; jz 0x1010; call 0x1010; ret      0x1010: mov eax,1; ret
        // The callee is only found while the caller is scanned, so the caller first runs into it.
        let mut code = vec![0xcc; 0x20];
        code[..10].copy_from_slice(&[0x85, 0xc0, 0x74, 0x0c, 0xe8, 0x07, 0, 0, 0, 0xc3]);
        code[0x10..0x16].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0xc3]);
        let raw = Image::raw(Arc::from(code), craft_anything_formats::Arch::X86_64, 0x1000);
        let p = Program::analyze(&raw, &Limits::default(), &NoControl).unwrap();
        let caller = p.functions.get(&0x1000).unwrap();
        assert!(caller.blocks.iter().all(|b| b.end <= 0x1010), "{:?}", caller.blocks);
        assert_eq!((caller.insn_count, caller.tail_calls.as_slice()), (4, [0x1010].as_slice()));
        assert_eq!(p.functions.get(&0x1010).map(|f| f.insn_count), Some(2));
        assert_eq!(p.stats.instructions, 6, "each instruction counted once");
    }

    #[test]
    fn a_function_the_compiler_split_is_one_function() {
        // 0x1010: test eax,eax; jz 0x1020   0x1014 (part): jmp 0x1000   0x1020 (part): mov eax,2; jmp 0x1005
        // 0x1000 (part): mov eax,1; ret     0x1030 (part nothing leads to): mov eax,3; ret
        let mut code = vec![0xcc; 0x40];
        code[..6].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0xc3]);
        code[0x10..0x16].copy_from_slice(&[0x85, 0xc0, 0x74, 0x0c, 0xeb, 0xea]);
        code[0x20..0x27].copy_from_slice(&[0xb8, 2, 0, 0, 0, 0xeb, 0xde]);
        code[0x30..0x36].copy_from_slice(&[0xb8, 3, 0, 0, 0, 0xc3]);
        // A list that a caller makes can have any order.
        let p = analyze_parts(code, vec![0x1010], vec![0x1030, 0x1020, 0x1014, 0x1000]);
        assert_eq!(p.functions.keys().copied().collect::<Vec<_>>(), [0x1010, 0x1030]);
        let whole = p.functions.get(&0x1010).unwrap();
        assert_eq!((whole.insn_count, whole.tail_calls.as_slice()), (7, [].as_slice()), "{:?}", whole.blocks);
        assert_eq!(p.functions.get(&0x1030).map(|f| f.discovered_by), Some("function_starts"));
    }

    #[test]
    fn a_part_only_a_table_read_past_its_end_leads_to_is_listed_on_its_own() {
        // 0x1000: call 0x1080; jmp [rax*8 + 0x1100]   0x1010 and 0x108c: ret   0x1080: nop; ret   0x1088: jmp 0x108c
        // The parts: 0x1090: jmp 0x1088   0x10a0: jmp 0x108c   0x10b0: jmp 0x1081
        let mut code = vec![0xcc; 0x140];
        code[..12].copy_from_slice(&[0xe8, 0x7b, 0, 0, 0, 0xff, 0x24, 0xc5, 0x00, 0x11, 0, 0]);
        for (i, t) in [0x1010u64, 0x1090, 0x10a0, 0x10b0, 0].iter().enumerate() {
            code[0x100 + i * 8..0x108 + i * 8].copy_from_slice(&t.to_le_bytes());
        }
        for (at, bytes) in [
            (0x10, [0xc3, 0xcc]),
            (0x80, [0x90, 0xc3]),
            (0x88, [0xeb, 2]),
            (0x8c, [0xc3, 0xcc]),
            (0x90, [0xeb, 0xf6]),
            (0xa0, [0xeb, 0xea]),
            (0xb0, [0xeb, 0xcf]),
        ] {
            code[at..at + 2].copy_from_slice(&bytes);
        }
        let p = analyze_parts(code, vec![0x1000], vec![0x1090, 0x10a0, 0x10b0]);
        // What the parts jump to is found as well, also inside a function that seemed to go on there.
        let found: Vec<_> = p.functions.values().map(|f| (f.entry, f.insn_count)).collect();
        assert_eq!(found, [(0x1000, 3), (0x1080, 1), (0x1081, 1), (0x1088, 1), (0x108c, 1), (0x1090, 1), (0x10a0, 1), (0x10b0, 1)]);
    }

    #[test]
    fn no_part_is_lost_when_each_one_listed_cuts_the_table_shorter() {
        // 0x1000: jmp [rax*8 + 0x1200]. Each of the 16 parts jumps to a `ret` in front of the one before it, and the
        // table leads to all but the last. So with each part that is listed, one less stays with the switch.
        let mut code = vec![0xcc; 0x300];
        code[..7].copy_from_slice(&[0xff, 0x24, 0xc5, 0x00, 0x12, 0, 0]);
        let parts: Vec<u64> = (0..16).map(|i| 0x1028 + i * 0x10).collect();
        for (i, part) in parts.iter().enumerate() {
            let at = (part - 0x1000) as usize;
            code[at - 8] = 0xc3;
            code[at..at + 2].copy_from_slice(&[0xeb, 0xe6]);
            code[0x200 + i * 8..0x208 + i * 8].copy_from_slice(&(if i < 15 { *part } else { 0 }).to_le_bytes());
        }
        code[0x10] = 0xc3;
        let img = image_with_parts(code, vec![0x1000], parts.clone());
        // Looking again takes no longer than the first look may, and it's said when that isn't enough: also when only
        // the last look, which finds no more parts, is cut short.
        for (max_total_insns, all, enough) in [(Limits::default().max_total_insns, true, true), (730, true, false), (200, false, false)] {
            let p = Program::analyze(&img, &Limits { max_total_insns, ..Limits::default() }, &NoControl).unwrap();
            let lost: Vec<_> = parts.iter().filter(|&&a| p.function_containing(a).is_none()).collect();
            let said = p.limitations.iter().any(|(code, _)| code == "instruction_limit");
            assert_eq!((lost.is_empty(), said), (all, !enough), "{lost:x?}: {:x?}", p.functions.keys().collect::<Vec<_>>());
        }
    }

    #[test]
    fn what_a_part_jumps_to_is_found_when_no_table_leads_there_any_more() {
        // 0x1000: ret
        // 0x1010, a part: test eax, eax; je 0x1030; call 0x1060; jmp [rax*8 + 0x1200]
        // 0x1030: jmp 0x1080      0x1060: ret      0x1080: ret
        // 0x1100: jmp 0x1010      0x1200, the table: 0x1060, 0x1080, 0
        // The call makes a function of 0x1060, so the table has no case left, and only the jump leads to 0x1080.
        let mut code = vec![0xcc; 0x218];
        (code[0], code[0x60], code[0x80]) = (0xc3, 0xc3, 0xc3);
        code[0x10..0x20].copy_from_slice(&[0x85, 0xc0, 0x74, 0x1c, 0xe8, 0x47, 0, 0, 0, 0xff, 0x24, 0xc5, 0, 0x12, 0, 0]);
        code[0x30..0x32].copy_from_slice(&[0xeb, 0x4e]);
        code[0x100..0x105].copy_from_slice(&[0xe9, 0x0b, 0xff, 0xff, 0xff]);
        for (i, t) in [0x1060u64, 0x1080, 0].iter().enumerate() {
            code[0x200 + i * 8..0x208 + i * 8].copy_from_slice(&t.to_le_bytes());
        }
        let check = |code: &[u8], found: &[u64]| {
            let p = analyze_parts(code.to_vec(), vec![0x1000, 0x1100], vec![0x1010]);
            assert_eq!(p.functions.keys().copied().collect::<Vec<_>>(), found);
            let whole = p.functions.get(&0x1100).unwrap();
            assert!(whole.contains(0x1030) && whole.tail_calls == [0x1080], "{whole:?}");
        };
        check(&code, &[0x1000, 0x1060, 0x1080, 0x1100]);
        // 0x1060: call 0x1070; ret      0x1070: 16 nops, then the ret at 0x1080, which needs no function of its own.
        code[0x60..0x66].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
        code[0x70..0x80].fill(0x90);
        check(&code, &[0x1000, 0x1060, 0x1070, 0x1100]);
    }

    #[test]
    fn a_part_stays_in_its_function_when_a_jump_leads_into_an_instruction_of_it() {
        // 0x1000: jmp 0x1021      0x1020: mov eax, 0xc3 (a ret at 0x1021); 7 nops      0x102c, a part: ret
        let mut code = vec![0xcc; 0x30];
        code[..2].copy_from_slice(&[0xeb, 0x1f]);
        code[0x20..0x2d].copy_from_slice(&[0xb8, 0xc3, 0, 0, 0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        let p = analyze_parts(code, vec![0x1000, 0x1020], vec![0x102c]);
        assert_eq!(p.functions.keys().copied().collect::<Vec<_>>(), [0x1000, 0x1020]);
        assert_eq!(p.functions.get(&0x1020).map(|f| f.insn_count), Some(9));
    }

    /// x86-64 code at 0x1000 with a list of functions and parts of functions.
    fn image_with_parts(code: Vec<u8>, starts: Vec<u64>, parts: Vec<u64>) -> Image {
        let mut bin = craft_anything_formats::Binary::raw(craft_anything_formats::Arch::X86_64, 0x1000, code.len() as u64, 0);
        (bin.entry, bin.function_starts, bin.function_parts) = (None, starts, parts);
        Image::from_binary(Arc::from(code), bin)
    }

    fn analyze_parts(code: Vec<u8>, starts: Vec<u64>, parts: Vec<u64>) -> Program {
        Program::analyze(&image_with_parts(code, starts, parts), &Limits::default(), &NoControl).unwrap()
    }

    #[test]
    fn a_reference_into_a_packed_string_starts_a_new_one() {
        // 0x1000: lea rax, [rip+0xe] (0x1015); ret       0x1010: "HelloWorld" (no terminator between)
        let mut code = vec![0u8; 0x20];
        code[..8].copy_from_slice(&[0x48, 0x8d, 0x05, 0x0e, 0, 0, 0, 0xc3]);
        code[0x10..0x1a].copy_from_slice(b"HelloWorld");
        let raw = Image::raw(Arc::from(code), craft_anything_formats::Arch::X86_64, 0x1000);
        let p = Program::analyze(&raw, &Limits::default(), &NoControl).unwrap();
        let at = |a: u64| p.strings.iter().find(|s| s.addr == a).map(|s| s.text.as_str());
        assert_eq!((at(0x1010), at(0x1015)), (Some("Hello"), Some("World")), "{:?}", p.strings);
    }

    /// The targets of the `switch` that `code` ends with, at 0x1000 in a program for Windows whose
    /// image base is 0x10000. The cases are `ret`s from 0x1080 on, the default is the one at 0x108f.
    /// `entries` are at 0x1100, `bytes` at 0x1180, and another function starts at 0x10c0.
    fn image_base_switch(code: &[u8], entries: &[u32], bytes: &[u8]) -> Vec<u64> {
        image_base_switch_and_case(code, entries, bytes, &[]).0
    }

    /// The program for it, with `case` at 0x1080.
    fn image_base_program(code: &[u8], entries: &[u32], bytes: &[u8], case: &[u8]) -> (Image, Program) {
        let mut text = vec![0xcc; 0x200.max(0x100 + entries.len() * 4)];
        text[..code.len()].copy_from_slice(code);
        text[0x80..0xe0].fill(0xc3);
        text[0x80..0x80 + case.len()].copy_from_slice(case);
        for (i, t) in entries.iter().enumerate() {
            text[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&t.to_le_bytes());
        }
        text[0x180..0x180 + bytes.len()].copy_from_slice(bytes);
        let mut bin = craft_anything_formats::Binary::raw(craft_anything_formats::Arch::X86_64, 0x11000, text.len() as u64, 0);
        (bin.format, bin.image_base, bin.function_starts) = (Format::Pe, 0x10000, vec![0x110c0]);
        let image = Image::from_binary(Arc::from(text), bin);
        let p = Program::analyze(&image, &Limits::default(), &NoControl).unwrap();
        (image, p)
    }

    /// The targets with `case`, and how many jumps count as unresolved.
    fn image_base_switch_and_case(code: &[u8], entries: &[u32], bytes: &[u8], case: &[u8]) -> (Vec<u64>, u32) {
        let (_, p) = image_base_program(code, entries, bytes, case);
        let f = p.functions.get(&0x11000).unwrap();
        let targets: Vec<u64> = f.jump_tables.iter().flat_map(|t| &t.targets).map(|t| t - 0x10000).collect();
        assert!(targets.iter().all(|t| f.contains(t + 0x10000)), "{:?}", f.blocks);
        (targets, f.unresolved_indirect_jumps)
    }

    /// `ja` to the default, the image base in `rdx`, and the jump: what the switches below share.
    const JA: [u8; 6] = [0x0f, 0x87, 0x86, 0, 0, 0];
    const JUMP: [u8; 12] = [0x8b, 0x8c, 0x82, 0x00, 0x11, 0, 0, 0x48, 0x01, 0xd1, 0xff, 0xe1];

    #[test]
    fn a_visual_cpp_switch_has_the_cases_its_code_lets_through() {
        // Entries of the next table follow, so one read too many shows.
        let entries: Vec<u32> = (0x1080..0x1088).collect();
        let cases = |n: u64| (0x1080..0x1080 + n).collect::<Vec<_>>();
        let image_base = |at: u8| [0x48, 0x8d, 0x15, 0xf9 - at, 0xef, 0xff, 0xff];
        let switch = |code: &[&[u8]]| image_base_switch(&code.concat(), &entries, &[1, 0, 1, 0, 7]);

        // cmp ecx, 2; ja; movsxd rax, ecx
        assert_eq!(switch(&[&[0x83, 0xf9, 2], &JA, &[0x48, 0x63, 0xc1], &image_base(12), &JUMP]), cases(3));
        // The same, then cmp ecx, 1; je; mov eax, ecx: one value more is tested, not the range.
        let one = [0x83, 0xf9, 1, 0x0f, 0x84, 0x7d, 0, 0, 0, 0x89, 0xc8];
        assert_eq!(switch(&[&[0x83, 0xf9, 2], &JA, &one, &image_base(20), &JUMP]), cases(3));
        // cmp ecx, 3; ja; movsxd rax, ecx; movzx eax, byte [rdx + rax + 0x1180]: 1, 0, 1, 0
        let look_up = [0x0f, 0xb6, 0x84, 0x02, 0x80, 0x11, 0, 0];
        assert_eq!(switch(&[&[0x83, 0xf9, 3], &JA, &[0x48, 0x63, 0xc1], &image_base(12), &look_up, &JUMP]), cases(2));
        // The same and cmp eax, 2; ja behind it: the program looks the number up itself, in a table of its own.
        assert_eq!(switch(&[&[0x83, 0xf9, 3], &JA, &[0x48, 0x63, 0xc1], &image_base(12), &look_up, &[0x83, 0xf8, 2, 0x77, 0x6d], &JUMP]), cases(3));
        // cmp ecx, 2; ja; and the distance added to r8, which holds the image base too. If it holds the address of the
        // table instead, it's another kind of table.
        let other = |to: [u8; 4]| [&JUMP[..7], &[0x4c, 0x8d, 0x05], &to, &[0x4c, 0x01, 0xc1, 0xff, 0xe1]].concat();
        let two = |to| switch(&[&[0x83, 0xf9, 2], &JA, &[0x48, 0x63, 0xc1], &image_base(12), &other(to)]);
        assert_eq!(two([0xdf, 0xef, 0xff, 0xff]), cases(3));
        assert_eq!(two([0xdf, 0, 0, 0]), cases(0));
        // and ecx, 1; mov eax, [rdx + rcx*4 + 0x1100]; add rdx, rax; jmp rdx
        let mask = [0x8b, 0x84, 0x8a, 0x00, 0x11, 0, 0, 0x48, 0x01, 0xc2, 0xff, 0xe2];
        assert_eq!(switch(&[&[0x83, 0xe1, 1], &image_base(3), &mask]), cases(2));
        // cmp ebx, 2; ja; call; movsxd rax, ebx: the function called keeps `rbx`.
        assert_eq!(switch(&[&[0x83, 0xfb, 2], &JA, &[0xe8, 0xb2, 0, 0, 0], &[0x48, 0x63, 0xc3], &image_base(17), &JUMP]), cases(3));
        // cmp ecx, 2; ja, and a call between the load and the addition. The function called keeps `rbx` and `rsi`:
        // lea rbx, [image base]; mov esi, [rbx + rax*4 + 0x1100]; call; add rsi, rbx; jmp rsi. But not `rdx` and `rcx`.
        let copy = [0x48, 0x63, 0xc1];
        let call = [0xe8, 0xa1, 0, 0, 0];
        let load = [0x48, 0x8d, 0x1d, 0xed, 0xef, 0xff, 0xff, 0x8b, 0xb4, 0x83, 0, 0x11, 0, 0];
        assert_eq!(switch(&[&[0x83, 0xf9, 2], &JA, &copy, &load, &call, &[0x48, 0x01, 0xde, 0xff, 0xe6]]), cases(3));
        assert_eq!(switch(&[&[0x83, 0xf9, 2], &JA, &copy, &image_base(12), &JUMP[..7], &call, &JUMP[7..]]), cases(0));
        // adc rcx, rdx: one more than the entry says when a comparison left it so. add ecx, edx: without the upper half.
        for sum in [&[0x48, 0x11, 0xd1][..], &[0x01, 0xd1]] {
            assert_eq!(switch(&[&[0x83, 0xf9, 2], &JA, &copy, &image_base(12), &JUMP[..7], sum, &JUMP[10..]]), cases(0), "{sum:x?}");
        }

        // What doesn't limit the value: then every entry that leads somewhere counts.
        let twice = [&look_up[..3], &[0x42], &look_up[4..]].concat();
        let unknown: [(&str, Vec<u8>); 7] = [
            ("cmp ecx, 1; cmp edx, 7; ja: a check of another value", [&[0x83, 0xf9, 1, 0x83, 0xfa, 7], &JA[..], &copy, &image_base(15)].concat()),
            ("cmp cl, 2; ja: the rest of ecx can be anything", [&[0x80, 0xf9, 2], &JA[..], &copy, &image_base(12)].concat()),
            ("and cl, 1", [&[0x80, 0xe1, 1], &copy[..], &image_base(6)].concat()),
            ("cmp ecx, 2; ja; call: the function called may change it", [&[0x83, 0xf9, 2], &JA[..], &[0xe8, 0xb2, 0, 0, 0], &copy, &image_base(17)].concat()),
            (
                "cmp ebx, 2; call; ja: the flags are of the function called",
                [&[0x83, 0xfb, 2, 0xe8, 0xb8, 0, 0, 0, 0x0f, 0x87, 0x81, 0, 0, 0][..], &[0x48, 0x63, 0xc3], &image_base(17)].concat(),
            ),
            ("cmp ecx, 2; ja to the next instruction", [&[0x83, 0xf9, 2], &JA[..2], &[0; 4], &copy, &image_base(12)].concat()),
            ("cmp ecx, 1; ja; movzx eax, byte [rdx + rax*2 + 0x1180]", [&[0x83, 0xf9, 1], &JA[..], &copy, &image_base(12), &twice].concat()),
        ];
        for (what, code) in unknown {
            assert_eq!(switch(&[&code, &JUMP]), cases(8), "{what}");
        }
    }

    #[test]
    fn a_way_around_the_check_of_a_visual_cpp_switch_is_said() {
        // movsxd rax, ecx; lea rdx, [image base]
        let copy = |at: u8| [0x48, 0x63, 0xc1, 0x48, 0x8d, 0x15, 0xf6 - at, 0xef, 0xff, 0xff];
        // cmp ecx, 2; ja
        let check = [&[0x83, 0xf9, 2], &JA[..], &copy(9), &JUMP].concat();
        // test edx, edx; jz; cmp ecx, 2; ja: the first branch leads behind the second one.
        let skipped = [&[0x85, 0xd2, 0x74, 9, 0x83, 0xf9, 2], &JA[..], &copy(13), &JUMP].concat();
        for (how, code, first, case, unresolved) in [
            ("a case that leads back to the check", &check, 0x1080, [0xe9, 0x7b, 0xff, 0xff, 0xff], 0),
            ("a case that leads back behind the `ja`", &check, 0x1080, [0xe9, 0x84, 0xff, 0xff, 0xff], 1),
            ("a case that is the instruction behind the `ja`", &check, 0x1009, [0xc3; 5], 1),
            ("a branch over the check", &skipped, 0x1080, [0xc3; 5], 1),
        ] {
            let switch = image_base_switch_and_case(code, &[first, 0x1088, 0x1089, 0x108a], &[], &case);
            assert_eq!(switch, (vec![u64::from(first), 0x1088, 0x1089], unresolved), "{how}");
        }
        // It is one jump, also when a case is missing as well.
        let switch = image_base_switch_and_case(&check, &[0x1080, 0, 0x1089], &[], &[0xe9, 0x84, 0xff, 0xff, 0xff]);
        assert_eq!(switch, (vec![0x1080], 1));
    }

    #[test]
    fn a_visual_cpp_switch_that_lacks_a_case_says_so() {
        let switch = |check: &[u8], look_up: &[u8], entries: &[u32], bytes: &[u8]| {
            let load = [0x48, 0x63, 0xc1, 0x48, 0x8d, 0x15, 0xf0 - check.len() as u8, 0xef, 0xff, 0xff];
            image_base_switch_and_case(&[check, &JA, &load, look_up, &JUMP].concat(), entries, bytes, &[])
        };
        // cmp ecx, 1; ja; movzx eax, byte [rdx + rax + 0x1180]: the second entry leads nowhere, which matters when a value takes it.
        let bytes = |b: &[u8]| switch(&[0x83, 0xf9, 1], &[0x0f, 0xb6, 0x84, 0x02, 0x80, 0x11, 0, 0], &[0x1080, 0, 0x1082], b);
        assert_eq!(bytes(&[0, 2]), (vec![0x1080, 0x1082], 0));
        assert_eq!(bytes(&[0, 1]), (vec![0x1080], 1));
        // cmp ecx, 2; ja: an entry that leads nowhere ends the table.
        let plain = |entries: &[u32]| switch(&[0x83, 0xf9, 2], &[], entries, &[]);
        assert_eq!(plain(&[0x1080, 0x1081, 0]), (vec![0x1080, 0x1081], 1));
        assert_eq!(plain(&[0x1080, 0, 0x1082]), (vec![0x1080], 1));
        // cmp ecx, 1023; ja and cmp ecx, 1024; ja: no more than 1024 entries are read.
        let long = |last: u8, high: u8| switch(&[0x81, 0xf9, last, high, 0, 0], &[], &[0x1080; 1025], &[]);
        assert_eq!((long(0xff, 3), long(0, 4)), ((vec![0x1080], 0), (vec![0x1080], 1)));
    }

    #[test]
    fn a_case_behind_the_next_function_counts_when_the_number_of_cases_is_known() {
        let entries = [0x1080, 0x1081, 0x10d0, 0];
        let load = [0x48, 0x63, 0xc1, 0x48, 0x8d, 0x15, 0xed, 0xef, 0xff, 0xff];
        // cmp ecx, 2; ja
        let known = [&[0x83, 0xf9, 2], &JA[..], &load, &JUMP].concat();
        assert_eq!(image_base_switch(&known, &entries, &[]), [0x1080, 0x1081, 0x10d0]);
        // cmp ecx, 3; ja: the fourth entry leads nowhere, so this isn't the whole table.
        let short = [&[0x83, 0xf9, 3], &JA[..], &load, &JUMP].concat();
        assert_eq!(image_base_switch(&short, &entries, &[]), [0x1080, 0x1081]);
        // Nine bytes of `nop` instead: the table may as well have been read past its end, so nothing says that a case is
        // missing. But a far entry isn't the end.
        let unknown = [&[0x90; 9][..], &load, &JUMP].concat();
        assert_eq!(image_base_switch_and_case(&unknown, &entries, &[], &[]), (vec![0x1080, 0x1081], 0));
        assert_eq!(image_base_switch(&unknown, &[0x1080, 0x10d0, 0x1081, 0], &[]), [0x1080, 0x1081]);
    }

    /// The pseudo-C had the other cases only, as if they were all.
    #[test]
    fn a_case_that_is_another_functions_entry_is_in_the_pseudo_c() {
        // cmp ecx, 2; ja: two cases here, or one, or none, and the function at 0x10c0.
        let code = [&[0x83, 0xf9, 2], &JA[..], &[0x48, 0x63, 0xc1, 0x48, 0x8d, 0x15, 0xed, 0xef, 0xff, 0xff], &JUMP].concat();
        for entries in [[0x1080, 0x10c0, 0x1081], [0x1080, 0x10c0, 0x1080], [0x10c0; 3]] {
            let (image, p) = image_base_program(&code, &entries, &[], &[]);
            let c = crate::pseudo::lift(&image, &p, p.functions.get(&0x11000).unwrap(), &|_| None);
            let (_, switch) = c.text.split_once("switch (rcx) {").unwrap_or_else(|| panic!("{}", c.text));
            assert!(entries.iter().all(|t| switch.matches(&format!("case_{:x}:", t + 0x10000)).count() == 1), "{}", c.text);
            assert!(switch.split_once("case_110c0:").unwrap().1.trim_start().starts_with("return sub_110c0(); /* tail call */\n"), "{}", c.text);
            assert_eq!(c.calls, ["sub_110c0"]);
        }
    }

    #[test]
    fn a_switch_table_read_past_its_end_stays_in_its_function() {
        // 0x1000: call 0x1080; jmp [rax*8 + 0x1100]      cases: 0x1010, 0x1011 (ret each)
        // 0x1080: 8 nops; ret                            table: 0x1010, 0x1011, 0x1085, 0x1088, 0
        // No bound before the jump, so the table is read on into the callee's body.
        let mut code = vec![0xcc; 0x140];
        code[..12].copy_from_slice(&[0xe8, 0x7b, 0, 0, 0, 0xff, 0x24, 0xc5, 0x00, 0x11, 0, 0]);
        code[0x10..0x12].copy_from_slice(&[0xc3, 0xc3]);
        code[0x80..0x89].copy_from_slice(&[0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3]);
        for (i, t) in [0x1010u64, 0x1011, 0x1085, 0x1088, 0].iter().enumerate() {
            code[0x100 + i * 8..0x108 + i * 8].copy_from_slice(&t.to_le_bytes());
        }
        let raw = Image::raw(Arc::from(code), craft_anything_formats::Arch::X86_64, 0x1000);
        let p = Program::analyze(&raw, &Limits::default(), &NoControl).unwrap();
        let caller = p.functions.get(&0x1000).unwrap();
        assert!(caller.blocks.iter().all(|b| b.end <= 0x1080), "{:?}", caller.blocks);
        assert_eq!(caller.jump_tables.first().map(|t| t.targets.clone()), Some(vec![0x1010, 0x1011]));
        assert_eq!(p.functions.get(&0x1080).map(|f| f.insn_count), Some(9));
    }

    fn analyze_uncancelled(img: &Image) {
        if let Err(e) = Program::analyze(img, &Limits::default(), &NoControl) {
            assert!(!matches!(e, DisasmError::Cancelled), "analysis reported cancellation without a cancel request");
        }
    }

    #[test]
    fn cancellation_is_honoured() {
        struct Stop;
        impl Control for Stop {
            fn cancelled(&self) -> bool {
                true
            }
        }
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let img = Image::parse(Arc::from(elf)).unwrap();
        assert!(matches!(Program::analyze(&img, &Limits::default(), &Stop), Err(DisasmError::Cancelled)));
    }

    #[test]
    fn code_at_the_top_of_the_address_space_ends_without_wrapping() {
        // Each scan used to step past u64::MAX: a panic in debug builds, and in release a wrap to
        // 0 that walked the whole address space (never ending). Run on a thread with a deadline so
        // a regression fails instead of hanging the test run.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use craft_anything_formats::Arch;
            let base = u64::MAX - 63;
            for arch in [Arch::X86, Arch::X86_64, Arch::Arm, Arch::Aarch64, Arch::X86_16] {
                for seed in 0..4 {
                    let mut img = Image::raw(Arc::from(tk::noise(seed, 64)), arch, base);
                    analyze_uncancelled(&img);
                    img.bin.sections[0].name = ".plt".into();
                    analyze_uncancelled(&img);
                }
            }
            // je (the last byte); call (the ret at 32), which this runs on into. Both that byte and the ret at
            // 48 are given as parts of functions, and only the first one is reached.
            let mut code = [0x90; 64];
            code[..7].copy_from_slice(&[0x74, 61, 0xe8, 25, 0, 0, 0]);
            for ret in [32, 48, 63] {
                code[ret] = 0xc3;
            }
            let mut img = Image::raw(Arc::from(code.to_vec()), Arch::X86_64, base);
            img.bin.function_parts = vec![base + 48, base + 63];
            let found = Program::analyze(&img, &Limits::default(), &NoControl).unwrap().functions;
            let found: Vec<u64> = found.into_keys().map(|entry| entry - base).collect();
            assert_eq!(found, [0, 32, 48]);
            let _ = tx.send(());
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(60)).is_ok(), "analysis at the top of the address space never ended");
    }

    #[test]
    fn damaged_binaries_never_panic() {
        let (elf, _) = tk::elf64(tk::ElfArch::X86_64, true);
        let (a64, _) = tk::elf64(tk::ElfArch::Aarch64, false);
        for sample in [elf, a64, tk::pe64(), tk::macho64()] {
            for m in tk::mutations(&sample) {
                if let Ok(img) = Image::parse(Arc::from(m)) {
                    analyze_uncancelled(&img);
                }
            }
        }
        for seed in 0..16 {
            let raw = Image::raw(Arc::from(tk::noise(seed, 4096)), craft_anything_formats::Arch::X86_64, 0x1000);
            analyze_uncancelled(&raw);
            let raw = Image::raw(Arc::from(tk::noise(seed, 4096)), craft_anything_formats::Arch::Aarch64, 0x1000);
            analyze_uncancelled(&raw);
        }
        // WebAssembly bodies: truncated, bit-flipped and resized modules, and noise after the
        // header. No decoded operand or flow may keep the placeholder of an unresolved target.
        let wasm = crate::wasm::tests::module(&[crate::wasm::tests::BRANCHES, crate::wasm::tests::TABLE]);
        let mut wasm_samples = tk::mutations(&wasm);
        wasm_samples.extend(tk::mutations(&tk::formats::wasm_module()));
        for seed in 0..16 {
            let mut m = b"\0asm\x01\0\0\0".to_vec();
            m.extend(tk::noise(seed, 512));
            wasm_samples.push(m);
        }
        // Many large `br_table`s, whole and damaged: the module's target limit bounds them.
        let tables = crate::wasm::tests::tables_body(8, 3000);
        let tables = crate::wasm::tests::module(&[&tables, &tables, &tables]);
        wasm_samples.extend(tk::mutations(&tables));
        wasm_samples.push(tables);
        let small = crate::wasm::WasmLimits { max_table_targets: 1, max_insns_per_function: 7, ..Default::default() };
        let few_targets = crate::wasm::WasmLimits { max_total_targets: 5000, ..Default::default() };
        for m in &wasm_samples {
            for limits in [crate::wasm::WasmLimits::default(), small, few_targets] {
                let Ok(code) = crate::wasm::decode_module(m, &limits, &NoControl) else { continue };
                assert!(code.total_targets <= limits.max_total_targets, "{} targets kept", code.total_targets);
                for insn in code.functions.iter().flat_map(|f| &f.insns) {
                    assert!(insn.operands.len() < 200, "{insn:?}");
                    assert!(!insn.ops.contains(&Op::Addr(u64::MAX)), "{insn:?}");
                    assert!(!matches!(insn.flow, Flow::Jump { target: u64::MAX } | Flow::Cond { target: u64::MAX }), "{insn:?}");
                    let _ = insn.text();
                }
                let Ok(analysis) = crate::wasm::analyze_module(m, &limits, &NoControl) else { continue };
                for graph in &analysis.functions {
                    let Some(function) = analysis.code.function(graph.index) else { continue };
                    let starts: Vec<u64> = graph.blocks.iter().map(|block| block.start).collect();
                    let mut next_first = 0usize;
                    for block in &graph.blocks {
                        assert_eq!(block.first, next_first, "blocks must be contiguous and ordered: {block:?}");
                        let end = block.first.checked_add(block.count).expect("block range overflows usize");
                        assert!(end <= function.insns.len(), "block range outside the function: {block:?}");
                        assert!(block.successors.iter().all(|successor| starts.contains(successor)), "successor is not a block start: {block:?}");
                        next_first = end;
                    }
                    assert_eq!(next_first, function.insns.len(), "every operator belongs to exactly one block");
                    for construct in &graph.constructs {
                        assert!(function.insns.iter().any(|insn| insn.addr == construct.start), "construct outside the function: {construct:?}");
                        for handler in &construct.handlers {
                            if let Some(target) = handler.target {
                                assert!(function.insns.iter().any(|insn| insn.addr == target), "handler target outside the function: {handler:?}");
                            }
                        }
                    }
                }
            }
        }
    }

    /// Verify that capping per-function cross-references copies only the retained prefix into a
    /// fresh `Vec` instead of keeping a large scan buffer's capacity alive.
    #[test]
    fn build_function_releases_excess_scan_xref_capacity() {
        let make_scan = |n: usize| Scan {
            insns: BTreeMap::new(),
            undecoded: BTreeSet::new(),
            leaders: BTreeSet::new(),
            calls: Vec::new(),
            xrefs: (0..n as u64).map(|i| Xref { from: 0x1000 + i * 4, to: 0x2000 + i * 4, kind: XrefKind::Call }).collect(),
            jump_tables: Vec::new(),
            tails: Vec::new(),
            code_ptrs: Vec::new(),
            truncated: false,
            unresolved: 0,
            thunk_of: None,
            skippable: BTreeSet::new(),
            returns: true,
            jump_bases: BTreeSet::new(),
        };
        let (_, empty, clipped0) = build_function(0x1000, "test", make_scan(4096), 0);
        assert!(clipped0);
        assert!(empty.is_empty());
        assert_eq!(empty.capacity(), 0);

        let (_, small, clipped3) = build_function(0x1000, "test", make_scan(4096), 3);
        assert!(clipped3);
        assert_eq!(small.len(), 3);
        assert!(small.capacity() < 64, "retained oversized capacity: {}", small.capacity());
    }

    #[test]
    fn real_system_binary_if_present() {
        let Ok(bytes) = std::fs::read("/bin/ls") else { return };
        let img = Image::parse(Arc::from(bytes)).unwrap();
        let p = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        assert!(p.functions.len() > 50, "{}", p.functions.len());
        assert!(p.strings.len() > 100);
    }
}
