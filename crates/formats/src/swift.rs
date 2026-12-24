//! Swift types: the ones an image declares, from the records it carries for them, and the ones its
//! symbols are about. A symbol about a whole type is named by the demangler; of any other symbol
//! only the start is read, the module and type path from the length-prefixed identifiers and the
//! kind from the operator that follows.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::binary::{Binary, Format};
use crate::bytes::Reader;
use crate::macho;
use crate::swift_demangle::{Status, demangle};

/// Pointers followed in one image, from its type records and between what they lead to.
const MAX_POINTERS: usize = 400_000;
/// Contexts around one type: the types, extensions and functions it is nested in.
const MAX_CONTEXTS: usize = 32;
/// One type's name with everything around it; at most 16 times as long as the symbol it comes from.
const MAX_PATH: usize = 4096;
/// All names of one image together; one long name can be part, or in the symbol, of very many.
const MAX_TEXT: usize = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SwiftSymbol {
    pub mangled: String,
    /// classes, structs, enums, protocols, extensions, other
    pub category: &'static str,
    pub module: Option<String>,
    /// Dotted type path, e.g. `MyApp.Settings.Panel`.
    pub path: String,
    /// What the symbol is about the type: metadata accessor, type descriptor, method…
    pub role: &'static str,
}

/// True for Swift manglings (`$s…`, `_$s…`, `$S…`, `_T0…`).
pub fn is_swift_mangled(name: &str) -> bool {
    let n = name.strip_prefix('_').unwrap_or(name);
    n.starts_with("$s") || n.starts_with("$S") || n.starts_with("$e") || n.starts_with("T0")
}

/// Read `<len><ident>` pairs; returns the identifiers and the rest of the string.
fn idents(mut s: &str) -> (Vec<String>, &str) {
    let mut out = Vec::new();
    while out.len() < 16 {
        let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        // A leading `0` is a word substitution or a Punycode name, not a length.
        if digits.is_empty() || digits.len() > 4 || digits.starts_with('0') {
            break;
        }
        let Ok(n) = digits.parse::<usize>() else { break };
        let rest = s.get(digits.len()..).unwrap_or("");
        let Some(id) = rest.get(..n) else { break };
        out.push(id.to_string());
        s = rest.get(n..).unwrap_or("");
        // Generics and other operators end the simple path.
    }
    (out, s)
}

/// The category and full path of the type or protocol a symbol is about as a whole (its
/// descriptor, metadata or metadata accessor), and the operator that says which of these it is.
fn whole_type(name: &str) -> Option<(&'static str, String, &str)> {
    let text = |mangled: &str| Some(demangle(mangled)).filter(|d| d.status == Status::Demangled)?.demangled;
    let fits = |path: &String| path.len() <= MAX_PATH.min(name.len() * 16);
    if name.ends_with("Mp") {
        let path = text(name)?.strip_prefix("protocol descriptor for ")?.to_string();
        return Some(("protocols", path, "Mp")).filter(|t| fits(&t.1));
    }
    if name.ends_with("Tl") {
        // The associated type's name comes first here, before the protocol it belongs to.
        let text = text(name)?;
        let (path, _) = text.strip_prefix("associated type descriptor for ")?.rsplit_once('.')?;
        return Some(("protocols", path.to_string(), "Tl")).filter(|t| fits(&t.1));
    }
    let tail = ["Mn", "Ma", "MN", "Mm", "Mf", "N"].into_iter().find(|t| name.ends_with(t))?;
    let ty = name.strip_suffix(tail)?;
    let stem = ty.get(..ty.len().checked_sub(1)?)?;
    // The letter is the type's kind only when another kind would leave the name as it is:
    // `SO` and `ScC` are one operator, and name other types than `SV` and `ScV` do.
    let (category, other) = match ty.as_bytes().last()? {
        b'C' => ("classes", 'V'),
        b'V' => ("structs", 'O'),
        b'O' => ("enums", 'V'),
        _ => return None,
    };
    let path = text(ty).filter(fits)?;
    (text(&format!("{stem}{other}")).as_ref() == Some(&path)).then_some((category, path, tail))
}

/// Classify one mangled Swift symbol (best effort, never panics).
pub fn classify(name: &str) -> Option<SwiftSymbol> {
    if !is_swift_mangled(name) {
        return None;
    }
    let n = name.strip_prefix('_').unwrap_or(name);
    let body = n.get(2..)?;
    let (ids, rest) = idents(body);
    let module = ids.first().cloned();
    let mut chars = rest.chars();
    let op = chars.next();
    let suffix: String = chars.collect();
    let category = match op {
        Some('C') => "classes",
        Some('V') => "structs",
        Some('O') => "enums",
        Some('P') => "protocols",
        Some('E') => "extensions",
        _ => {
            if rest.starts_with("Mp") {
                "protocols"
            } else {
                "other"
            }
        }
    };
    let tail = if category == "other" { rest } else { suffix.as_str() };
    let (category, path, tail) = whole_type(name).unwrap_or_else(|| (category, ids.join("."), tail));
    let role = if tail.starts_with("Ma") {
        "metadata accessor"
    } else if tail.starts_with("Mn") {
        "type descriptor"
    } else if tail.starts_with("MN") || tail.starts_with('N') {
        "type metadata"
    } else if tail.starts_with("Mp") {
        "protocol descriptor"
    } else if tail.starts_with("Mf") || tail.starts_with("Mm") {
        "metaclass or full metadata"
    } else if tail.starts_with("fc") || tail.starts_with("fC") || tail.contains("fc") {
        "constructor"
    } else if tail.contains("To") {
        "Objective-C thunk"
    } else if tail.contains("vg") || tail.contains("vs") || tail.contains("vM") {
        "property accessor"
    } else if tail.contains('F') || tail.ends_with('F') || tail.contains("yy") {
        "function or method"
    } else if tail.starts_with("WP") || tail.starts_with("Wp") {
        "protocol witness table"
    } else {
        "other"
    };
    Some(SwiftSymbol { mangled: name.to_string(), category, module, path, role })
}

/// A type or protocol an image declares, read from the record it carries for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftType {
    pub addr: u64,
    /// classes, structs, enums, protocols
    pub category: &'static str,
    /// As in [`SwiftSymbol`]. A name another record has already is told apart by its address: two
    /// files can each have a private type of that name.
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwiftTypes {
    pub types: Vec<SwiftType>,
    pub warnings: Vec<String>,
}

/// The types and protocols a Mach-O image declares. Swift needs these records at run time, so they
/// are there, with their names, in a stripped image too. `data` is the whole file.
pub fn declared_types(data: &[u8], bin: &Binary) -> SwiftTypes {
    let mut out = SwiftTypes::default();
    // In an object file the records are filled in by the linker.
    if bin.format != Format::MachO || bin.kind == "relocatable" {
        return out;
    }
    let records = Records::new(data, bin);
    let (mut seen, mut paths) = (BTreeSet::new(), BTreeSet::new());
    let (mut text, mut damaged) = (0usize, 0u64);
    'all: for s in bin.sections.iter().filter(|s| matches!(s.name.as_str(), "__swift5_types" | "__swift5_types2" | "__swift5_protos")) {
        // The file can end before the section does, and the section in the middle of a record. A
        // damaged size can be any number.
        let whole = s.size.min(s.file_size) / 4;
        damaged += (s.size.div_ceil(4) - whole).min(u32::MAX.into());
        for at in (0..whole).map(|i| s.addr.saturating_add(i * 4)) {
            if records.pointers_left.get() == 0 || text >= MAX_TEXT {
                out.warnings.push(format!("the list stops after {} types: this file has too many Swift type records", out.types.len()));
                break 'all;
            }
            let Some(target) = records.relative(at) else {
                // A record the linker emptied is all zero.
                damaged += u64::from(records.u32(at) != Some(0));
                continue;
            };
            let Some(addr) = records.descriptor(target & !3, target & 3 == 1).filter(|_| target & 2 == 0) else {
                damaged += 1;
                continue;
            };
            if !seen.insert(addr) {
                continue;
            }
            records.looped.set(false);
            let category = records.kind(addr).and_then(category_of);
            let (Some(category), Some(mut path)) = (category, records.path(addr, 0)) else {
                damaged += 1;
                continue;
            };
            text += path.len();
            if !paths.insert(path.clone()) {
                path.push_str(&format!(" (at {addr:#x})"));
            }
            out.types.push(SwiftType { addr, category, path });
        }
    }
    if damaged > 0 {
        out.warnings.push(format!("{damaged} Swift type records can't be read, so types may be missing from the list"));
    }
    out
}

const MODULE: u32 = 0;
const EXTENSION: u32 = 1;
const ANONYMOUS: u32 = 2;

fn category_of(kind: u32) -> Option<&'static str> {
    match kind {
        3 => Some("protocols"),
        16 => Some("classes"),
        17 => Some("structs"),
        18 => Some("enums"),
        _ => None,
    }
}

/// Reads context descriptors: `flags, parent, name`, 32 bits each, with the kind in the low five
/// bits of the flags. A pointer is the distance from its own place, and with the low bit set it
/// leads to a slot that holds the address. This is what `swiftc -emit-ir` writes; the pointers in
/// an extended type's name are in Swift's docs/ABI/Mangling.rst, "Symbolic references".
struct Records<'a> {
    data: &'a [u8],
    bin: &'a Binary,
    /// Paths by the address of a descriptor that has a symbol, and by the slot of an imported one.
    named: BTreeMap<u64, String>,
    pointers_left: Cell<usize>,
    /// The contexts of the present record lead back to themselves.
    looped: Cell<bool>,
}

impl<'a> Records<'a> {
    fn new(data: &'a [u8], bin: &'a Binary) -> Self {
        let descriptor = |addr: u64, name: &str| {
            let (_, path, _) = Some(name).filter(|n| is_swift_mangled(n) && (n.ends_with("Mn") || n.ends_with("Mp"))).and_then(whole_type)?;
            Some((addr, path))
        };
        let symbols = bin.symbols.iter().filter(|s| s.defined).filter_map(|s| descriptor(s.addr, &s.name));
        let slots = bin.import_slots.iter().filter_map(|s| descriptor(s.addr, &s.name));
        // Every read looks through the sections. A real image has at most 255: symbols give the
        // number of their section in one byte.
        let pointers = MAX_POINTERS / (bin.sections.len() / 256 + 1);
        let mut text = 0;
        let named = symbols.chain(slots).take_while(|(_, path)| {
            text += path.len();
            text <= MAX_TEXT
        });
        Records { data, bin, named: named.collect(), pointers_left: Cell::new(pointers), looped: Cell::new(false) }
    }

    fn u32(&self, at: u64) -> Option<u32> {
        Reader::new(self.bin.read(self.data, at, 4)?).u32_le(0)
    }

    fn relative(&self, field: u64) -> Option<u64> {
        self.pointers_left.set(self.pointers_left.get().checked_sub(1)?);
        let distance = self.u32(field).filter(|&d| d != 0)?;
        field.checked_add_signed(i64::from(distance as i32))
    }

    /// The descriptor in this image that a pointer leads to.
    fn descriptor(&self, target: u64, indirect: bool) -> Option<u64> {
        if !indirect {
            return Some(target);
        }
        // An import's slot holds the import's number, which can pass for an address.
        let is_type = |at: &u64| at.is_multiple_of(4) && self.kind(*at).and_then(category_of).is_some();
        macho::ptr_at(self.data, self.bin, target).filter(is_type)
    }

    fn kind(&self, at: u64) -> Option<u32> {
        self.u32(at).map(|flags| flags & 0x1f)
    }

    fn name(&self, at: u64) -> Option<String> {
        let bytes = self.bin.read(self.data, self.relative(at.checked_add(8)?)?, 1024)?;
        let end = bytes.iter().position(|&b| b == 0).filter(|&end| end > 0)?;
        std::str::from_utf8(bytes.get(..end)?).ok().map(str::to_string)
    }

    /// The path of what a pointer leads to, here or in another image.
    fn context(&self, target: u64, indirect: bool, depth: usize) -> Option<String> {
        if indirect && let Some(path) = self.named.get(&target) {
            return Some(path.clone());
        }
        self.path(self.descriptor(target, indirect)?, depth)
    }

    /// The path of the type, protocol or module at `at`, as `whole_type` gives it.
    fn path(&self, at: u64, depth: usize) -> Option<String> {
        if let Some(path) = self.named.get(&at) {
            return Some(path.clone());
        }
        if depth > MAX_CONTEXTS {
            self.looped.set(true);
            return None;
        }
        let parent = self.relative(at.checked_add(4)?);
        let outer = || self.context(parent? & !1, parent? & 1 != 0, depth + 1);
        let path = match self.kind(at)? {
            MODULE => self.name(at)?,
            EXTENSION => {
                // Always written in a module, so only the extended type leads further.
                let module = parent.filter(|&m| self.kind(m) == Some(MODULE)).and_then(|m| self.name(m))?;
                let extended = self.extended(at, depth + 1);
                let unknown = (!self.looped.get()).then_some("(a type that can't be read)");
                format!("(extension in {module}):{}", extended.as_deref().or(unknown)?)
            }
            // Private and local declarations stand in a context without a name.
            ANONYMOUS => outer()?,
            kind => {
                category_of(kind)?;
                format!("{}.{}", outer()?, self.name(at)?)
            }
        };
        Some(path).filter(|p| p.len() <= MAX_PATH)
    }

    /// The type an extension adds to: a mangled name, or a pointer to a descriptor inside one.
    fn extended(&self, at: u64, depth: usize) -> Option<String> {
        let start = self.relative(at.checked_add(8)?)?;
        let bytes = self.bin.read(self.data, start, 1024)?;
        // Padding, which aligns the pointer.
        let skip = bytes.iter().take_while(|&&b| b == 0xff).count();
        let text = bytes.get(skip..)?;
        if let Some(reference @ (1 | 2)) = text.first() {
            // The generic arguments after the pointer are the type's own parameters.
            let field = start.checked_add(skip as u64 + 1)?;
            return self.context(self.relative(field)?, *reference == 2, depth);
        }
        let text = std::str::from_utf8(text.get(..text.iter().position(|&b| b == 0)?)?).ok()?;
        // `SayxG`, `xSg`: Array and Optional of their own parameters. The name is wanted alone.
        let bare = match text {
            t if t.ends_with("Sg") => "Sq",
            t if t.starts_with('S') && !t.starts_with("So") && t.ends_with('G') => t.split_once('y')?.0,
            t => t,
        };
        demangle(&format!("$s{bare}")).demangled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_manglings() {
        let c = classify("_$s4main8CAWidgetCMa").unwrap();
        assert_eq!(c.category, "classes");
        assert_eq!(c.module.as_deref(), Some("main"));
        assert_eq!(c.path, "main.CAWidget");
        assert_eq!(c.role, "metadata accessor");
        assert_eq!(classify("$s5MyApp8SettingsVMn").unwrap().category, "structs");
        assert_eq!(classify("$s5MyApp4ModeOMn").unwrap().category, "enums");
        assert_eq!(classify("$s5MyApp8DelegateMp").unwrap().category, "protocols");
        assert!(classify("main").is_none());
        for junk in ["$s", "$s999999", "$s3ab", "_$s0", "$s4\u{e9}\u{e9}\u{e9}C"] {
            let _ = classify(junk);
        }
    }
    #[test]
    fn a_symbol_about_a_type_gives_its_full_name_and_kind() {
        let of = |name: &str| classify(name).map(|c| (c.category, c.path, c.role)).unwrap();
        for (name, category, path) in [
            // A word of the module's name used again, types in types, and a name in Punycode.
            ("_$s7FarmKit0A0VMn", "structs", "FarmKit.Farm"),
            ("_$s7FarmKit0A0V4BarnV4DoorOMn", "enums", "FarmKit.Farm.Barn.Door"),
            ("_$s7FarmKit0A0V7TractorCMa", "classes", "FarmKit.Farm.Tractor"),
            ("_$s7FarmKit005nIjDdON", "enums", "FarmKit.\u{3044}\u{306c}"),
            ("_$s7FarmKit0A7FeedingMp", "protocols", "FarmKit.FarmFeeding"),
            // The associated type is named before its protocol.
            ("_$s4Food7FarmKit5FeedsPTl", "protocols", "FarmKit.Feeds"),
        ] {
            let (c, p, _) = of(name);
            assert_eq!((c, p.as_str()), (category, path), "{name}");
        }
        assert_eq!(of("_$s7FarmKit0A0VMn").2, "type descriptor");
        // A structure, and a type that isn't nominal: the last letter belongs to another operator.
        for name in ["_$sSON", "_$sScCMa", "_$syyXCN"] {
            assert_eq!(of(name).0, "other", "{name}");
        }
        // A member says no more about a type than the start of its name does: no made-up type.
        assert_eq!(of("_$s7FarmKit005nIjDdO4kindSivg").0, "other");
    }
}
