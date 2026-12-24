//! The records a Swift image keeps for the types it declares, laid out as `swiftc -emit-ir` writes
//! them: `flags, parent, name`, each pointer the distance from its own place.

use craft_anything_formats::binary::{Binary, ImportSlot, Symbol, SymbolKind, parse_binary};
use craft_anything_formats::swift::{SwiftTypes, declared_types};
use craft_anything_testkit::apple::{CPU_ARM64, macho_min};

const MODULE: u32 = 0;
const EXTENSION: u32 = 1;
const ANONYMOUS: u32 = 2;
const PROTOCOL: u32 = 3;
const CLASS: u32 = 16;
const STRUCT: u32 = 17;
const ENUM: u32 = 18;

/// The bytes of `__const`, and the places in it that the two lists of records point at.
#[derive(Default)]
struct Kit {
    bytes: Vec<u8>,
    types: Vec<usize>,
    protocols: Vec<usize>,
}

impl Kit {
    fn put(&mut self, bytes: &[u8]) -> usize {
        self.bytes.resize(self.bytes.len().next_multiple_of(8), 0);
        self.bytes.extend(bytes);
        self.bytes.len() - bytes.len()
    }

    /// Make the 32 bits at `field` lead to `target`; an odd target goes through a slot.
    fn point(&mut self, field: usize, target: usize) {
        self.bytes[field..field + 4].copy_from_slice(&(target as i32 - field as i32).to_le_bytes());
    }

    /// A context whose third field leads to `third`: its name, or the type an extension is of.
    fn context(&mut self, kind: u32, parent: Option<usize>, third: &[u8]) -> usize {
        let third = self.put(&[third, b"\0"].concat());
        let at = self.put(&[0; 12]);
        // The other flags of a real descriptor: unique, and a version above.
        self.bytes[at..at + 4].copy_from_slice(&(kind | 0x8001_0040).to_le_bytes());
        if let Some(parent) = parent {
            self.point(at + 4, parent);
        }
        self.point(at + 8, third);
        at
    }

    fn ty(&mut self, kind: u32, parent: usize, name: &str) -> usize {
        let at = self.context(kind, Some(parent), name.as_bytes());
        if kind == PROTOCOL {
            self.protocols.push(at)
        } else {
            self.types.push(at)
        }
        at
    }

    /// An extension in `module` of the type that a pointer (`\x01`, or `\x02` through a slot) leads to.
    fn extension_of(&mut self, module: usize, kind: u8, target: usize, arguments: &[u8]) -> usize {
        // Padding first, so that the pointer is aligned.
        let text = self.put(&[&[0xff, 0xff, 0xff, kind, 0, 0, 0, 0], arguments, b"\0"].concat());
        self.point(text + 4, target);
        let at = self.context(EXTENSION, Some(module), b"");
        self.point(at + 8, text);
        at
    }

    /// The image, and the address of the start of `__const`.
    fn image(&self) -> (Vec<u8>, Binary, u64) {
        let list = |targets: &[usize], start: usize| -> Vec<u8> {
            targets.iter().enumerate().flat_map(|(i, &t)| (t as i32 - (start + i * 4) as i32).to_le_bytes()).collect()
        };
        let types_at = self.bytes.len().next_multiple_of(16);
        let types = list(&self.types, types_at);
        let protocols = list(&self.protocols, (types_at + types.len()).next_multiple_of(16));
        let data = macho_min(CPU_ARM64, 6, &[], &[("__const", &self.bytes), ("__swift5_types", &types), ("__swift5_protos", &protocols)]);
        let bin = parse_binary(&data).unwrap();
        let base = bin.sections.iter().find(|s| s.name == "__const").unwrap().addr;
        (data, bin, base)
    }

    fn read(&self) -> SwiftTypes {
        let (data, bin, _) = self.image();
        declared_types(&data, &bin)
    }
}

fn listed(found: &SwiftTypes) -> Vec<(&str, &str)> {
    found.types.iter().map(|t| (t.category, t.path.as_str())).collect()
}

#[test]
fn an_image_without_symbols_says_the_kind_and_full_name_of_every_type() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"FarmKit");
    let farm = kit.ty(STRUCT, module, "Farm");
    let barn = kit.ty(STRUCT, farm, "Barn");
    kit.ty(ENUM, barn, "Door");
    kit.ty(CLASS, farm, "Tractor");
    kit.ty(PROTOCOL, module, "Feeds");
    // A private type, and one inside a function, stand in contexts without a name.
    let file = kit.context(ANONYMOUS, Some(module), b"");
    let function = kit.context(ANONYMOUS, Some(file), b"");
    kit.ty(ENUM, function, "むら");
    let found = kit.read();
    assert_eq!(
        listed(&found),
        [
            ("structs", "FarmKit.Farm"),
            ("structs", "FarmKit.Farm.Barn"),
            ("enums", "FarmKit.Farm.Barn.Door"),
            ("classes", "FarmKit.Farm.Tractor"),
            ("enums", "FarmKit.むら"),
            ("protocols", "FarmKit.Feeds"),
        ]
    );
    assert!(found.warnings.is_empty(), "{:?}", found.warnings);
}

#[test]
fn a_type_in_an_extension_is_named_by_the_type_it_extends() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    let crates = kit.ty(STRUCT, module, "Crate");
    let slot = kit.put(&[0; 8]);
    let unknown = kit.put(&[0; 8]);
    let extensions = [
        kit.context(EXTENSION, Some(module), b"SS"),
        kit.context(EXTENSION, Some(module), b"SayxG"),
        kit.context(EXTENSION, Some(module), b"xSg"),
        kit.context(EXTENSION, Some(module), b"So8NSStringC"),
        kit.extension_of(module, 1, crates, b"yxG"),
        kit.extension_of(module, 2, slot, b""),
        kit.extension_of(module, 2, unknown, b""),
    ];
    for extension in extensions {
        kit.ty(STRUCT, extension, "Tag");
    }
    let (data, mut bin, base) = kit.image();
    // What the loader puts in the first slot; nothing says what goes in the second.
    bin.import_slots.push(ImportSlot { addr: base + slot as u64, name: "_$s10Foundation4DataVMn".into(), library: None, kind: "slot" });
    let found = declared_types(&data, &bin);
    let paths: Vec<&str> = found.types.iter().skip(1).filter_map(|t| t.path.strip_prefix("(extension in Kit):")).collect();
    assert_eq!(paths[..6], ["Swift.String.Tag", "Swift.Array.Tag", "Swift.Optional.Tag", "__C.NSString.Tag", "Kit.Crate.Tag", "Foundation.Data.Tag"]);
    assert!(paths[6].ends_with(".Tag"), "a type stays listed when what it extends can't be read: {paths:?}");
}

/// Two files can each declare a private `Row`: these are two types.
#[test]
fn types_with_the_same_name_are_all_listed() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    for _ in 0..2 {
        let file = kit.context(ANONYMOUS, Some(module), b"");
        kit.ty(STRUCT, file, "Row");
    }
    // The same record twice is still one type.
    kit.types.push(kit.types[0]);
    let found = kit.read();
    assert_eq!(found.types.len(), 2);
    assert_ne!(found.types[0].path, found.types[1].path);
}

#[test]
fn a_record_can_lead_to_its_type_through_a_slot() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    let ty = kit.ty(CLASS, module, "Cow");
    let slot = kit.put(&[0; 8]);
    kit.types[0] = slot | 1;
    let (_, _, base) = kit.image();
    kit.bytes[slot..slot + 8].copy_from_slice(&(base + ty as u64).to_le_bytes());
    assert_eq!(listed(&kit.read()), [("classes", "Kit.Cow")]);
}

/// Of a symbol that can't be read whole only the start is known. That isn't the name of its type.
#[test]
fn a_symbol_read_in_part_names_no_type() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    let outer = kit.ty(STRUCT, module, "Outer");
    let inner = kit.ty(STRUCT, outer, "Inner");
    let (data, mut bin, base) = kit.image();
    bin.symbols.push(Symbol {
        name: "_$s3Kit5OuterV?Mn".into(),
        demangled: None,
        addr: base + inner as u64,
        size: 0,
        kind: SymbolKind::Data,
        global: true,
        weak: false,
        defined: true,
        dynamic: false,
    });
    assert_eq!(listed(&declared_types(&data, &bin)), [("structs", "Kit.Outer"), ("structs", "Kit.Outer.Inner")]);
}

#[test]
fn damaged_records_are_counted_and_the_others_still_listed() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    let own_parent = kit.ty(STRUCT, module, "Loop");
    kit.point(own_parent + 4, own_parent);
    // An extension of a type that is declared in that same extension.
    let extension = kit.extension_of(module, 1, module, b"");
    let inside = kit.ty(STRUCT, extension, "Inside");
    let reference = kit.bytes.len();
    kit.extension_of(module, 1, inside, b"");
    kit.point(extension + 8, reference.next_multiple_of(8));
    // A module is no type, nothing is mapped far away, and this name has no end where one is looked for.
    kit.types.push(module);
    kit.types.push(0x100_0000);
    kit.ty(STRUCT, module, &"long".repeat(300));
    kit.ty(STRUCT, module, "Whole");
    let found = kit.read();
    assert_eq!(listed(&found), [("structs", "Kit.Whole")]);
    assert!(found.warnings.iter().any(|w| w.starts_with("5 ")), "{:?}", found.warnings);
}

#[test]
fn records_past_the_end_of_the_file_are_counted() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    for name in ["One", "Two", "Three", "Four"] {
        kit.ty(STRUCT, module, name);
    }
    let (mut data, bin, _) = kit.image();
    let records = bin.sections.iter().find(|s| s.name == "__swift5_types").and_then(|s| s.file_offset).unwrap();
    data.truncate(records as usize + 6);
    let found = declared_types(&data, &parse_binary(&data).unwrap());
    assert_eq!(listed(&found), [("structs", "Kit.One")]);
    assert!(found.warnings.iter().any(|w| w.starts_with("3 ")), "{:?}", found.warnings);
}

#[test]
fn damaged_bytes_never_panic() {
    let mut kit = Kit::default();
    let module = kit.context(MODULE, None, b"Kit");
    let ty = kit.ty(STRUCT, module, "Crate");
    let extension = kit.extension_of(module, 1, ty, b"yxG");
    kit.ty(ENUM, extension, "Lid");
    let (data, _, _) = kit.image();
    for at in 0..data.len() {
        for value in [0, 1, 0x7f, 0x80, 0xff] {
            let mut damaged = data.clone();
            damaged[at] = value;
            if let Ok(bin) = parse_binary(&damaged) {
                let _ = declared_types(&damaged, &bin);
            }
        }
    }
}
