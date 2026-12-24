//! Which symbols a Mach-O file imports, and from which library (`<mach-o/nlist.h>`).

use craft_anything_formats::{Binary, parse_binary};

const OBJECT: u32 = 1;
const DYLIB: u32 = 6;
const TWO_LEVEL: u32 = 0x80;

/// Two load commands say their name is where it can't be: outside the command, and in its fields.
const LIBRARIES: [(&str, u32); 4] = [("/lib/one.dylib", 24), ("/lib/two.dylib", 0x1000), ("/lib/three.dylib", 24), ("/lib/four.dylib", 8)];

/// A file that defines `_own`, leaves these symbols undefined (name, library ordinal, value), and
/// links these libraries (name, where the load command says the name is).
fn macho((wide, big_endian): (bool, bool), kind: u32, flags: u32, libraries: &[(&str, u32)], undefined: &[(&str, u8, u32)]) -> Vec<u8> {
    let u16s = |v: u16| if big_endian { v.to_be_bytes() } else { v.to_le_bytes() };
    let u32s = |v: u32| if big_endian { v.to_be_bytes() } else { v.to_le_bytes() };
    let mut commands = Vec::new();
    for (name, name_at) in libraries {
        commands.extend([0xc, 48, *name_at, 0, 0, 0].map(u32s).concat());
        commands.extend_from_slice(format!("{name:\0<24}").as_bytes());
    }
    let header = if wide { 32 } else { 28 };
    let symbols_at = (header + commands.len() + 24 + 80) as u32;
    let mut table = Vec::new();
    let mut strings = vec![0u8];
    for (name, kind, ordinal, value) in [("_own", 0x0f, 0, 0)].into_iter().chain(undefined.iter().map(|(name, ordinal, value)| (*name, 0x01, *ordinal, *value)))
    {
        table.extend(u32s(strings.len() as u32));
        table.extend([kind, kind >> 3]);
        table.extend(u16s(u16::from(ordinal) << 8));
        table.extend(match (wide, big_endian) {
            (false, _) => u32s(value).to_vec(),
            (true, false) => u64::from(value).to_le_bytes().to_vec(),
            (true, true) => u64::from(value).to_be_bytes().to_vec(),
        });
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    let count = undefined.len() as u32;
    commands.extend([0x2, 24, symbols_at, count + 1, symbols_at + table.len() as u32, strings.len() as u32].map(u32s).concat());
    let mut dynamic = [0u32; 20];
    (dynamic[0], dynamic[1], dynamic[5], dynamic[6], dynamic[7]) = (0xb, 80, 1, 1, count);
    commands.extend(dynamic.map(u32s).concat());
    let (magic, cpu) = if wide { (0xfeed_facf, 0x0100_000c) } else { (0xfeed_face, 12) };
    let mut data = [magic, cpu, 0, kind, libraries.len() as u32 + 2, commands.len() as u32, flags].map(u32s).concat();
    data.resize(header, 0);
    data.extend([commands, table, strings].concat());
    data
}

const LAYOUTS: [(bool, bool); 4] = [(true, false), (false, false), (true, true), (false, true)];

fn imports(b: &Binary) -> Vec<(&str, Option<&str>)> {
    b.imports.iter().map(|i| (i.name.as_str(), i.library.as_deref())).collect()
}

#[test]
fn every_undefined_symbol_is_an_import_whatever_its_library_ordinal() {
    for layout in LAYOUTS {
        for (flags, one, three) in [(TWO_LEVEL, Some("/lib/one.dylib"), Some("/lib/three.dylib")), (0, None, None)] {
            let undefined = [
                ("_in_itself", 0),
                ("_in_one", 1),
                ("_in_two", 2),
                ("_in_three", 3),
                ("_in_four", 4),
                ("_in_any", 0xfe),
                ("_in_the_program", 0xff),
                ("_past_the_last", 5),
            ];
            let binary = parse_binary(&macho(layout, DYLIB, flags, &LIBRARIES, &undefined.map(|(name, ordinal)| (name, ordinal, 0)))).unwrap();
            let expected = [
                ("_in_itself", None),
                ("_in_one", one),
                ("_in_two", None),
                ("_in_three", three),
                ("_in_four", None),
                ("_in_any", None),
                ("_in_the_program", None),
                ("_past_the_last", None),
            ];
            assert_eq!(imports(&binary), expected, "(64-bit, big-endian): {layout:?}, flags: {flags:#x}");
        }
    }
    // Older files may link 254 libraries, and mean the last one by 0xfe.
    let mut many = vec![("/lib/one.dylib", 24); 255];
    many[253] = ("/lib/254.dylib", 24);
    let binary = parse_binary(&macho((true, false), DYLIB, TWO_LEVEL, &many, &[("_in_the_254th", 0xfe, 0), ("_in_the_program", 0xff, 0)])).unwrap();
    assert_eq!(imports(&binary), [("_in_the_254th", Some("/lib/254.dylib")), ("_in_the_program", None)]);
}

#[test]
fn a_variable_an_object_file_holds_itself_is_no_import() {
    for layout in LAYOUTS {
        let binary = parse_binary(&macho(layout, OBJECT, 0, &[], &[("_elsewhere", 0, 0), ("_tentative", 3, 40)])).unwrap();
        assert_eq!(imports(&binary), [("_elsewhere", None)], "(64-bit, big-endian): {layout:?}");
    }
}

#[test]
fn a_list_cut_short_says_so() {
    let said = |count: usize| {
        let binary = parse_binary(&macho((true, false), DYLIB, TWO_LEVEL, &LIBRARIES, &vec![("_f", 1, 0); count])).unwrap();
        (binary.imports.len() < count, binary.warnings.iter().any(|w| w.starts_with("imports: ")))
    };
    assert_eq!(said(9), (false, false));
    assert_eq!(said(150_000), (true, true));
    // A first load command shorter than a command can be, and all of them longer than the file:
    // the symbol table's isn't reached.
    for (at, size) in [(36, 4), (20, 1 << 20)] {
        let mut damaged = macho((true, false), DYLIB, TWO_LEVEL, &LIBRARIES, &[("_f", 1, 0)]);
        damaged[at..at + 4].copy_from_slice(&u32::to_le_bytes(size));
        let binary = parse_binary(&damaged).unwrap();
        assert!(binary.imports.is_empty() && binary.warnings.iter().any(|w| w.starts_with("imports: ")), "{:?}", binary.warnings);
    }
}
