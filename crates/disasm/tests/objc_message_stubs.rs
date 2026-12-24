//! Current linkers send each Objective-C message through a small function of its own in
//! `__objc_stubs`. A call to one says which message it sends, also in a stripped program.

use craft_anything_disasm::{Image, Limits, NoControl, Program, XrefKind, pseudo};
use craft_anything_formats::{Arch, Binary, Format, ImportSlot, Section};
use craft_anything_testkit::mutations;
use std::sync::Arc;

const BASE: u64 = 0x1_0000_0000;
const SEND: u64 = 0x200;
const STUBS: u64 = 0x300;
const GOT: u64 = 0x1000;
const REFS: u64 = 0x1080;
const NAMES: u64 = 0x1100;

type Stub = Vec<u32>;

/// `adrp` from the page of the code to the page of the data.
fn adrp(register: u32) -> u32 {
    0xb000_0000 | register
}

/// `ldr` of 8 bytes, the offset within the page.
fn ldr(to: u32, from: u32, offset: u64) -> u32 {
    0xf940_0000 | ((offset as u32 & 0xfff) / 8) << 10 | from << 5 | to
}

fn branch(from: u64, to: u64) -> u32 {
    0x1400_0000 | ((to.wrapping_sub(from) / 4) as u32 & 0x03ff_ffff)
}

fn selector(slot: u64) -> Stub {
    vec![adrp(1), ldr(1, 1, REFS + slot * 8)]
}

/// The stubs the linker writes by default for arm64: through the pointer to `objc_msgSend`, with padding.
fn fast(slot: u64) -> Stub {
    [selector(slot), vec![adrp(16), ldr(16, 16, GOT), 0xd61f_0200], vec![0xd420_0020; 3]].concat()
}

/// The same for arm64e, where the pointer is signed.
fn signed(slot: u64) -> Stub {
    [selector(slot), vec![adrp(17), 0x9100_0231, 0xf940_0230, 0xd71f_0a11], vec![0xd420_0020; 2]].concat()
}

/// The short ones, through the ordinary stub of `objc_msgSend`.
fn small(slot: u64) -> Stub {
    [selector(slot), vec![branch(STUBS + slot * 12 + 8, SEND)]].concat()
}

fn image(arch: Arch, code: &[u8], stubs: &[u8], names: &[u8]) -> (Vec<u8>, Binary) {
    let mut data = vec![0u8; 0x1200];
    let mut bin = Binary::raw(arch, BASE, 0, 0);
    bin.format = Format::MachO;
    bin.sections = Vec::new();
    // Packed pointers: the distance from the base, and above it the way to the next one.
    let refs: Vec<u8> = [2 << 51 | NAMES, NAMES + 0x10].map(u64::to_le_bytes).concat();
    for (name, at, bytes, exec) in [
        ("__text", 0, code, true),
        ("__stubs", SEND, &[0u8; 12][..], true),
        ("__objc_stubs", STUBS, stubs, true),
        ("__got", GOT, &[0u8; 16][..], false),
        ("__objc_selrefs", REFS, &refs[..], false),
        ("__objc_methname", NAMES, names, false),
    ] {
        data[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        bin.sections.push(Section {
            name: name.into(),
            segment: None,
            addr: BASE + at,
            size: bytes.len() as u64,
            file_offset: Some(at),
            file_size: bytes.len() as u64,
            read: true,
            write: false,
            exec,
            kind: if exec { "code" } else { "data" },
            entropy: None,
            alloc: true,
        });
    }
    let slot = |at, name: &str, kind| ImportSlot { addr: BASE + at, name: name.into(), library: Some("libobjc".into()), kind };
    bin.import_slots = vec![slot(SEND, "_objc_msgSend", "stub"), slot(GOT, "_objc_msgSend", "slot"), slot(GOT + 8, "_objc_release", "slot")];
    (data, bin)
}

const TEXTS: &[u8] = b"weigh:\0\0\0\0\0\0\0\0\0\0length\0";

/// A function that calls the two stubs, one after the other.
fn arm64(stubs: [Stub; 2], names: &[u8]) -> (Vec<u8>, Binary) {
    let second = STUBS + stubs[0].len() as u64 * 4;
    let call = |from, to| branch(from, to) | 1 << 31;
    let code = [call(0, STUBS), call(4, second), 0xd65f_03c0];
    image(Arch::Aarch64, &code.map(u32::to_le_bytes).concat(), &stubs.concat().into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>(), names)
}

fn analyze((data, bin): (Vec<u8>, Binary)) -> (Image, Program) {
    let image = Image::from_binary(Arc::from(data), bin);
    let program = Program::analyze(&image, &Limits::default(), &NoControl).unwrap();
    (image, program)
}

/// The imports that the two calls name.
fn sent(program: &Program) -> [Option<&str>; 2] {
    let calls = &program.functions[&BASE].calls;
    [0, 1].map(|i| calls[i].import.as_deref())
}

fn incomplete(program: &Program) -> bool {
    program.limitations.iter().any(|(code, _)| code == "objc_messages_incomplete")
}

const WEIGH: Option<&str> = Some("_objc_msgSend$weigh:");
const LENGTH: Option<&str> = Some("_objc_msgSend$length");

#[test]
fn a_call_through_a_message_stub_names_the_message() {
    // mov rsi, [rip + selector]; jmp [rip + objc_msgSend]
    let x64_stub = |at: u64, slot: u64| {
        let distance = |to: u64, end: u64| ((to - end) as u32).to_le_bytes();
        [&[0x48, 0x8b, 0x35][..], &distance(REFS + slot * 8, at + 7), &[0xff, 0x25], &distance(GOT, at + 13)].concat()
    };
    let x64_code = [&[0xe8][..], &(STUBS as u32 - 5).to_le_bytes(), &[0xe8], &(STUBS as u32 + 13 - 10).to_le_bytes(), &[0xc3]].concat();
    let x64 = image(Arch::X86_64, &x64_code, &[x64_stub(STUBS, 0), x64_stub(STUBS + 13, 1)].concat(), TEXTS);
    for (form, image) in [
        ("fast", arm64([fast(0), fast(1)], TEXTS)),
        ("signed", arm64([signed(0), signed(1)], TEXTS)),
        ("small", arm64([small(0), small(1)], TEXTS)),
        ("x86-64", x64),
    ] {
        let (image, program) = analyze(image);
        assert_eq!(sent(&program), [WEIGH, LENGTH], "{form}");
        assert!(!incomplete(&program), "{form}");
        // The same name wherever a function or an import is looked up, and in pseudo-C.
        let stub = BASE + STUBS;
        assert!(program.functions[&stub].name.starts_with(WEIGH.unwrap()), "{form}");
        assert_eq!(program.import_slots[&stub].library.as_deref(), Some("libobjc"), "{form}");
        let text = pseudo::lift(&image, &program, &program.functions[&BASE], &|_| None).text;
        assert!(text.contains(WEIGH.unwrap()) && text.contains(LENGTH.unwrap()), "{form}: {text}");
        // The stub is what uses the selector's text.
        let uses = &program.xrefs_to[&(BASE + NAMES)];
        assert!(uses.iter().any(|x| x.kind == XrefKind::String && program.function_containing(x.from).is_some_and(|f| f.entry == stub)), "{form}");
    }
}

#[test]
fn a_stub_that_does_something_else_gets_no_message() {
    let with = |change: &dyn Fn(&mut Stub)| {
        let mut stub = fast(0);
        change(&mut stub);
        stub
    };
    for (what, stub) in [
        ("another object", with(&|s| s.insert(2, 0xaa02_03e0))),
        ("a store", with(&|s| s.insert(0, 0xf900_0002))),
        ("a word that is no instruction", with(&|s| s.insert(0, u32::MAX))),
        ("too long", with(&|s| s.splice(2..2, [0x9100_0210; 3]).for_each(drop))),
        ("no jump", with(&|s| s[4] = 0xd65f_03c0)),
        ("another function", with(&|s| s[3] = ldr(16, 16, GOT + 8))),
        ("the selector's place, not the selector", with(&|s| s[1] = 0x9100_0021 | (REFS as u32 & 0xfff) << 10)),
        ("no place for selectors", with(&|s| s[1] = ldr(1, 1, GOT))),
        ("between two selectors", with(&|s| s[1] = 0xf840_0021 | (0x84 << 12))),
        ("half a selector", with(&|s| s[1] = 0xb940_0021 | ((REFS as u32 & 0xfff) / 4) << 10)),
        ("half an address", with(&|s| s[3] = 0xb940_0210 | ((GOT as u32 & 0xfff) / 4) << 10)),
        ("something else first", with(&|s| s.insert(0, adrp(16)))),
        ("a jump to the pointer itself", vec![adrp(1), ldr(1, 1, REFS), branch(STUBS + 8, GOT)]),
        ("the pointer in two steps", [selector(0), vec![0x9000_0011, 0x9100_0231 | 0xff8 << 10, 0xf940_0230 | 1 << 10, 0xd71f_0a11]].concat()),
        ("a jump to where code points", with(&|s| s.splice(2..4, [0x9000_0010, ldr(16, 16, SEND)]).for_each(drop))),
    ] {
        let (_, program) = analyze(arm64([stub, fast(1)], TEXTS));
        assert_eq!(sent(&program)[0], None, "{what}");
        assert!(incomplete(&program), "{what}");
    }
    // The good one after it keeps its message.
    let (_, program) = analyze(arm64([with(&|s| s[4] = 0xd65f_03c0), fast(1)], TEXTS));
    assert_eq!(sent(&program), [None, LENGTH]);
    // The section ends inside the jump of the second one, whose other half is in another section.
    let (data, mut bin) = arm64([fast(0), fast(1)], TEXTS);
    let stubs = bin.sections.iter_mut().find(|s| s.name == "__objc_stubs").unwrap();
    let whole = Section { name: "__more".into(), ..stubs.clone() };
    stubs.size = 32 + 18;
    bin.sections.push(whole);
    let (_, program) = analyze((data, bin));
    assert_eq!(sent(&program), [WEIGH, None]);
    assert!(incomplete(&program));
    // Code of this processor starts at every fourth byte.
    let (mut data, mut bin) = arm64([fast(0), fast(1)], TEXTS);
    let stubs = bin.sections.iter_mut().find(|s| s.name == "__objc_stubs").unwrap();
    (stubs.addr, stubs.file_offset) = (stubs.addr + 2, stubs.file_offset.map(|at| at + 2));
    data.copy_within(STUBS as usize..STUBS as usize + 64, STUBS as usize + 2);
    let (_, program) = analyze((data, bin));
    assert!(incomplete(&program) && !program.import_slots.values().any(|s| s.name.contains('$')));
}

#[test]
fn only_a_whole_load_that_always_happens_counts_on_x86() {
    // mov rsi, mov esi, cmovne rsi, each from the selector's slot
    for (load, name) in [(&[0x48, 0x8b, 0x35][..], WEIGH), (&[0x8b, 0x35], None), (&[0x48, 0x0f, 0x45, 0x35], None)] {
        let distance = |to: u64, end: usize| ((to - STUBS) as u32 - end as u32).to_le_bytes();
        let size = load.len();
        let stub = [load, &distance(REFS, size + 4), &[0xff, 0x25], &distance(GOT, size + 10)].concat();
        let code = [&[0xe8][..], &(STUBS as u32 - 5).to_le_bytes(), &[0xc3]].concat();
        let (_, program) = analyze(image(Arch::X86_64, &code, &stub, TEXTS));
        assert_eq!(program.functions[&BASE].calls[0].import.as_deref(), name, "{load:x?}");
    }
}

#[test]
fn a_selector_that_cannot_be_read_is_not_shown() {
    // Not in UTF-8, empty, with a line break, without an end.
    for text in [&b"we\xffgh:\0"[..], b"\0", b"we\ngh:\0", b"weigh:"] {
        let (_, program) = analyze(arm64([fast(0), fast(1)], text));
        assert_eq!(sent(&program), [None, None], "{text:?}");
        assert!(incomplete(&program));
    }
    // The word in the slot, and whether the image is for arm64e. An import isn't a selector here.
    for (word, arm64e, name) in
        [(1 << 63 | NAMES, false, None), (1 << 62 | NAMES, true, None), (1 << 62 | NAMES, false, WEIGH), (NAMES, true, WEIGH), (BASE + NAMES, true, WEIGH)]
    {
        let (mut data, bin) = arm64([fast(0), fast(1)], TEXTS);
        data[REFS as usize..][..8].copy_from_slice(&word.to_le_bytes());
        data[8..12].copy_from_slice(&u32::from(arm64e).wrapping_mul(2).to_le_bytes());
        assert_eq!(sent(&analyze((data, bin)).1), [name, LENGTH], "{word:#x} {arm64e}");
    }
}

#[test]
fn many_long_names_are_not_all_kept() {
    let stubs = (0..40).flat_map(|i| [selector(0), vec![branch(STUBS + i * 12 + 8, SEND)]].concat()).flat_map(u32::to_le_bytes).collect::<Vec<_>>();
    let (data, mut bin) = image(Arch::Aarch64, &0xd65f_03c0u32.to_le_bytes(), &stubs, TEXTS);
    bin.import_slots[0].library = Some("x".repeat(1 << 20));
    let (_, program) = analyze((data, bin));
    let kept = program.import_slots.values().filter(|s| s.name.contains('$')).count();
    assert!((1..=16).contains(&kept) && incomplete(&program), "{kept}");
}

/// The selector can be any text, so the name says nothing about what the function does.
#[test]
fn a_message_named_like_a_panic_returns() {
    let (_, program) = analyze(arm64([fast(0), fast(1)], b"panicking5panic\0length\0"));
    assert_eq!(sent(&program), [Some("_objc_msgSend$panicking5panic"), LENGTH]);
}

#[test]
fn a_jump_to_a_stub_calls_the_import() {
    let (mut data, bin) = arm64([fast(0), fast(1)], TEXTS);
    for (to, name) in [(STUBS + 32, LENGTH), (SEND, Some("_objc_msgSend"))] {
        data[4..8].copy_from_slice(&branch(4, to).to_le_bytes());
        let (_, program) = analyze((data.clone(), bin.clone()));
        let callees = program.callees(&program.functions[&BASE]);
        assert_eq!(callees.iter().map(|c| (c.name.as_deref(), c.import)).collect::<Vec<_>>(), [(WEIGH, true), (name, true)]);
    }
}

#[test]
fn damaged_stubs_never_panic() {
    let (data, bin) = arm64([fast(0), small(1)], TEXTS);
    for data in mutations(&data) {
        analyze((data, bin.clone()));
    }
}
