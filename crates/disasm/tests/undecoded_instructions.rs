//! Instructions the decoder doesn't know: an ARM function goes on behind them, and what is
//! said about the function says that they are there.

use craft_anything_disasm::dataflow::def_use;
use craft_anything_disasm::{Flow, Image, Limits, Mode, NoControl, Program, Term, pseudo};
use craft_anything_formats::{Arch, Binary, ImportSlot, Segment, Symbol, SymbolKind};
use std::sync::Arc;

const BASE: u64 = 0x1000;

fn a32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn t32(halfwords: &[u16]) -> Vec<u8> {
    halfwords.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// `code` at [`BASE`], with a function named after each of the `starts` in it.
fn image(mode: Mode, code: Vec<u8>, starts: &[u64]) -> Image {
    let arch = match mode {
        Mode::X64 => Arch::X86_64,
        Mode::A64 => Arch::Aarch64,
        _ => Arch::Arm,
    };
    let thumb = u64::from(mode == Mode::T32);
    let mut bin = Binary::raw(arch, BASE, code.len() as u64, 0);
    bin.entry = Some(BASE | thumb);
    for &at in starts {
        bin.symbols.push(Symbol {
            name: format!("f_{at:x}"),
            demangled: None,
            addr: (BASE + at) | thumb,
            size: 0,
            kind: SymbolKind::Function,
            global: true,
            weak: false,
            defined: true,
            dynamic: false,
        });
    }
    Image::from_binary(Arc::from(code), bin)
}

fn analyze(mode: Mode, code: Vec<u8>, starts: &[u64]) -> (Image, Program) {
    let img = image(mode, code, starts);
    let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
    assert_eq!(prog.mode, mode);
    (img, prog)
}

#[test]
fn a_function_goes_on_behind_instructions_the_decoder_does_not_know() {
    // `unsigned field(unsigned a, unsigned b) { return ((a >> 5) & 0x3f) * b + 9; }`,
    // `float half(float a) { return a * 0.5f + 1.0f; }` and their kind on arm64 (`add z0.s, z0.s, z1.s`).
    let cases = [
        (Mode::A32, a32(&[0xe7e5_02d0, 0xe000_0190, 0xe280_0009, 0xe12f_ff1e]), 4, 1, ".inst 0xe7e502d0"),
        (Mode::A32, a32(&[0xeeb6_2a00, 0xeeb7_1a00, 0xee00_1a02, 0xeeb0_0a41, 0xe12f_ff1e]), 5, 4, ".inst 0xeeb62a00"),
        (Mode::T32, t32(&[0xeeb6, 0x2a00, 0xeeb7, 0x1a00, 0xee00, 0x1a02, 0xeeb0, 0x0a41, 0x4770]), 5, 4, ".inst.w 0xeeb62a00"),
        // A two-byte one (`hlt #0`).
        (Mode::T32, t32(&[0xba80, 0x2001, 0x4770]), 3, 1, ".inst.n 0xba80"),
        (Mode::A64, a32(&[0x04a1_0000, 0x5280_0020, 0xd65f_03c0]), 3, 1, ".inst 0x4a10000"),
    ];
    for (mode, code, instructions, unknown, first) in cases {
        let size = code.len() as u64;
        let (img, prog) = analyze(mode, code, &[0]);
        let f = &prog.functions[&BASE];
        assert_eq!((f.insn_count, f.size(), f.returns), (instructions, size, true), "{first}: {:?}", f.blocks);
        assert_eq!((f.undecoded, f.first_undecoded), (unknown, Some(BASE)), "{first}");
        let listed = prog.instructions(&img, f, true);
        assert_eq!((listed.len(), listed[0].text().as_str()), (instructions as usize, first));
        let lifted = pseudo::lift(&img, &prog, f, &|_| None);
        assert!(lifted.text.contains(&format!("__asm(\"{first}\")")), "{}", lifted.text);
        for said in [&prog.limitations, &lifted.limitations] {
            let (_, message) = said.iter().find(|(code, _)| code == "instructions_not_decoded").expect(first);
            assert!(message.contains(&format!("{unknown}, the first at {BASE:#x}")), "{message}");
        }
    }
}

#[test]
fn padding_and_data_behind_a_function_do_not_become_part_of_it() {
    let (nop, ret, call) = (0xe1a0_0000u32, 0xe12f_ff1e, 0xeb00_0000);
    // A call that nobody knows never returns, then words that lead to the next function, to the end
    // of the code, or to code only behind more of them than code has in a row.
    let to_the_next = [&[call | 0x3e, !0, !0][..], &[ret]].concat();
    let to_the_end = [&[nop; 63][..], &[ret, call | 0xff_ffbe, !0, !0]].concat();
    let too_many = [&[call | 0x6a][..], &[!0; 100], &[nop, ret]].concat();
    let nop_between = vec![call | 0x3e, !0, nop, ret];
    for (words, at, starts) in [(to_the_next, 0, vec![0, 12]), (nop_between, 0, vec![0, 12]), (to_the_end, 256, vec![0, 256]), (too_many, 0, vec![0])] {
        let mut words = words;
        words.resize(words.len().max(if at == 0 { 110 } else { 0 }), ret);
        let (_, prog) = analyze(Mode::A32, a32(&words), &starts);
        let f = &prog.functions[&(BASE + at)];
        assert_eq!((f.size(), f.blocks.len(), f.blocks[0].term), (4, 1, Term::Unknown), "{starts:?}: {:?}", f.blocks);
        assert_eq!((f.undecoded, f.first_undecoded, f.tail_calls.len()), (1, Some(BASE + at + 4), 0), "{starts:?}");
    }
    // Each way to such words stops where it comes to one: beq to the second; an unknown one twice; nop; then the next function.
    let (_, prog) = analyze(Mode::A32, a32(&[0x0a00_0000, !0, !0, nop, ret]), &[0, 16]);
    assert_eq!(prog.functions[&BASE].stopped_at, [BASE + 4, BASE + 8]);
    // Nothing names the function behind the padding, but it starts like one: push {r4, lr}; pop {r4, pc},
    // and on arm64 stp x29, x30, [sp, #-16]!; ret. `nop`s (two kinds in A32) are padding as well.
    let (a32_starts, a64_starts) = ([0xe92d_4010, 0xe8bd_8010], [0xa9bf_7bfd, 0xd65f_03c0]);
    for (mode, before, starts) in [
        (Mode::A32, &[call | 0x3e, !0][..], a32_starts),
        (Mode::A32, &[call | 0x3e, !0, nop, 0xe320_f000], a32_starts),
        (Mode::A64, &[0x9400_0040, !0], a64_starts),
        (Mode::A64, &[0x9400_0040, !0, 0xd503_201f], a64_starts),
    ] {
        let (_, prog) = analyze(mode, a32(&[before, &starts].concat()), &[0]);
        let next = BASE + 4 * before.len() as u64;
        assert_eq!((prog.functions[&BASE].size(), prog.functions[&next].discovered_by), (4, "prologue"), "{before:x?}");
    }
    // What a function loads from behind its end is data, though these words are instructions too:
    // ldr r0, [pc]; vldr s0, [pc]; ldr x0, #8; ldr r0, [pc, #4]; vldr s0, [pc, #4], each before a call.
    for (mode, mut code, unknown) in [
        (Mode::A32, a32(&[0xe59f_0000, call | 0x3e, 0xe3a0_0001, ret]), 0),
        (Mode::A32, a32(&[0xed9f_0a00, call | 0x3e, 0xe3a0_0001, ret]), 1),
        (Mode::A64, a32(&[0x5800_0040, 0x9400_0040, 0xd280_0020, 0xd65f_03c0]), 0),
        (Mode::T32, t32(&[0x4801, 0xf000, 0xf83e, 0xbf00, 0x2001, 0x4770]), 0),
        (Mode::T32, t32(&[0xed9f, 0x0a01, 0xf000, 0xf83e, 0x2001, 0x4770]), 1),
    ] {
        code.resize(400, 0);
        let (_, prog) = analyze(mode, code, &[0]);
        let f = &prog.functions[&BASE];
        assert_eq!((f.size(), f.undecoded), (8, unknown), "{mode:?}: {:?}", f.blocks);
        assert_eq!(prog.xrefs_to[&(BASE + 8)][0].from, BASE);
    }
    // Padding that looks like `vldr s0, [pc]` loads nothing.
    let (_, prog) = analyze(Mode::A32, a32(&[call | 0x3e, 0xed9f_0a00, ret, ret, ret]), &[0, 8]);
    assert!(!prog.xrefs_from.contains_key(&(BASE + 4)));
    // What the function loads itself stays data when such padding seems to load it, too: ldr r0, [pc, #12]; beq to
    // the mov; beq to the padding; bx lr; mov r1, #1; what is loaded; bx lr; vldr s0, [pc, #-16]; the next function.
    let (_, prog) = analyze(Mode::A32, a32(&[0xe59f_000c, 0x0a00_0001, 0x0a00_0003, ret, 0xe3a0_1001, 0xe3a0_1002, ret, 0xed1f_0a04, ret]), &[0, 32]);
    assert_eq!(prog.functions[&BASE].size(), 20, "{:?}", prog.functions[&BASE].blocks);
    // What only the padding seems to load isn't data: beq to the mov; bl; vldr s0, [pc, #4]; the next function; mov r1, #1; bx lr.
    let (_, prog) = analyze(Mode::A32, a32(&[0x0a00_0002, call | 0x3e, 0xed9f_0a01, ret, 0xe3a0_1001, ret]), &[0, 12]);
    assert_eq!(prog.functions[&BASE].size(), 16, "{:?}", prog.functions[&BASE].blocks);
    // A word next to those of A32's `udf` is none.
    assert_eq!(analyze(Mode::A32, a32(&[0xf7f0_00f0, ret]), &[0]).1.functions[&BASE].undecoded, 1);
    // What compilers put where a program must not go on ends the function, and is known.
    for (mode, code, size) in [(Mode::A32, a32(&[nop, 0xe7ff_defe, !0, ret]), 8), (Mode::T32, t32(&[0x2001, 0xf7f0, 0xa000, 0xffff, 0xffff, 0x4770]), 6)] {
        let (_, prog) = analyze(mode, code, &[0]);
        let f = &prog.functions[&BASE];
        assert_eq!((f.size(), f.blocks[0].term, f.undecoded), (size, Term::Stop, 0), "{:?}", f.blocks);
    }
}

#[test]
fn headers_and_places_between_instructions_are_not_unknown_instructions() {
    // Linkers name the start of an image, whose headers are mapped with its code, and a file can
    // give a wrong size for its stubs: mov w0, #1; ldr x16, [x16]; br x16.
    let code = a32(&[0xfeed_facf, 0x0100_000c, 0x5280_0020, 0xf940_0210, 0xd61f_0200]);
    let mut img = image(Mode::A64, code, &[0, 8, 14]);
    let text = &mut img.bin.sections[0];
    (text.addr, text.size, text.file_offset, text.file_size) = (BASE + 8, 12, Some(8), 12);
    img.bin.segments.push(Segment { name: "text".into(), addr: BASE, size: 20, file_offset: 0, file_size: 20, read: true, write: false, exec: true });
    let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
    assert_eq!([0, 8, 14].map(|at| prog.functions[&(BASE + at)].insn_count), [0, 3, 0]);
    assert_eq!(prog.undecoded_limitation(), None);

    // bl; an unknown one; ret, up to the last address there is.
    let start = u64::MAX - 11;
    let mut bin = Binary::raw(Arch::Aarch64, start, 12, 0);
    bin.entry = Some(start);
    let img = Image::from_binary(Arc::from(a32(&[0x9400_0000, 0x04a1_0000, 0xd65f_03c0])), bin);
    let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
    assert_eq!((prog.functions[&start].insn_count, prog.functions[&start].undecoded), (1, 1));
}

#[test]
fn an_address_is_not_followed_past_an_unknown_instruction() {
    // adrp x16, 0x1000; ldr x16, [x16]; blr x16; ret, and the same with one that may write x16 before the call
    for (between, slot) in [(0xd503_201f, Some(BASE)), (0x04a1_0000, None)] {
        let (img, prog) = analyze(Mode::A64, a32(&[0x9000_0010, 0xf940_0210, between, 0xd63f_0200, 0xd65f_03c0]), &[0]);
        assert_eq!(prog.instructions(&img, &prog.functions[&BASE], true)[3].flow, Flow::IndirectCall { slot });
    }
    // adr x0, main; one that may write x0; a call of `__libc_start_main` through its slot: `main` isn't known.
    for (between, name) in [(0xd503_201f, "main"), (0x04a1_0000, "sub_101c")] {
        let code = [0x1000_00e0, between, 0x9000_0010, 0xf940_2210, 0xd63f_0200, 0xd65f_03c0, 0xd65f_03c0, 0xd65f_03c0];
        let mut code = a32(&code);
        code.resize(0x48, 0);
        let mut img = image(Mode::A64, code, &[0]);
        img.bin.import_slots.push(ImportSlot { addr: BASE + 0x40, name: "__libc_start_main".into(), library: None, kind: "slot" });
        let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
        assert_eq!(prog.functions[&(BASE + 28)].name, name);
    }
}

#[test]
fn an_x86_function_that_stops_at_an_unknown_instruction_says_so() {
    // Two ways to the same bytes, which aren't an instruction in 64-bit code: test edi, edi; je; nop; (bad)
    let (_, prog) = analyze(Mode::X64, vec![0x85, 0xff, 0x74, 0x01, 0x90, 0x06, 0xc3], &[0]);
    let f = &prog.functions[&BASE];
    assert_eq!((f.undecoded, f.first_undecoded, f.insn_count), (1, Some(BASE + 5), 3));
    assert!(prog.undecoded_limitation().is_some());
    let (_, whole) = analyze(Mode::X64, vec![0x85, 0xff, 0x74, 0x01, 0x90, 0xc3], &[0]);
    assert!(whole.undecoded_limitation().is_none() && whole.functions[&BASE].undecoded_limitation().is_none());
}

#[test]
fn a_value_may_come_from_an_instruction_the_decoder_does_not_know() {
    // mov r0, #5; ubfx r0, r0, #5, #6 twice; mov r1, #1; bl; bx lr
    let twice = vec![0xe3a0_0005, 0xe7e5_02d0, 0xe7e5_02d0, 0xe3a0_1001, 0xeb00_0000, 0xe12f_ff1e, 0xe12f_ff1e];
    // mov r0, #5; cmp r1, #0; bgt over (ubfx r0, r0, #5, #6; b) to the same; mov r1, #1; bl; bx lr
    let on_two_paths = vec![0xe3a0_0005, 0xe351_0000, 0xca00_0001, 0xe7e5_02d0, 0xea00_0000, 0xe7e5_02d0, 0xe3a0_1001, 0xeb00_0000, 0xe12f_ff1e, 0xe12f_ff1e];
    for (words, call, last) in [(twice, 16, 8), (on_two_paths, 28, 20)] {
        let (img, prog) = analyze(Mode::A32, a32(&words), &[0, call + 8]);
        let flow = def_use(&img, &prog, &prog.functions[&BASE], 100, 100);
        let at = |id: usize| flow.nodes[id].addr;
        let into_call = |r: &str| flow.edges.iter().filter(|e| at(e.to) == Some(BASE + call) && e.register == r).filter_map(|e| at(e.from)).collect::<Vec<_>>();
        // Only the last unknown one is named, and it's no argument that the function sets.
        assert_eq!([into_call("r0"), into_call("r1"), into_call("r2")], [vec![BASE, BASE + last], vec![BASE + call - 4], vec![BASE + last]]);
        assert_eq!(flow.effects[0].inputs, ["r0", "r1"]);
    }
}

#[test]
fn pseudo_c_moves_nothing_past_an_instruction_it_does_not_know() {
    // mov r0, #5; cmp r1, #0; vcmp.f32 s0, s2; vmrs APSR_nzcv, fpscr; bgt +4; bl; bx lr
    let words = [0xe3a0_0005, 0xe351_0000, 0xeeb4_0a41, 0xeef1_fa10, 0xca00_0001, 0xeb00_0002, 0xe12f_ff1e, 0xe12f_ff1e, 0xe12f_ff1e, 0xe12f_ff1e];
    let (img, prog) = analyze(Mode::A32, a32(&words), &[0, 36]);
    let text = pseudo::lift(&img, &prog, &prog.functions[&BASE], &|_| None).text;
    // The branch follows the floating-point comparison, not the one before it.
    assert!(!text.contains("r1 > 0") && !text.contains("r1 <= 0"), "{text}");

    // mov r0, #5; vmov s0, r0; bl; bx lr: the register is still set when the unknown instruction reads it.
    let (img, prog) = analyze(Mode::A32, a32(&[0xe3a0_0005, 0xee00_0a10, 0xeb00_0000, 0xe12f_ff1e, 0xe12f_ff1e]), &[0, 16]);
    let text = pseudo::lift(&img, &prog, &prog.functions[&BASE], &|_| None).text;
    let set = text.find("r0 = 5;").expect(&text);
    assert!(set < text.find("0xee000a10").expect(&text) && text.contains("f_10(r0)"), "{text}");
}

#[test]
fn what_a_call_returns_is_kept_for_an_instruction_the_decoder_does_not_know() {
    // bl f; vmov s0, r0; mov r0, #0; bx lr, then the same without the `vmov`, and arm64 with `add z0.s, z0.s, z1.s`
    let call = |words: &[u32]| a32(&[words, &[0; 4], &[0xe12f_ff1e]].concat());
    let cases = [
        (Mode::A32, call(&[0xeb00_0006, 0xee00_0a10, 0xe3a0_0000, 0xe12f_ff1e]), 0x20, "r0 = f_20();"),
        (Mode::A32, call(&[0xeb00_0005, 0xe3a0_0000, 0xe12f_ff1e]), 0x1c, "    f_1c();"),
        (Mode::A64, call(&[0x9400_0008, 0x04a1_0000, 0xd280_0000, 0xd65f_03c0]), 0x20, "x0 = f_20();"),
    ];
    for (mode, code, callee, shown) in cases {
        let (img, prog) = analyze(mode, code, &[callee]);
        let text = pseudo::lift(&img, &prog, &prog.functions[&BASE], &|_| None).text;
        assert!(text.contains(shown), "{text}");
    }
}
