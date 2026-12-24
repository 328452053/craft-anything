//! 32-bit ARM: branch targets, instructions that run only under a condition, and memory operands
//! that move or shift a register.

use craft_anything_disasm::{Cond, Flow, Image, Insn, Kind, Limits, Mode, NoControl, Program, Term, dataflow, decode, pseudo};
use craft_anything_formats::{Arch, Binary, ImportSlot, Symbol, SymbolKind};
use std::sync::Arc;

const BASE: u64 = 0x1000;

fn a32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn t32(halfwords: &[u16]) -> Vec<u8> {
    halfwords.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// `code` at [`BASE`], analysed as one function: what is listed for it, and its pseudo-C.
fn analyze(mode: Mode, code: Vec<u8>) -> (Program, Vec<Insn>, String) {
    let thumb = u64::from(mode == Mode::T32);
    let mut bin = Binary::raw(Arch::Arm, BASE, code.len() as u64, 0);
    bin.entry = Some(BASE | thumb);
    bin.symbols.push(Symbol {
        name: "f".into(),
        demangled: None,
        addr: BASE | thumb,
        size: 0,
        kind: SymbolKind::Function,
        global: true,
        weak: false,
        defined: true,
        dynamic: false,
    });
    let img = Image::from_binary(Arc::from(code), bin);
    let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
    assert_eq!(prog.mode, mode);
    let f = &prog.functions[&BASE];
    let listed = prog.instructions(&img, f, true);
    let text = pseudo::lift(&img, &prog, f, &|_| None).text;
    (prog, listed, text)
}

#[test]
fn a_branch_is_printed_with_the_address_it_goes_to() {
    // Bytes, addresses and targets as clang's assembler and disassembler give them.
    let cases = [
        (Mode::A32, a32(&[0x0aff_ffe7]), 0x10b0, "beq 0x1054"),
        (Mode::A32, a32(&[0xeaff_ffe6]), 0x10b4, "b 0x1054"),
        (Mode::A32, a32(&[0xebff_fffe]), 0x10b8, "bl 0x10b8"),
        (Mode::A32, a32(&[0xfaff_fffe]), 0x10bc, "blx 0x10bc"),
        (Mode::T32, t32(&[0xd001]), 0x1014, "beq 0x101a"),
        (Mode::T32, t32(&[0xe7fe]), 0x1014, "b 0x1014"),
        (Mode::T32, t32(&[0xb111]), 0x1046, "cbz r1, 0x104e"),
        (Mode::T32, t32(&[0xf7ff, 0xbffe]), 0x104a, "b.w 0x104a"),
        (Mode::T32, t32(&[0xf7ff, 0xfffe]), 0x103e, "bl.w 0x103e"),
        (Mode::T32, t32(&[0xf7ff, 0xeffe]), 0x103e, "blx.w 0x103c"),
    ];
    for (mode, code, at, text) in cases {
        assert_eq!(decode(mode, &code, at, true).unwrap().text(), text);
    }
}

#[test]
fn thumb_instructions_after_it_run_under_its_condition() {
    // int early(int a) { if (a < 0) return 0; return a + 1; }
    let (prog, listed, text) = analyze(Mode::T32, t32(&[0x2800, 0xbfb8, 0x2000, 0xbfb8, 0x4770, 0x1c40, 0x4770]));
    let texts: Vec<String> = listed.iter().map(Insn::text).collect();
    assert_eq!(texts, ["cmp r0, 0x0", "it lt", "movlt r0, 0x0", "it lt", "bxlt lr", "adds r0, r0, 0x1", "bx lr"]);
    let f = &prog.functions[&BASE];
    // The conditional return ends a block that goes on to the next.
    let blocks: Vec<_> = f.blocks.iter().map(|b| (b.start - BASE, b.term, b.succs.clone())).collect();
    assert_eq!((f.insn_count, blocks), (7, vec![(0, Term::Return, vec![BASE + 10]), (10, Term::Return, vec![])]));
    // Neither is something that always happens.
    assert!(text.contains("__asm(\"movlt r0, 0x0\")") && text.contains("if (/* Lt */ flags) return r0;") && !text.contains("r0 = 0;"), "{text}");

    // itte gt; addgt r3, r3, #1; addsgt.w r3, r3, #1; suble r3, r3, #1; itt eq; ldreq r0, [r1]; beq.w f; it ne; popne {r4, pc}; bx lr
    let code = [0xbfc6, 0x1c5b, 0xf113, 0x0301, 0x1e5b, 0xbf04, 0x6808, 0xf7ff, 0xbff7, 0xbf18, 0xbd10, 0x4770];
    let (prog, listed, _) = analyze(Mode::T32, t32(&code));
    let names: Vec<&str> = listed.iter().map(|i| i.mnemonic.as_str()).collect();
    assert_eq!(names, ["itte", "addgt", "addsgt.w", "suble", "itt", "ldreq", "beq.w", "it", "popne", "bx"]);
    assert_eq!(
        listed[1..4].iter().map(|i| (i.kind, i.cond.clone(), i.sets_flags)).collect::<Vec<_>>(),
        [(Kind::Add, Some(Cond::Gt), false), (Kind::Add, Some(Cond::Gt), true), (Kind::Sub, Some(Cond::Le), false)]
    );
    assert_eq!((listed[6].flow, listed[8].flow), (Flow::Cond { target: BASE }, Flow::Return));
    assert_eq!(prog.functions[&BASE].size(), 24);
}

#[test]
fn an_instruction_under_a_condition_keeps_what_it_does() {
    // it eq; ldr.w pc, [pc, #8]; it ne; bxne lr; bkpt: a jump whose slot is known, and the only return.
    let (prog, listed, text) = analyze(Mode::T32, t32(&[0xbf08, 0xf8df, 0xf008, 0xbf18, 0x4770, 0xbe00]));
    assert_eq!((listed[1].text().as_str(), listed[1].flow), ("ldreq.w pc, [pc, 0x8]", Flow::IndirectJump { slot: Some(0x100c) }));
    assert!(prog.functions[&BASE].returns && listed.len() == 5, "{listed:?}");
    assert!(text.contains(") goto **(uint32_t*)0x100c;") && text.contains(") return") && text.contains("__halt()"), "{text}");
    // cmp r0, #0; bxeq lr; mov r0, #1; bx lr
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe350_0000, 0x012f_ff1e, 0xe3a0_0001, 0xe12f_ff1e]));
    assert!(text.contains("if (r0 == 0) return r0;") && text.contains("r0 = 1;"), "{text}");
    // cmp r0, #0; movs r1, #1; bxeq lr; mov r0, #2; bx lr
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe350_0000, 0xe3b0_1001, 0x012f_ff1e, 0xe3a0_0002, 0xe12f_ff1e]));
    assert!(text.contains("if (r1 == 0) return r0;"), "{text}");
    // The same with mov r1, #3 before the return: r1 no longer says it.
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe350_0000, 0xe3b0_1001, 0xe3a0_1003, 0x012f_ff1e, 0xe3a0_0002, 0xe12f_ff1e]));
    assert!(text.contains("if (/* Eq */ flags) return r0;"), "{text}");
    // cmp r0, #0; blx r3; bxeq lr; mov r0, #2; bx lr: the flags are those the function called leaves.
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe350_0000, 0xe12f_ff33, 0x012f_ff1e, 0xe3a0_0002, 0xe12f_ff1e]));
    assert!(text.contains("if (/* Eq */ flags) return r0;"), "{text}");
    // cmp r0, #0; strne r0, [r1]; bx lr
    let code = a32(&[0xe350_0000, 0x1581_0000, 0xe12f_ff1e]);
    let mut bin = Binary::raw(Arch::Arm, BASE, code.len() as u64, 0);
    bin.entry = Some(BASE);
    let img = Image::from_binary(Arc::from(code), bin);
    let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
    let effects = dataflow::def_use(&img, &prog, &prog.functions[&BASE], 100, 100).effects;
    assert_eq!(effects.iter().map(|e| (e.kind, e.text.as_str())).collect::<Vec<_>>(), [("store", "strne r0, [r1]")]);
    // mov r0, #7; popeq {r0, pc}; mov r1, r0; bx lr: what goes on still has the 7.
    let code = a32(&[0xe3a0_0007, 0x08bd_8001, 0xe1a0_1000, 0xe12f_ff1e]);
    let mut bin = Binary::raw(Arch::Arm, BASE, code.len() as u64, 0);
    bin.entry = Some(BASE);
    let img = Image::from_binary(Arc::from(code), bin);
    let prog = Program::analyze(&img, &Limits::default(), &NoControl).unwrap();
    let flow = dataflow::def_use(&img, &prog, &prog.functions[&BASE], 100, 100);
    let at = |addr: u64| flow.nodes.iter().find(|n| n.addr == Some(addr)).unwrap().id;
    let sources: Vec<_> = flow.edges.iter().filter(|e| e.to == at(BASE + 8)).map(|e| e.from).collect();
    assert_eq!(sources, [at(BASE)]);
    let text = pseudo::lift(&img, &prog, &prog.functions[&BASE], &|_| None).text;
    assert!(text.contains("if (/* Eq */ flags) __asm(\"popeq {r0, pc}\");"), "{text}");
    // The same without a condition: r0 comes from the stack.
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe3a0_0007, 0xe8bd_8001]));
    assert!(text.contains("__asm(\"pop {r0, pc}\");") && !text.contains("return"), "{text}");
    // ldr pc, [r1], #4 also moves r1.
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe491_f004]));
    assert!(text.contains("__asm(\"ldr pc, [r1], 0x4\");") && !text.contains("goto"), "{text}");
    // it al; movs r0, #1: runs always, and leaves the flags alone all the same.
    let (_, listed, _) = analyze(Mode::T32, t32(&[0xbfe8, 0x2001, 0x4770]));
    assert_eq!((listed[1].text().as_str(), listed[1].sets_flags, &listed[1].cond), ("mov r0, 0x1", false, &None));
}

#[test]
fn a_stub_that_may_go_on_is_not_the_import() {
    // f: bl stub; mov r0, #1; bx lr. stub: ldr pc, [slot of abort]; bx lr, with and without a condition.
    let a = |load| (Mode::A32, a32(&[0xeb00_0001, 0xe3a0_0001, 0xe12f_ff1e, load, 0xe12f_ff1e, 0]), 12);
    let t = |first| (Mode::T32, t32(&[0xf000, 0xf802, 0x2001, 0x4770, first, 0xf8df, 0xf004, 0x4770, 0, 0]), 8);
    for ((mode, code, stub), size) in [(a(0xe59f_f000), 4), (a(0x059f_f000), 12), (t(0xbf00), 4), (t(0xbf08), 8)] {
        let len = code.len() as u64;
        let mut bin = Binary::raw(Arch::Arm, BASE, len, 0);
        bin.entry = Some(BASE | u64::from(mode == Mode::T32));
        let mut plt = bin.sections[0].clone();
        (plt.name, plt.addr, plt.size, plt.file_offset, plt.file_size) = (".plt".into(), BASE + stub, len - stub, Some(stub), len - stub);
        (bin.sections[0].size, bin.sections[0].file_size) = (stub, stub);
        bin.sections.push(plt);
        bin.import_slots.push(ImportSlot { addr: BASE + len - 4, name: "abort".into(), library: None, kind: "slot" });
        let prog = Program::analyze(&Image::from_binary(Arc::from(code), bin), &Limits::default(), &NoControl).unwrap();
        assert_eq!((prog.mode, prog.functions[&BASE].size()), (mode, size));
    }
}

#[test]
fn a_jump_behind_it_and_one_at_the_end_are_harmless() {
    // cbz r1, 1f; it lt; 1: bxlt lr; movs r0, #1; bx lr
    let (prog, listed, _) = analyze(Mode::T32, t32(&[0xb101, 0xbfb8, 0x4770, 0x2001, 0x4770]));
    assert_eq!((prog.functions[&BASE].size(), listed.len(), listed[2].text().as_str()), (10, 5, "bxlt lr"));
    // itt eq, with one of its two instructions and with none of them
    for code in [&[0x2800, 0xbf04, 0x6808][..], &[0x2800, 0xbf04]] {
        assert_eq!(analyze(Mode::T32, t32(code)).1.len(), code.len());
    }
}

#[test]
fn a_memory_operand_names_every_register_it_reads_and_moves() {
    let cases = [
        (Mode::A32, a32(&[0xe792_1100]), "ldr r1, [r2, r0, lsl 2]", "r0 r2", "r1"),
        (Mode::A32, a32(&[0xe712_1000]), "ldr r1, [r2, -r0]", "r0 r2", "r1"),
        (Mode::A32, a32(&[0xe7b2_1120]), "ldr r1, [r2, r0, lsr 2]!", "r0 r2", "r1 r2"),
        (Mode::A32, a32(&[0xe490_1004]), "ldr r1, [r0], 0x4", "r0", "r0 r1"),
        (Mode::A32, a32(&[0xe690_1083]), "ldr r1, [r0],  r3, lsl 1", "r0 r3", "r0 r1"),
        (Mode::A32, a32(&[0xe010_10b3]), "ldrh r1, [r0], -r3", "r0 r3", "r0 r1"),
        (Mode::A32, a32(&[0xe520_1004]), "str r1, [r0, -0x4]!", "r0 r1", "r0"),
        (Mode::A32, a32(&[0xe0c0_20d8]), "ldrd r2, r3, [r0], 0x8", "r0", "r0 r2 r3"),
        (Mode::T32, t32(&[0xf852, 0x1020]), "ldr.w r1, [r2, r0, lsl 2]", "r0 r2", "r1"),
        (Mode::T32, t32(&[0xf850, 0x1b04]), "ldr.w r1, [r0], 0x4", "r0", "r0 r1"),
        (Mode::T32, t32(&[0xf840, 0x1d04]), "str.w r1, [r0, -0x4]!", "r0 r1", "r0"),
    ];
    for (mode, code, text, reads, writes) in cases {
        let mut i = decode(mode, &code, BASE, true).unwrap();
        i.reads.sort();
        i.writes.sort();
        assert_eq!((i.text().as_str(), i.reads.join(" "), i.writes.join(" ")), (text, reads.into(), writes.into()));
    }

    // mov r0, #5; ldr r1, [r2, r0, lsl #2]; bl f; bx lr
    for (mode, code) in
        [(Mode::A32, a32(&[0xe3a0_0005, 0xe792_1100, 0xebff_fffc, 0xe12f_ff1e])), (Mode::T32, t32(&[0x2005, 0xf852, 0x1020, 0xf7ff, 0xfffb, 0x4770]))]
    {
        let (_, _, text) = analyze(mode, code);
        let (set, read) = (text.find("r0 = 5;"), text.find("*(uint32_t*)(r2 + r0 * 4)"));
        assert!(set.is_some() && set < read, "{text}");
    }
    // ldr r1, [r0], #4; bx lr: r0 moves, and the value read isn't what the function returns.
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe490_1004, 0xe12f_ff1e]));
    assert!(text.contains("return r0;"), "{text}");
    // mov r0, #5; add r1, r2, r0, lsl #2; bl f; bx lr
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe3a0_0005, 0xe082_1100, 0xebff_fffc, 0xe12f_ff1e]));
    assert!(text.contains("__asm(\"add r1, r2, r0, lsl 2\")") && text.contains("f(r0, r1)"), "{text}");
    // add.w r0, r1, r2; bx lr: written with a shift by nothing.
    let (_, _, text) = analyze(Mode::T32, t32(&[0xeb01, 0x0002, 0x4770]));
    assert!(text.contains("r0 = r1 + r2;"), "{text}");
    // sub r3, r2, r0, lsr #2 and the like have no rule: shown as they are.
    let (_, _, text) = analyze(Mode::A32, a32(&[0xe3a0_0005, 0xe7b2_1120, 0xe042_3120, 0xe12f_ff1e]));
    assert!(text.contains("__asm(\"ldr r1, [r2, r0, lsr 2]!\")") && text.contains("__asm(\"sub r3, r2, r0, lsr 2\")"), "{text}");
}

#[test]
fn a_branch_does_not_name_a_comparison_that_may_have_been_skipped() {
    // if (a != 0 && b != 0) return 1; return 2;
    for (mode, code) in [
        (Mode::A32, a32(&[0xe350_0000, 0x1351_0000, 0x0a00_0001, 0xe3a0_0001, 0xe12f_ff1e, 0xe3a0_0002, 0xe12f_ff1e])),
        (Mode::T32, t32(&[0x2800, 0xbf18, 0x2900, 0xd001, 0x2001, 0x4770, 0x2002, 0x4770])),
    ] {
        let (_, _, text) = analyze(mode, code);
        assert!(text.contains("after cmpne */ flags") && !text.contains("r1 == 0") && !text.contains("r1 != 0"), "{text}");
    }
    // cmp r0, r1, lsl #2 and cmn r0, #1 compare more than the registers they name; cbz has a comparison of its own.
    let ends = [0xe3a0_0001, 0xe12f_ff1e, 0xe3a0_0002, 0xe12f_ff1e];
    for (compare, name) in [(0xe150_0101, "cmp"), (0xe370_0001, "cmn")] {
        let (_, _, text) = analyze(Mode::A32, a32(&[&[compare, 0x0a00_0001][..], &ends].concat()));
        assert!(text.contains(&format!("after {name} */ flags")), "{text}");
    }
    // One that sets the flags stands between: movs r1, #1; muls r1, r2, r3; msr apsr_nzcvq, r0; adds r1, r1, r2; bl f.
    for (setter, branch, says) in [
        (0xe3b0_1001, 0x0a00_0001, "(r1 == 0)"),
        (0xe011_0392, 0x2a00_0001, "/* AboveEq after muls */"),
        (0xe011_0392, 0x5a00_0001, "(r1 >= 0)"),
        (0xe128_f000, 0x0a00_0001, "/* Eq after msr */"),
        (0xe091_1002, 0x2a00_0001, "/* AboveEq after adds */"),
        (0xebff_fffd, 0x9a00_0001, "/* BelowEq */ flags"),
    ] {
        let (_, _, text) = analyze(Mode::A32, a32(&[&[0xe350_0000, setter, branch][..], &ends].concat()));
        let says_not = says.replace("==", "!=").replace(">=", "<");
        assert!((text.contains(says) || text.contains(&says_not)) && !text.contains("r0 == 0") && !text.contains("r0 != 0"), "{text}");
    }
    let (_, _, text) = analyze(Mode::T32, t32(&[0x2903, 0xb108, 0x2001, 0x4770, 0x2002, 0x4770]));
    assert!(text.contains("r0 == 0") || text.contains("r0 != 0"), "{text}");
}
