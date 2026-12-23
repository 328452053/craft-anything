//! arm64 switches: a jump to an address in the code plus a distance read from a table.

use craft_anything_disasm::{Function, Image, Limits, NoControl, Program};
use craft_anything_formats::{Arch, Binary};
use std::sync::Arc;

const BASE: u64 = 0x1000;
const RET: u32 = 0xd65f_03c0;

/// A program at `BASE`: code and tables, each at its place.
fn analyze(parts: &[(u64, Vec<u8>)], starts: &[u64]) -> Program {
    let mut bytes = vec![0; 0x100];
    for (at, part) in parts {
        let at = (at - BASE) as usize;
        bytes[at..at + part.len()].copy_from_slice(part);
    }
    let mut bin = Binary::raw(Arch::Aarch64, BASE, bytes.len() as u64, 0);
    bin.function_starts = starts.to_vec();
    Program::analyze(&Image::from_binary(Arc::from(bytes), bin), &Limits::default(), &NoControl).unwrap()
}

fn code(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Cases that are only a return, from 0x1040 on.
fn cases(count: usize) -> (u64, Vec<u8>) {
    (0x1040, code(&vec![RET; count]))
}

fn targets(f: &Function) -> Vec<Vec<u64>> {
    f.jump_tables.iter().map(|t| t.targets.clone()).collect()
}

#[test]
fn every_kind_of_table_leads_to_the_cases() {
    let words = |distances: [i32; 4]| distances.iter().flat_map(|d| d.to_le_bytes()).collect::<Vec<u8>>();
    let halves = |distances: [i16; 4]| distances.iter().flat_map(|d| d.to_le_bytes()).collect::<Vec<u8>>();
    let kinds = [
        // cmp x0, #3; csel x16, x0, xzr, ls; adrp x17, 0x1000; add x17, x17, #0x80; ldrsw x16, [x17, x16, lsl #2];
        // adr x17, 0x1014; add x16, x17, x16; br x16
        (
            "signed words, from the instruction itself",
            vec![0xf100_0c1f, 0x9a9f_9010, 0x9000_0011, 0x9102_0231, 0xb8b0_7a30, 0x1000_0011, 0x8b10_0230, 0xd61f_0200],
            words([0x2c, 0x30, 0x34, 0x38]),
        ),
        // cmp w0, #3; b.hi 0x1020; mov w8, w0; adr x9, 0x1080; adr x10, 0x1040; ldrb w11, [x9, x8];
        // add x10, x10, x11, lsl #2; br x10
        (
            "bytes, from a case",
            vec![0x7100_0c1f, 0x5400_00e8, 0x2a00_03e8, 0x1000_03a9, 0x1000_018a, 0x3868_692b, 0x8b0b_094a, 0xd61f_0140, RET],
            vec![0, 1, 2, 3],
        ),
        // sub w10, w0, #7; cmp w10, #4; b.hs 0x101c; adr x9, 0x1080; ldrsb x8, [x9, w10, uxtw];
        // add x8, x9, x8, lsl #2; br x8
        (
            "signed bytes, from the table",
            vec![0x5100_1c0a, 0x7100_115f, 0x5400_00a2, 0x1000_03a9, 0x38aa_4928, 0x8b08_0928, 0xd61f_0100, RET],
            vec![0xf0, 0xf1, 0xf2, 0xf3],
        ),
        // cmp w0, #3; b.hi 0x101c; adr x1, 0x1080; ldrh w0, [x1, w0, uxtw #1]; adr x1, 0x1050;
        // add x0, x1, w0, sxth #2; br x0
        (
            "halves that the sum extends",
            vec![0x7100_0c1f, 0x5400_00c8, 0x1000_03c1, 0x7860_5820, 0x1000_0201, 0x8b20_a820, 0xd61f_0000, RET],
            halves([-4, -3, -2, -1]),
        ),
    ];
    for (kind, words, table) in kinds {
        let p = analyze(&[(BASE, code(&words)), cases(4), (0x1080, table)], &[]);
        let f = &p.functions[&BASE];
        assert_eq!(targets(f), [[0x1040, 0x1044, 0x1048, 0x104c]], "{kind}");
        assert!(f.contains(0x104c) && p.stats.unresolved_indirect_jumps == 0, "{kind}: {f:?}");
        assert_eq!(p.functions.keys().copied().collect::<Vec<_>>(), [BASE], "{kind}: the table or a case became a function");
    }
}

/// How many cases a table of bytes has when `check` comes before `ldrb w8, [x9, x11]`; `None`: not known.
fn cases_after(check: &[u32]) -> Option<usize> {
    // adr x9, 0x1080; adr x10, 0x1040
    let mut words = vec![0x1000_0409, 0x1000_01ea];
    words.extend(check);
    // ldrb w8, [x9, x11]; add x8, x10, x8, lsl #2; br x8; ret
    words.extend([0x386b_6928, 0x8b08_0948, 0xd61f_0100, RET]);
    let p = analyze(&[(BASE, code(&words)), cases(16), (0x1080, (0..16).collect())], &[]);
    let f = &p.functions[&BASE];
    assert_eq!(f.jump_tables.len() + f.unresolved_indirect_jumps as usize, 1, "{f:?}");
    f.jump_tables.first().map(|t| t.targets.len())
}

#[test]
fn the_check_of_the_index_says_how_many_cases_there_are() {
    // The conditional branches lead to the return at the end, but for `b.lo`.
    let checked: [(&str, &[u32], usize); 9] = [
        // cmp w0, #3; b.hi; mov w11, w0; cmp w1, #1; cset w2, eq
        ("copied after the check, and then something else compared", &[0x7100_0c1f, 0x5400_00e8, 0x2a00_03eb, 0x7100_043f, 0x1a9f_17e2], 4),
        // mov w11, w0; cmp w0, #3; b.hi
        ("copied before the check", &[0x2a00_03eb, 0x7100_0c1f, 0x5400_0088], 4),
        // str x8, [sp, #8]; subs x8, x8, #3; b.hi; ldr x11, [sp, #8]
        ("kept in the stack frame", &[0xf900_07e8, 0xf100_0d08, 0x5400_00a8, 0xf940_07eb], 4),
        // and w8, w0, #0xff; cmp w8, #3; b.hi; and x11, x0, #0xff
        ("the same bits taken twice", &[0x1200_1c08, 0x7100_0d1f, 0x5400_00a8, 0x9240_1c0b], 4),
        // cmp w11, #4; b.lo over a return
        ("a branch that is taken", &[0x7100_117f, 0x5400_0043, RET], 4),
        // cmp w19, #3; b.hi; bl 0x107c; adr x9, 0x1080; adr x10, 0x1040; mov w11, w19
        ("kept in a register that a call leaves alone", &[0x7100_0e7f, 0x5400_0108, 0x9400_001b, 0x1000_0369, 0x1000_014a, 0x2a13_03eb], 4),
        // cbz w1 over the next; mov w2, w1; cmp w11, #3; b.hi
        ("another way in, in front of the check", &[0x3400_0041, 0x2a01_03e2, 0x7100_0d7f, 0x5400_0088], 4),
        // cmp w11, #9; b.hi; cmp w11, #3; b.eq
        ("one value left out", &[0x7100_257f, 0x5400_00c8, 0x7100_0d7f, 0x5400_0080], 10),
        // cmp w0, #9; b.hi; and w11, w0, #3
        ("fewer bits taken after the check", &[0x7100_241f, 0x5400_00a8, 0x1200_040b], 4),
    ];
    for (how, check, count) in checked {
        assert_eq!(cases_after(check), Some(count), "{how}");
    }
    let unknown: [(&str, &[u32]); 12] = [
        ("no check", &[]),
        // cmp w0, #3; b.hi
        ("another value", &[0x7100_0c1f, 0x5400_0088]),
        // cmp w11, #3; b.hi; add w11, w11, #1
        ("changed after the check", &[0x7100_0d7f, 0x5400_00a8, 0x1100_056b]),
        // and w8, w11, #0xff; cmp w8, #3; b.hi
        ("only some of its bits", &[0x1200_1d68, 0x7100_0d1f, 0x5400_0088]),
        // cmp w11, #3; b.gt
        ("negative numbers let through", &[0x7100_0d7f, 0x5400_008c]),
        // cmp w11, #3; b.hi to the next instruction
        ("a branch that leads here too", &[0x7100_0d7f, 0x5400_0028]),
        // cmp w11, #3; b.ls over the next two; cmp w11, #7; b.hi
        ("another check on the way that doesn't branch", &[0x7100_0d7f, 0x5400_0069, 0x7100_1d7f, 0x5400_0088]),
        // cmp w11, #3; b.ls over the next three; cmp w11, #7; b.ls over a return
        ("another check on a second branch", &[0x7100_0d7f, 0x5400_0089, 0x7100_1d7f, 0x5400_0049, RET]),
        // mov w11, w0; cbz w1 over the next; mov w11, w2; cmp w0, #3; b.hi
        ("a copy that isn't made on every way", &[0x2a00_03eb, 0x3400_0041, 0x2a02_03eb, 0x7100_0c1f, 0x5400_0088]),
        // cmp w0, #3; b.hi; str w0, [sp, #8]; strb w1, [sp, #8]; ldr w11, [sp, #8]
        ("partly overwritten in the stack frame", &[0x7100_0c1f, 0x5400_00e8, 0xb900_0be0, 0x3900_23e1, 0xb940_0beb]),
        // cmp w0, #3; b.hi; str w0, [sp, #8]; bl 0x107c; adr x9, 0x1080; adr x10, 0x1040; ldr w11, [sp, #8]
        ("in the stack frame during a call", &[0x7100_0c1f, 0x5400_0128, 0xb900_0be0, 0x9400_001a, 0x1000_0349, 0x1000_012a, 0xb940_0beb]),
        // cmp w19, #3; bl 0x107c; b.hi; adr x9, 0x1080; adr x10, 0x1040; mov w11, w19
        ("a branch by what a call left", &[0x7100_0e7f, 0x9400_001c, 0x5400_00e8, 0x1000_0369, 0x1000_014a, 0x2a13_03eb]),
    ];
    for (how, check) in unknown {
        assert_eq!(cases_after(check), None, "{how}");
    }
}

#[test]
fn a_way_around_the_check_or_with_another_table_is_said() {
    const NOP: u32 = 0xd503_201f;
    let check = |how: &str, front: [u32; 6], sum: [u32; 2], first_cases: [u32; 2], unresolved: u32| {
        // From 0x1018 on: b.hi 0x1028; ldrb w8, [x9, x11]; the sum and the jump; ret; b 0x1014
        let switch = [0x5400_0088, 0x386b_6928, sum[0], sum[1], RET, 0x17ff_fffa];
        let parts = [(BASE, code(&front)), (0x1018, code(&switch)), cases(4), (0x1040, code(&first_cases)), (0x1080, (0..8).collect())];
        let p = analyze(&parts, &[]);
        let f = &p.functions[&BASE];
        assert_eq!(targets(f), [[0x1040, 0x1044, 0x1048, 0x104c]], "{how}");
        assert_eq!(f.unresolved_indirect_jumps, unresolved, "{how}");
        assert!(!p.functions.contains_key(&0x1080), "{how}: the table became a function");
    };
    // cmp w11, #3, at 0x1014
    const CMP: u32 = 0x7100_0d7f;
    // adr x9, 0x1080; adr x10, 0x1040
    let usual = [0x1000_0409, 0x1000_01ea, NOP, NOP, NOP, CMP];
    for (how, front, first_cases, unresolved) in [
        // adr x0, 0x1080
        ("a case that takes the address of the table", usual, [0x1000_0200, RET], 0),
        // b 0x1014
        ("a case that leads back to the check", usual, [0x17ff_fff5, RET], 0),
        // b 0x101c
        ("a case that leads back behind the check", usual, [0x17ff_fff7, RET], 1),
        // mov w11, w12; cmp w12, #3
        ("the same with a copy that isn't made again", [0x1000_0409, 0x1000_01ea, NOP, NOP, 0x2a0c_03eb, 0x7100_0d9f], [0x17ff_fff5, RET], 1),
        // adr x9, 0x1084; b 0x1014
        ("a case that leads back with another table", usual, [0x1000_0229, 0x17ff_fff4], 1),
        // cbz w1, 0x1014; adr x9, 0x1084; b 0x1014
        ("one of two tables", [0x1000_0409, 0x1000_01ea, 0x3400_0061, 0x1000_03c9, 0x1400_0001, CMP], [RET, RET], 1),
        // adrp x9, 0x1000; adr x10, 0x1040; cbz w1, 0x1010; adrp x9, 0x2000; add x9, x9, #0x80
        ("a table in one of two pages", [0x9000_0009, 0x1000_01ea, 0x3400_0041, 0xb000_0009, 0x9102_0129, CMP], [RET, RET], 1),
        // cbnz w1, 0x102c; adr x9, 0x1080; adr x10, 0x1040
        ("a way that takes no address", [0x3500_0161, 0x1000_03e9, 0x1000_01ca, NOP, NOP, CMP], [RET, RET], 1),
    ] {
        // add x8, x10, x8, lsl #2; br x8
        check(how, front, [0x8b08_0948, 0xd61f_0100], first_cases, unresolved);
    }
    // add x10, x10, x8, lsl #2; br x10: what the distances count from is gone after that.
    let sum = [0x8b08_094a, 0xd61f_0140];
    check("a sum in place of its address", usual, sum, [RET, RET], 0);
    // b 0x1014
    check("the same with a case that leads back to the check", usual, sum, [0x17ff_fff5, RET], 1);
}

/// `sub w10, w0, #7; cmp w10, #4; b.hs 0x101c; adr x9, 0x1080; ldrsb x8, [x9, w10, uxtw]; add x8, x9, x8, lsl #2; br x8; ret`
fn with_table(table: [u8; 4], starts: &[u64]) -> Program {
    let words = [0x5100_1c0a, 0x7100_115f, 0x5400_00a2, 0x1000_03a9, 0x38aa_4928, 0x8b08_0928, 0xd61f_0100, RET];
    analyze(&[(BASE, code(&words)), cases(12), (0x1080, table.to_vec())], starts)
}

#[test]
fn a_case_after_the_next_function_still_belongs_to_the_switch() {
    // The last case stands behind the function at 0x1048, and the third is a jump to that function.
    let p = with_table([0xf0, 0xf1, 0xf2, 0xf5], &[0x1048]);
    let f = &p.functions[&BASE];
    assert_eq!(targets(f), [[0x1040, 0x1044, 0x1048, 0x1054]]);
    assert!(f.contains(0x1054) && !f.contains(0x1048), "{f:?}");
    assert_eq!(f.tail_calls, [0x1048]);
}

#[test]
fn only_a_sum_of_64_bits_is_an_address() {
    // The code of `with_table`, but with `add w8, w9, w8, lsl #2`.
    let words = [0x5100_1c0a, 0x7100_115f, 0x5400_00a2, 0x1000_03a9, 0x38aa_4928, 0x0b08_0928, 0xd61f_0100, RET];
    let p = analyze(&[(BASE, code(&words)), cases(4), (0x1080, vec![0xf0, 0xf1, 0xf2, 0xf3])], &[]);
    let f = &p.functions[&BASE];
    assert!(f.jump_tables.is_empty() && f.unresolved_indirect_jumps == 1, "{f:?}");
}

#[test]
fn a_table_is_not_used_in_part() {
    let leads_out_of_the_code = with_table([0xf0, 0xf1, 0x70, 0xf3], &[]);
    // cmp w0, #3; b.hi 0x1020; mov w8, w0; adr x9, 0x10fe; adr x10, 0x1040; ldrb w11, [x9, x8];
    // add x10, x10, x11, lsl #2; br x10; ret: the file ends after two of the four entries.
    let words = [0x7100_0c1f, 0x5400_00e8, 0x2a00_03e8, 0x5000_0789, 0x1000_018a, 0x3868_692b, 0x8b0b_094a, 0xd61f_0140, RET];
    let cut_off = analyze(&[(BASE, code(&words)), cases(4), (0x10fe, vec![0, 1])], &[]);
    for p in [leads_out_of_the_code, cut_off] {
        let f = &p.functions[&BASE];
        assert!(f.jump_tables.is_empty() && f.unresolved_indirect_jumps == 1, "{f:?}");
    }
}
