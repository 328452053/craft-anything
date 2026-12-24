//! Pseudo-C of A64 code with floating-point and SIMD registers: right, or shown as `__asm`. An
//! operand the decoder has no form for used to read as the number 0.

use craft_anything_disasm::{Image, Limits, Mode, NoControl, Program, decode, pseudo};
use craft_anything_formats::Arch;

fn lift(arch: Arch, words: &[u32]) -> pseudo::Pseudo {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let image = Image::raw(bytes.into(), arch, 0x1000);
    let program = Program::analyze(&image, &Limits { scan_prologues: false, ..Limits::default() }, &NoControl).unwrap();
    pseudo::lift(&image, &program, program.functions.get(&0x1000).unwrap(), &|_| None)
}

/// The statement or statements of one instruction in a function that then returns.
fn line(arch: Arch, word: u32) -> String {
    let ret = if arch == Arch::Aarch64 { 0xd65f_03c0 } else { 0xe12f_ff1e };
    let p = lift(arch, &[word, ret]);
    let shown = p.text.lines().nth(2).unwrap_or_default().trim().to_string();
    assert_eq!(p.asm_fallbacks, usize::from(shown.starts_with("__asm(")), "{}", p.text);
    shown
}

#[test]
fn moves_and_arithmetic_name_the_register_and_the_width_in_memory() {
    for (word, want) in [
        (0xfd00_0000, "*(double*)(x0) = d0;"),                                        // str d0, [x0]
        (0xbd00_0401, "*(float*)(x0 + 4) = s1;"),                                     // str s1, [x0, #4]
        (0x7d40_0402, "h2 = *(_Float16*)(x0 + 2);"),                                  // ldr h2, [x0, #2]
        (0x3d40_0003, "b3 = *(uint8_t*)(x0);"),                                       // ldr b3, [x0]
        (0x3dc0_0404, "q4 = *(uint128_t*)(x0 + 16);"),                                // ldr q4, [x0, #16]
        (0x3d80_07e4, "stack_10 = q4;"),                                              // str q4, [sp, #16]
        (0x5c00_0800, "d0 = *(double*)0x1100;"),                                      // ldr d0, 0x1100
        (0x6d41_1825, "d5 = ((double*)(x1 + 16))[0]; d6 = ((double*)(x1 + 16))[1];"), // ldp d5, d6, [x1, #16]
        (0x1e60_4020, "d0 = d1;"),                                                    // fmov d0, d1
        (0x1e60_1000, "d0 = 2;"),                                                     // fmov d0, #2.0
        (0x1e62_2820, "d0 = d1 + d2;"),                                               // fadd d0, d1, d2
        (0x1e21_3800, "s0 -= s1;"),                                                   // fsub s0, s0, s1
        (0x1e61_0800, "d0 *= d1;"),                                                   // fmul d0, d0, d1
    ] {
        assert_eq!(line(Arch::Aarch64, word), want, "{word:#x}");
    }
}

/// Conversions, moves of bits between the two kinds of register, vectors and their elements, pair
/// stores and a shifted A32 register have no rule. A move to itself clears the rest of the register.
#[test]
fn what_has_no_c_form_is_shown_as_the_instruction() {
    for (word, name) in [
        (0x1e6c_1000, "fmov"),  // fmov d0, #0.5
        (0x1e60_4000, "fmov"),  // fmov d0, d0
        (0x9e66_0000, "fmov"),  // fmov x0, d0
        (0x9e67_0000, "fmov"),  // fmov d0, x0
        (0x1e62_0000, "scvtf"), // scvtf d0, w0
        (0x5ee2_8420, "add"),   // add d0, d1, d2 (integers)
        (0x4ea2_8420, "add"),   // add v0.4s, v1.4s, v2.4s
        (0x4e62_d420, "fadd"),  // fadd v0.2d, v1.2d, v2.2d
        (0x4c00_7800, "st1"),   // st1 {v0.4s}, [x0]
        (0x0d00_9000, "st1"),   // st1 {v0.s}[1], [x0]
        (0x2d00_1825, "stp"),   // stp s5, s6, [x1]
    ] {
        let shown = line(Arch::Aarch64, word);
        assert!(shown.starts_with(&format!("__asm(\"{name}")), "{word:#x}: {shown}");
    }
    assert_eq!(line(Arch::Aarch64, 0xd503_201f), "return;"); // nop
    // mov w0, #5; nop; bl 0x1010; ret; ret
    let p = lift(Arch::Aarch64, &[0x5280_00a0, 0xd503_201f, 0x9400_0002, 0xd65f_03c0, 0xd65f_03c0]);
    assert!(p.text.contains("sub_1010(5);"), "{}", p.text);
    let shown = line(Arch::Arm, 0xe081_0102); // add r0, r1, r2, lsl #2
    assert!(shown.starts_with("__asm(\"add"), "{shown}");
    // mov r0, #5; add r1, r2, r0, lsl #2; bl 0x1010; bx lr; bx lr: the shifted register is still set.
    let p = lift(Arch::Arm, &[0xe3a0_0005, 0xe082_1100, 0xeb00_0000, 0xe12f_ff1e, 0xe12f_ff1e]);
    assert!(p.text.contains("r0 = 5;") && p.text.contains("sub_1010(r0"), "{}", p.text);
}

/// A comparison with a NaN is neither less, equal nor greater, so what the branch does not take
/// is not always the opposite operator.
#[test]
fn a_branch_after_a_floating_point_compare_treats_nan_as_the_processor_does() {
    let shown = |compare: u32, cond: u32, both_arms: bool| {
        // <compare>; b.<cond>; mov w0, #1; [ret; mov w0, #2;] ret
        let mut words = vec![compare, 0x5400_0040 | cond | u32::from(both_arms) << 5, 0x5280_0020];
        if both_arms {
            words.extend([0xd65f_03c0, 0x5280_0040]);
        }
        words.push(0xd65f_03c0);
        let p = lift(Arch::Aarch64, &words);
        p.text.lines().find_map(|l| l.trim().strip_prefix("if (")?.strip_suffix(") {")).unwrap_or_default().to_string()
    };
    let (ordered, zero, chained) = (0x1e61_2000, 0x1e60_2008, 0x1e61_0400); // fcmp d0, d1; fcmp d0, #0.0; fccmp d0, d1, #0, eq
    for (cond, taken, skipped) in [
        (0x0, "d0 == d1", "d0 != d1"),
        (0x3, "d0 < d1", "!(d0 < d1)"),
        (0x5, "!(d0 < d1)", "d0 < d1"),
        (0x6, "isunordered(d0, d1)", "!(isunordered(d0, d1))"),
        (0x7, "!(isunordered(d0, d1))", "isunordered(d0, d1)"),
        (0x8, "!(d0 <= d1)", "d0 <= d1"),
        (0xa, "d0 >= d1", "!(d0 >= d1)"),
        (0xb, "!(d0 >= d1)", "d0 >= d1"),
        (0xc, "d0 > d1", "!(d0 > d1)"),
        (0xd, "!(d0 > d1)", "d0 > d1"),
    ] {
        assert_eq!(shown(ordered, cond, true), taken, "condition {cond:#x}");
        assert_eq!(shown(ordered, cond, false), skipped, "condition {cond:#x}");
    }
    assert_eq!(shown(zero, 0xc, true), "d0 > 0");
    // What `fccmp` compares depends on the flags before it: no comparison of its operands says that.
    let after = shown(chained, 0xc, true);
    assert!(after.ends_with("flags") && !after.contains("d0"), "{after}");
}

/// `cmp x0, x1; mov x0, x1; b.eq` read `x0 = x1; if (x0 == x1)`, which is always true.
#[test]
fn a_comparison_is_only_named_while_its_registers_hold() {
    let (fcmp, cmp) = (0x1e61_2000, 0xeb01_001f); // fcmp d0, d1; cmp x0, x1
    for (words, holds) in [
        ([fcmp, 0x1e60_4020], false),        // fmov d0, d1
        ([fcmp, 0x1e20_4020], false),        // fmov s0, s1: the low half of d0
        ([fcmp, 0x6d40_0402], false),        // ldp d2, d1, [x0]
        ([fcmp, 0x6c40_0402], false),        // ldnp d2, d1, [x0]
        ([fcmp, 0xd63f_0100], false),        // blr x8: what it calls may compare
        ([fcmp, 0x4e62_d420], false),        // fadd v0.2d, v1.2d, v2.2d
        ([fcmp, 0x1e60_4002], true),         // fmov d2, d0
        ([fcmp, 0xfd00_0000], true),         // str d0, [x0]
        ([cmp, 0xaa01_03e0], false),         // mov x0, x1
        ([cmp, 0x2a02_03e1], false),         // mov w1, w2: the low half of x1
        ([0xf100_43ff, 0xd100_43ff], false), // cmp sp, #16; sub sp, sp, #16
        ([cmp, 0xaa01_03e2], true),          // mov x2, x1
        ([0xf100_0420, 0xd280_0001], true),  // subs x0, x1, #1; mov x1, #0: x0 is still the result
    ] {
        // <words>; b.eq 0x1010; mov w0, #1; ret
        let p = lift(Arch::Aarch64, &[words[0], words[1], 0x5400_0040, 0x5280_0020, 0xd65f_03c0]);
        let shown = p.text.lines().find(|l| l.contains("if (")).unwrap_or_default();
        assert_eq!((shown.contains("flags"), shown.contains("0 != ")), (!holds, holds), "{words:x?}\n{}", p.text);
    }
}

/// Only a first operand is a result: `scvtf d0, w0` and `msr tpidr_el0, x0` read the general register.
#[test]
fn a_general_register_after_another_operand_is_read() {
    for word in [0x1e62_0000u32, 0x4e04_0c00, 0xd51b_d040] {
        // scvtf d0, w0; dup v0.4s, w0; msr tpidr_el0, x0
        let i = decode(Mode::A64, &word.to_le_bytes(), 0x1000, true).unwrap();
        assert_eq!((i.reads, i.writes), (vec!["x0".to_string()], vec![]), "{word:#x}");
    }
    // ldr d1, [x0], #8; ret: x0 moves, but nothing is returned in it.
    let p = lift(Arch::Aarch64, &[0xfc40_8401, 0xd65f_03c0]);
    assert!(p.signature.starts_with("void ") && !p.text.contains("return d1"), "{}", p.text);
    // mov w0, #5; ldr d0, [x19]; bl 0x1014; ret: the value in d0 is no integer argument.
    let p = lift(Arch::Aarch64, &[0x5280_00a0, 0xfd40_0260, 0x9400_0003, 0xd65f_03c0, 0xd65f_03c0, 0xd65f_03c0]);
    assert!(p.text.contains("sub_1014(5);"), "{}", p.text);
}
