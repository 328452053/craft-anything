//! Pseudo-C keeps every operand of an A64 instruction: the term of a multiply-add, the step of a
//! base register, and the page of an address.

use craft_anything_disasm::{Image, Limits, NoControl, Program, SlotInfo, pseudo};
use craft_anything_formats::Arch;

/// The pseudo-C of `words` at 0x1000, without indentation. `table` is the name of 0x2010.
fn lift(words: &[u32]) -> String {
    lift_with(words, |_| ())
}

fn lift_with(words: &[u32], change: impl Fn(&mut Program)) -> String {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let image = Image::raw(bytes.into(), Arch::Aarch64, 0x1000);
    let mut program = Program::analyze(&image, &Limits { scan_prologues: false, ..Limits::default() }, &NoControl).unwrap();
    change(&mut program);
    let p = pseudo::lift(&image, &program, program.functions.get(&0x1000).unwrap(), &|a| (a == 0x2010).then(|| "table".to_string()));
    p.text.lines().map(|l| format!("{}\n", l.trim())).collect()
}

const RET: u32 = 0xd65f_03c0;

#[test]
fn a_multiply_keeps_the_term_it_is_added_to_or_taken_from() {
    for (word, want) in [
        (0x1b00_0820, "w0 = w1 * w0 + w2;"), // madd w0, w1, w0, w2
        (0x1b01_8100, "w0 = w0 - w8 * w1;"), // msub w0, w8, w1, w0
        (0x1b01_fc00, "w0 = -(w0 * w1);"),   // mneg w0, w0, w1
        (0x9b02_7c20, "x0 = x1 * x2;"),      // mul x0, x1, x2
    ] {
        let text = lift(&[word, RET]);
        assert!(text.contains(&format!("{{\n{want}\nreturn")), "{want}\n{text}");
    }
}

#[test]
fn an_access_that_moves_its_base_says_so_after_the_access() {
    for (word, want) in [
        (0xb800_4402, "*(void*)(x0) = w2;\nx0 += 4;"),                                     // str w2, [x0], #4
        (0xb800_4c02, "*(void*)(x0 + 4) = w2;\nx0 += 4;"),                                 // str w2, [x0, #4]!
        (0x3840_1408, "w8 = *(uint8_t*)(x0);\nx0 += 1;"),                                  // ldrb w8, [x0], #1
        (0xa8c1_0c02, "x2 = *(void*)(x0)[0]; x3 = *(void*)(x0)[1];\nx0 += 16;"),           // ldp x2, x3, [x0], #16
        (0xa9ff_0c02, "x2 = *(void*)(x0 - 16)[0]; x3 = *(void*)(x0 - 16)[1];\nx0 -= 16;"), // ldp x2, x3, [x0, #-16]!
        (0xf940_0400, "x0 = *(void*)(x0 + 8);"),                                           // ldr x0, [x0, #8]: a load into its base
        (0xa940_0400, "x1 = *(void*)(x0)[1]; x0 = *(void*)(x0)[0];"),                      // ldp x0, x1, [x0]: both through the old base
    ] {
        let text = lift(&[word, RET]);
        assert!(text.contains(&format!("{{\n{want}\nreturn")), "{want}\n{text}");
    }
    // What a load leaves in a base that it also moves isn't defined, so no statement claims it:
    // ldp x0, x1, [x0], #16; ldp x1, x0, [x0], #16; ldr x0, [x0], #8
    for word in [0xa8c1_0400, 0xa8c1_0001, 0xf840_8400] {
        let text = lift(&[word, RET]);
        assert!(text.contains("{\n__asm(\"ld") && !text.contains("+="), "{text}");
    }
    // stp x29, x30, [sp, #-16]!; str x19, [sp, #-16]!; ldr x19, [sp], #16; ldp x29, x30, [sp], #16
    let frame = lift(&[0xa9bf_7bfd, 0xf81f_0ff3, 0xf841_07f3, 0xa8c1_7bfd, RET]);
    assert!(!frame.contains("sp"), "{frame}");
}

/// `do *p++ = v; while (p != end);` never ended.
#[test]
fn a_loop_over_a_pointer_moves_it_and_returns_nothing() {
    // str w2, [x0], #4; cmp x0, x1; b.ne 0x1000; ret
    let text = lift(&[0xb800_4402, 0xeb01_001f, 0x54ff_ffc1, RET]);
    assert!(text.contains("x0 += 4;\nif (x0 == x1) break;"), "{text}");
    assert!(text.starts_with("void ") && !text.contains("return w2;"), "{text}");
}

/// 0x2010 holds the address of the imported `puts`.
fn puts_slot(p: &mut Program) {
    p.import_slots.insert(0x2010, SlotInfo { name: "puts".into(), library: None, kind: "slot" });
}

/// A load from an import slot is only shown through what uses it, but its pointer still moves.
#[test]
fn a_load_from_an_import_slot_that_moves_its_base_is_shown() {
    // adrp x1, 0x2000; add x1, x1, #16; ldr x0, [x1], #8; ldr x2, [x1]; ret
    let text = lift_with(&[0xb000_0001, 0x9100_4021, 0xf840_8420, 0xf940_0022, RET], puts_slot);
    assert!(text.contains("\nx0 = ") && text.contains(";\nx1 += 8;\nx2 = "), "{text}");
}

/// Folded into the call, the load would read through the moved pointer.
#[test]
fn an_argument_loaded_through_a_moving_pointer_is_read_before_it_moves() {
    // ldr x0, [x19], #8; bl 0x100c; ret; ret
    let text = lift(&[0xf840_8660, 0x9400_0002, RET, RET]);
    assert!(text.contains("x0 = *(void*)(x19);\nx19 += 8;\nsub_100c(x0);"), "{text}");
}

#[test]
fn a_page_and_the_offset_added_to_it_read_as_the_address() {
    // adrp x8, 0x2000; add x8, x8, #16; add x0, x8, #8; ret
    let text = lift(&[0xb000_0008, 0x9100_4108, 0x9100_2100, RET]);
    assert!(text.contains("{\nx8 = &table;\nx0 = x8 + 8;\nreturn"), "{text}");
    // adrp x8, 0x2000; ldr w0, [x8, #16]; ret: the load names the address, so the page is no news.
    let text = lift(&[0xb000_0008, 0xb940_1100, RET]);
    assert!(text.contains("{\nw0 = table;\nreturn"), "{text}");
}

/// The page itself is used by a statement that names its register, or by another block.
#[test]
fn a_page_that_nothing_completes_is_shown() {
    // adrp x8, 0x2000; ldr w0, [x8, x1]; ret
    let text = lift(&[0xb000_0008, 0xb861_6900, RET]);
    assert!(text.contains("x8 = 0x2000"), "{text}");
    // adrp x8, 0x2000; cbz x1, 0x100c; ldr w9, [x8, #16]; add x0, x8, #32; ret
    let text = lift(&[0xb000_0008, 0xb400_0041, 0xb940_1109, 0x9100_8100, RET]);
    assert!(text.contains("x8 = 0x2000") && text.contains("x0 = x8 + 0x20;"), "{text}");
    for (words, want) in [
        (&[0xb000_0000, RET][..], "return x0;"),                               // adrp x0, 0x2000; ret
        (&[0xb000_0000, 0xb400_0041, 0x5280_0029, RET], "return x0;"),         // adrp x0, 0x2000; cbz x1, 0x100c; mov w9, #1; ret
        (&[0xb000_0000, 0x9100_4001, 0x9400_0002, RET, RET], "(x0, &table);"), // adrp x0, 0x2000; add x1, x0, #16; bl 0x1010; ret; ret
        (&[0xb000_0008, 0xf900_0908, RET], "table = x8;"),                     // adrp x8, 0x2000; str x8, [x8, #16]; ret
        (&[0xb000_0008, 0xc85f_7d00, RET], "ldxr x0, [x8]"),                   // adrp x8, 0x2000; ldxr x0, [x8]; ret
    ] {
        let text = lift(words);
        assert!(text.contains(" = 0x2000") && text.contains(want), "{want}\n{text}");
    }
    // adrp x0, 0x2000; cbz x1, 0x100c; br x2; adrp x16, 0x2000; ldr x16, [x16, #16]; br x16
    let text = lift_with(&[0xb000_0000, 0xb400_0041, 0xd61f_0040, 0xb000_0010, 0xf940_0a10, 0xd61f_0200], puts_slot);
    assert!(text.contains("x0 = 0x2000") && text.contains("return puts(x0"), "{text}");
}
