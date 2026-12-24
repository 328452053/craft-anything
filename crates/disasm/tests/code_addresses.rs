//! Which addresses in the code are functions: a plain number, a switch's table or one of its cases
//! isn't, and a function whose address is taken is.

use craft_anything_disasm::{Image, Limits, NoControl, Program};
use craft_anything_formats::{Arch, Binary, Format, Relocation};
use std::sync::Arc;

const START: u64 = 0x1000;

/// Code at `START`, which is also its entry point, in an image of this format and kind.
fn image(arch: Arch, format: Format, kind: &'static str, moved: bool, code: &[u8]) -> Image {
    let mut bin = Binary::raw(arch, START, code.len() as u64, 0);
    (bin.format, bin.kind, bin.mitigations.pie) = (format, kind, Some(moved));
    Image::from_binary(Arc::from(code), bin)
}

fn analyze(image: &Image) -> Program {
    Program::analyze(image, &Limits::default(), &NoControl).unwrap()
}

/// Where the functions are, counted from the start of the code.
fn found(program: &Program) -> Vec<u64> {
    program.functions.keys().map(|a| a - START).collect()
}

fn words(code: &[u32]) -> Vec<u8> {
    code.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn a_number_is_an_address_only_where_the_image_can_hold_one() {
    // mov edi, 0x1010; ret, and the same bytes at 0x10: a function, or just more code.
    let mut code = vec![0xcc; 0x20];
    let body = [0xbf, 0x10, 0x10, 0, 0, 0xc3];
    code[..6].copy_from_slice(&body);
    code[0x10..0x16].copy_from_slice(&body);
    for (arch, format, kind, moved, address) in [
        (Arch::X86_64, Format::Elf, "executable", false, true),
        (Arch::X86_64, Format::Elf, "executable", true, false),
        (Arch::X86_64, Format::Elf, "shared-library", false, false),
        (Arch::X86_64, Format::MachO, "shared-library", false, false),
        (Arch::X86_64, Format::Elf, "core", false, true),
        // 32-bit Windows code holds addresses as numbers, also in a program that can be moved.
        (Arch::X86, Format::Pe, "executable", true, true),
    ] {
        let program = analyze(&image(arch, format, kind, moved, &code));
        assert_eq!(program.functions.contains_key(&0x1010), address, "{format:?} {kind} moved: {moved}");
        assert_eq!(program.xrefs_to.contains_key(&0x1010), address, "{format:?} {kind} moved: {moved}");
    }
    // The loader adjusts the number when the image is moved, so it is an address.
    let mut adjusted = image(Arch::X86, Format::Elf, "shared-library", false, &code);
    let field = |addr| Relocation { addr, kind: "R_386_RELATIVE".into(), symbol: None, addend: 0 };
    adjusted.bin.relocations = vec![field(0x1001)];
    adjusted.bin.relocation_count = 1;
    assert!(analyze(&adjusted).functions.contains_key(&0x1010));
    adjusted.bin.relocations = vec![field(0x1006)];
    assert!(!analyze(&adjusted).functions.contains_key(&0x1010));
    // mov dword ptr [0x16], 0x1010: the relocation is the memory operand's, or the number's.
    code[..11].copy_from_slice(&[0xc7, 0x05, 0x16, 0, 0, 0, 0x10, 0x10, 0, 0, 0xc3]);
    for (at, address) in [(0x1002, false), (0x1006, true)] {
        let mut adjusted = image(Arch::X86, Format::Elf, "shared-library", false, &code);
        (adjusted.bin.relocations, adjusted.bin.relocation_count) = (vec![field(at)], 1);
        assert_eq!(analyze(&adjusted).functions.contains_key(&0x1010), address, "relocation at {at:#x}");
    }
}

#[test]
fn a_number_equal_to_the_address_beside_it_leaves_the_address() {
    // cmp dword ptr [rip + 0x16], 0x1020; ret. The memory operand is 0x1020, or 0x1021 with one more.
    for (distance, referred) in [(0x16, true), (0x17, false)] {
        let mut code = vec![0xcc; 0x30];
        code[..11].copy_from_slice(&[0x81, 0x3d, distance, 0, 0, 0, 0x20, 0x10, 0, 0, 0xc3]);
        let program = analyze(&image(Arch::X86_64, Format::Elf, "shared-library", false, &code));
        assert_eq!(program.xrefs_to.contains_key(&0x1020), referred, "{distance:#x}");
        assert!(program.xrefs_to.contains_key(&(START + 10 + u64::from(distance))));
    }
}

#[test]
fn a_switch_case_belongs_to_its_function() {
    // The distances are read from outside the code: adr x10, 0x10; ldrb w11, [x9, x8];
    // add x10, x10, x11, lsl #2; br x10. The first case, at 0x10: bl 0x20; ret. At 0x20: ret.
    let arm = words(&[0x1000_008a, 0x3868_692b, 0x8b0b_094a, 0xd61f_0140, 0x9400_0004, 0xd65f_03c0, 0, 0, 0xd65f_03c0]);
    // lea rcx, [rip + 0x9]; lea rax, [rcx + rax*4]; jmp rax. At 0x10: call 0x20; ret. At 0x20: ret.
    let mut x86 = vec![0xcc; 0x21];
    x86[..13].copy_from_slice(&[0x48, 0x8d, 0x0d, 0x09, 0, 0, 0, 0x48, 0x8d, 0x04, 0x81, 0xff, 0xe0]);
    x86[0x10..0x16].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]);
    x86[0x20] = 0xc3;
    for (arch, code) in [(Arch::Aarch64, arm), (Arch::X86_64, x86)] {
        let program = analyze(&image(arch, Format::Elf, "shared-library", false, &code));
        assert_eq!(found(&program), [0, 0x20], "{arch:?}");
        assert_eq!(program.function_containing(START + 0x10).map(|f| f.entry), Some(START), "{arch:?}");
    }
    // jmp 0x40. At 0x40: lea rcx, [rip - 0x27]; lea rax, [rcx + rax*4]; jmp rax. It counts from another function, the
    // `ret` at 0x20, which keeps its code.
    let mut code = vec![0xcc; 0x40];
    code[..2].copy_from_slice(&[0xeb, 0x3e]);
    code[0x20] = 0xc3;
    code.extend([0x48, 0x8d, 0x0d, 0xd9, 0xff, 0xff, 0xff, 0x48, 0x8d, 0x04, 0x81, 0xff, 0xe0]);
    let mut image = image(Arch::X86_64, Format::Elf, "shared-library", false, &code);
    image.bin.function_starts = vec![START, START + 0x20];
    let program = analyze(&image);
    let owner = |at: u64| program.function_containing(START + at).map(|f| f.entry - START);
    assert_eq!((owner(0x20), owner(0x40), program.functions[&START].contains(START + 0x20)), (Some(0x20), Some(0), false));
}

#[test]
fn a_number_or_an_index_is_no_switch_case() {
    // mov eax, 0x1010, then jmp [rcx + rax*8] or add rax, rcx; jmp rax. At 0x10: ret.
    let (index, sum): (&[u8], &[u8]) = (&[0xff, 0x24, 0xc1], &[0x48, 0x01, 0xc8, 0xff, 0xe0]);
    for (kind, jump, functions) in [("shared-library", index, &[0u64][..]), ("shared-library", sum, &[0]), ("executable", index, &[0, 0x10])] {
        let mut code = vec![0xcc; 0x11];
        code[..5].copy_from_slice(&[0xb8, 0x10, 0x10, 0, 0]);
        code[5..5 + jump.len()].copy_from_slice(jump);
        code[0x10] = 0xc3;
        let program = analyze(&image(Arch::X86_64, Format::Elf, kind, false, &code));
        assert_eq!(found(&program), functions, "{kind} {jump:x?}");
        assert!(!program.functions[&START].contains(START + 0x10), "{kind} {jump:x?}");
    }
}

#[test]
fn a_switch_table_is_not_code() {
    // adr x9, 0x10; ldrsw x8, [x9, x0, lsl #2]; add x8, x8, x9; br x8. The table at 0x10 holds `ret`.
    let arm = words(&[0x1000_0089, 0xb8a0_7928, 0x8b09_0108, 0xd61f_0100, 0xd65f_03c0]);
    // lea rcx, [rip + 0x9]; jmp [rcx + rax*8]; the table at 0x10.
    let x86 = [0x48, 0x8d, 0x0d, 0x09, 0, 0, 0, 0xff, 0x24, 0xc1, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xc3];
    // lea rcx, [rip + 0x9]; movzx eax, byte ptr [rcx + rax]; jmp [rdx + rax*8]: a table of numbers of cases.
    let numbers = [0x48, 0x8d, 0x0d, 0x09, 0, 0, 0, 0x0f, 0xb6, 0x04, 0x01, 0xff, 0x24, 0xc2, 0xcc, 0xcc, 0xc3];
    for (arch, code) in [(Arch::Aarch64, arm.as_slice()), (Arch::X86_64, &x86), (Arch::X86_64, &numbers)] {
        let program = analyze(&image(arch, Format::Elf, "shared-library", false, code));
        assert_eq!(found(&program), [0], "{arch:?}");
        assert!(program.function_containing(START + 0x10).is_none(), "{arch:?}");
    }
}

#[test]
fn a_function_whose_address_is_taken_is_found() {
    // adr x0, 0x10; adr x1, 0x14; br x1. Two functions of one instruction.
    let arm = words(&[0x1000_0080, 0x1000_0081, 0xd61f_0020, 0, 0xd65f_03c0, 0xd65f_03c0]);
    // lea rdi, [rip + 0x9]; lea rax, [rip + 0x6]; jmp rax. The same two.
    let x86 = [0x48, 0x8d, 0x3d, 0x09, 0, 0, 0, 0x48, 0x8d, 0x05, 0x06, 0, 0, 0, 0xff, 0xe0, 0xc3, 0xcc, 0xcc, 0xcc, 0xc3];
    for (arch, code) in [(Arch::Aarch64, arm.as_slice()), (Arch::X86_64, &x86)] {
        assert_eq!(found(&analyze(&image(arch, Format::Elf, "shared-library", false, code))), [0, 0x10, 0x14], "{arch:?}");
    }
}

#[test]
fn an_address_passed_to_a_call_is_a_function_though_a_jump_uses_what_the_call_returns() {
    // adr x0, 0x18; bl 0x1c; add x8, x0, x19, lsl #2; br x8. At 0x18 and 0x1c: ret.
    let arm = |register: u32| words(&[0x1000_00c0 | register, 0x9400_0006, 0x8b13_0808 | register << 5, 0xd61f_0100, 0, 0, 0xd65f_03c0, 0xd65f_03c0]);
    for (code, functions) in [
        (arm(0), &[0u64, 0x18, 0x1c][..]),
        // x9 still holds the address the jump counts from: no call returns anything in it.
        (arm(9), &[0, 0x1c]),
    ] {
        let program = analyze(&image(Arch::Aarch64, Format::Elf, "shared-library", false, &code));
        assert_eq!(found(&program), functions);
    }
}

#[test]
fn an_address_the_files_own_list_leaves_out_is_no_function() {
    // adr x0, 0x10; adr x1, 0x18; ret. At 0x10: paciasp; ret. At 0x18: ret. At 0x20: paciasp; ret.
    let code = words(&[0x1000_0080, 0x1000_00a1, 0xd65f_03c0, 0, 0xd503_233f, 0xd65f_03c0, 0xd65f_03c0, 0, 0xd503_233f, 0xd65f_03c0]);
    let mut image = image(Arch::Aarch64, Format::MachO, "executable", true, &code);
    let everything = [0, 0x10, 0x18, 0x20];
    assert_eq!(found(&analyze(&image)), everything, "no list");
    image.bin.function_starts = vec![START, START + 0x10];
    assert_eq!(found(&analyze(&image)), everything, "a list that was cut, or a table of some functions");
    image.bin.function_starts_complete = true;
    assert_eq!(found(&analyze(&image)), [0, 0x10]);
    // The list says nothing about a section it names no function of.
    image.bin.function_starts = vec![0x9000];
    assert_eq!(found(&analyze(&image)), everything, "another section's list");
}
