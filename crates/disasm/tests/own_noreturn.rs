//! A program's own function with the name of one that never returns (`err`, `exit`, …): its callers go
//! on after the call when its body returns, wherever it stands in the file.

use craft_anything_disasm::{Control, Image, Limits, NoControl, Program};
use craft_anything_formats::{Arch, Binary, ImportSlot, Symbol, SymbolKind};
use craft_anything_testkit::program_facts::elf_with_functions;
use std::cell::Cell;
use std::sync::Arc;

const CALL: u8 = 0xe8;
const JUMP: u8 = 0xe9;

/// `call` or `jmp`, as the first instruction of function `from`, to function `to`; then `nop`s up to
/// the next function.
fn go(opcode: u8, from: usize, to: usize) -> Vec<u8> {
    let distance = (to as i32 - from as i32) * 16 - 5;
    let mut code = vec![0x90; 16];
    code[0] = opcode;
    code[1..5].copy_from_slice(&distance.to_le_bytes());
    code
}

fn image(functions: &[(&str, Vec<u8>)]) -> Image {
    Image::parse(Arc::from(elf_with_functions(functions))).unwrap()
}

/// Whether the function `run`, which calls another one and returns, is read to its end.
fn caller_goes_on(image: &Image) -> bool {
    caller_goes_on_within(image, &Limits::default())
}

fn caller_goes_on_within(image: &Image, limits: &Limits) -> bool {
    Program::analyze(image, limits, &NoControl).unwrap().function_by_name("run").unwrap().returns
}

#[test]
fn a_name_counts_only_when_the_body_does_not_return() {
    let ret = vec![0xc3];
    let hlt = vec![0xf4];
    // The call may be the last thing that happens, or be followed by a return.
    let call = |from, to| {
        let mut code = go(CALL, from, to);
        code[5] = 0xc3;
        code
    };
    for (callee, body, other, last, goes_on) in [
        ("err", ret.clone(), "other", hlt.clone(), true),
        ("err", hlt.clone(), "other", ret.clone(), false),
        // It leaves the rest to a function that returns, or to one that doesn't.
        ("err", go(JUMP, 1, 2), "other", ret.clone(), true),
        ("err", go(JUMP, 1, 2), "other", hlt.clone(), false),
        ("err", go(JUMP, 1, 2), "errx", ret.clone(), true),
        ("err", go(JUMP, 1, 2), "errx", hlt.clone(), false),
        // The C library's `exit` ends in a call. What stands after it is another function, also when
        // no symbol says so.
        ("exit", go(CALL, 1, 2), "other", ret.clone(), false),
        ("exit", go(CALL, 1, 2), "", ret.clone(), false),
        // The return after a call of one that never comes back isn't reached.
        ("err", call(1, 2), "abort", hlt.clone(), false),
        ("err", call(1, 2), "abort", ret.clone(), true),
        // Both return, but not to their caller.
        ("longjmp", ret.clone(), "other", hlt.clone(), false),
        ("_Unwind_Resume", ret.clone(), "other", hlt.clone(), false),
        // Two names for one address.
        ("_Unwind_Resume", vec![], "abort", ret.clone(), false),
        ("err", vec![], "abort", ret.clone(), true),
    ] {
        assert_eq!(caller_goes_on(&image(&[("run", call(0, 1)), (callee, body), (other, last)])), goes_on, "{callee} before {other}");
    }
    // The same when the caller comes after it.
    assert!(caller_goes_on(&image(&[("err", ret), ("run", call(1, 0))])));
    assert!(!caller_goes_on(&image(&[("err", hlt), ("run", call(1, 0))])));
}

#[test]
fn a_return_with_a_condition_is_a_return() {
    // bxeq lr; popeq {r4, pc}; moveq pc, lr; and moveq r0, r1.
    for (word, goes_on) in [(0x012f_ff1eu32, true), (0x08bd_8010, true), (0x01a0_f00e, true), (0x01a0_0001, false)] {
        // `run`: push {r4, lr}; bl 0x1010; pop {r4, pc}. `err` is at 0x1010, with a bkpt behind the word.
        let code: Vec<u8> = [0xe92d_4010, 0xeb00_0001, 0xe8bd_8010, 0, word, 0xe120_0070].into_iter().flat_map(u32::to_le_bytes).collect();
        let mut bin = Binary::raw(Arch::Arm, 0x1000, code.len() as u64, 0);
        let function = |name: &str, addr| Symbol {
            name: name.into(),
            demangled: None,
            addr,
            size: 0,
            kind: SymbolKind::Function,
            global: true,
            weak: false,
            defined: true,
            dynamic: false,
        };
        bin.symbols = vec![function("run", 0x1000), function("err", 0x1010)];
        assert_eq!(caller_goes_on(&Image::from_binary(Arc::from(code), bin)), goes_on, "{word:#010x}");
    }
}

#[test]
fn a_body_that_cannot_be_read_in_full_may_return() {
    let mut run = go(CALL, 0, 1);
    run[5] = 0xc3;
    // `jmp rax`; a byte that is no instruction in 64-bit code, after a `nop` and after a call.
    let jump = vec![0xff, 0xe0];
    let mut after_call = go(CALL, 1, 2);
    after_call[5] = 0x06;
    for body in [jump.clone(), vec![0x90, 0x06], after_call] {
        assert!(caller_goes_on(&image(&[("run", run.clone()), ("err", body.clone()), ("other", vec![0xf4])])), "{body:x?}");
    }
    // What `err` leaves the rest to isn't in the list of names: its own callers are read on as well.
    let mut run = go(CALL, 0, 2);
    run[5] = 0xc3;
    for body in [jump, vec![0xf4]] {
        assert!(caller_goes_on(&image(&[("run", run.clone()), ("err", go(JUMP, 1, 2)), ("dispatch", body.clone())])), "{body:x?}");
    }
}

#[test]
fn the_reading_keeps_to_the_limits() {
    let mut run = go(CALL, 0, 1);
    run[5] = 0xc3;
    let long = |last| [vec![0x90; 40], vec![last]].concat();
    let (returns, stops) = (image(&[("run", run.clone()), ("err", long(0xc3))]), image(&[("run", run.clone()), ("err", long(0xf4))]));
    assert!(caller_goes_on(&returns) && !caller_goes_on(&stops));
    // Nothing left to read with: the name decides.
    assert!(!caller_goes_on_within(&returns, &Limits { max_total_insns: 20, ..Limits::default() }));
    // One body too long to read: it may return.
    assert!(caller_goes_on_within(&stops, &Limits { max_insns_per_function: 20, ..Limits::default() }));
}

#[test]
fn cancelling_is_asked_for_before_each_body() {
    struct Asked(Cell<usize>);
    impl Control for Asked {
        fn cancelled(&self) -> bool {
            self.0.set(self.0.get() + 1);
            false
        }
    }
    let asked = |names: [&str; 3]| {
        let control = Asked(Cell::new(0));
        Program::analyze(&image(&names.map(|name| (name, vec![0xf4]))), &Limits::default(), &control).unwrap();
        control.0.get()
    };
    assert!(asked(["err", "errx", "abort"]) >= asked(["one", "two", "three"]) + 3);
}

#[test]
fn a_function_that_only_jumps_to_an_import_returns_when_the_import_does() {
    let mut run = go(CALL, 0, 1);
    run[5] = 0xc3;
    // `jmp` to a stub two functions further on, or `jmp [rip + 0x1a]`: through a slot at the same address.
    for (kind, body) in [("stub", go(JUMP, 1, 3)), ("slot", vec![0xff, 0x25, 0x1a, 0, 0, 0])] {
        for (import, goes_on) in [("strlen", true), ("exit", false)] {
            let mut image = image(&[("run", run.clone()), ("exit", body.clone())]);
            image.bin.import_slots = vec![ImportSlot { addr: 0x1030, name: import.into(), library: None, kind }];
            assert_eq!(caller_goes_on(&image), goes_on, "{kind} of {import}");
        }
    }
}
