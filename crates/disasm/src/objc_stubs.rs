//! Objective-C message stubs. Current linkers give each message a program sends one small function
//! in `__objc_stubs`: it loads the selector from `__objc_selrefs` and jumps to `objc_msgSend`. The
//! message is read from that code, so a stripped program shows it as well.

use crate::decode::{ArmConsts, Flow, Insn, Mode};
use crate::image::Image;
use crate::program::SlotInfo;
use craft_anything_formats::{Format, macho};
use std::collections::BTreeMap;

/// Bytes of code, names and names of libraries taken from one image.
const MAX_BYTES: u64 = 16 << 20;
/// The longest stub the linkers write has six instructions.
const MAX_INSNS: usize = 6;
const PREFIX: &str = "_objc_msgSend$";

const PAGE: u32 = 0x9f00_001f;
const OFFSET: u32 = 0xffc0_03ff;
/// The stubs for arm64, each instruction as the bits that are fixed and their value.
const ARM64: [&[(u32, u32)]; 3] = [
    // adrp x1; ldr x1, [x1, selector]; adrp x16; ldr x16, [x16, objc_msgSend]; br x16
    &[(PAGE, 0x9000_0001), (OFFSET, 0xf940_0021), (PAGE, 0x9000_0010), (OFFSET, 0xf940_0210), (u32::MAX, 0xd61f_0200)],
    // For arm64e: …; adrp x17; add x17, x17, objc_msgSend; ldr x16, [x17]; braa x16, x17
    &[(PAGE, 0x9000_0001), (OFFSET, 0xf940_0021), (PAGE, 0x9000_0011), (OFFSET, 0x9100_0231), (u32::MAX, 0xf940_0230), (u32::MAX, 0xd71f_0a11)],
    // The short ones: …; b to the ordinary stub of objc_msgSend
    &[(PAGE, 0x9000_0001), (OFFSET, 0xf940_0021), (0xfc00_0000, 0x1400_0000)],
];

/// Is this the name of a message's stub? The selector in it can be any text, so rules that go by
/// the name of a function don't apply to it.
pub fn is_objc_message(name: &str) -> bool {
    name.starts_with(PREFIX)
}

pub(crate) struct Message {
    pub stub: u64,
    /// `_objc_msgSend$` and the selector, the name the linker puts in the symbol table.
    pub name: String,
    /// Where `objc_msgSend` comes from.
    pub library: Option<String>,
    /// The instruction that loads the selector, and where its text is.
    pub load: u64,
    pub selector: u64,
}

/// The messages, and whether every stub could be read.
pub(crate) fn messages(img: &Image, mode: Mode, slots: &BTreeMap<u64, SlotInfo>) -> (Vec<Message>, bool) {
    let mut out = Vec::new();
    let mut complete = true;
    let mut left = MAX_BYTES;
    for s in img.bin.sections.iter().filter(|s| img.bin.format == Format::MachO && s.exec && s.name == "__objc_stubs") {
        let end = s.addr.saturating_add(s.size);
        let mut at = s.addr;
        let mut stub: Vec<Insn> = Vec::new();
        let mut consts = ArmConsts::default();
        while at < end {
            let Some(mut insn) = img.decode(at, false) else { break };
            let Some(rest) = left.checked_sub(u64::from(insn.len)).filter(|_| insn.end() > at && insn.end() <= end) else { break };
            left = rest;
            at = insn.end();
            if mode == Mode::A64 {
                consts.apply(&mut insn);
            }
            let ends = insn.flow.ends_block();
            // Between two stubs there may be padding that stops the program.
            let padding = stub.is_empty() && matches!(insn.flow, Flow::Stop);
            // One that is too long loses its jump here, and gets no name.
            if stub.len() < MAX_INSNS {
                stub.push(insn);
            }
            if !ends {
                continue;
            }
            if !padding {
                match message(img, mode, slots, &stub, &mut left) {
                    Some(m) => out.push(m),
                    None => complete = false,
                }
            }
            stub.clear();
            consts.reset();
        }
        complete &= at >= end && stub.is_empty();
    }
    (out, complete)
}

/// Only the code the linkers write is named: what a damaged or unknown stub sends would be a guess.
fn message(img: &Image, mode: Mode, slots: &BTreeMap<u64, SlotInfo>, stub: &[Insn], left: &mut u64) -> Option<Message> {
    let (start, jump) = (stub.first()?.addr, stub.last()?);
    let code = img.read(start, usize::try_from(jump.end().checked_sub(start)?).ok()?)?;
    let known = match mode {
        Mode::A64 if img.bin.bits == 64 && start.is_multiple_of(4) => ARM64.iter().any(|form| {
            let words = code.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w));
            words.len() == form.len() && words.zip(*form).all(|(word, (mask, value))| word & mask == *value)
        }),
        // mov rsi, [rip + selector]; jmp [rip + objc_msgSend]
        Mode::X64 => code.len() == 13 && code.starts_with(&[0x48, 0x8b, 0x35]) && code.get(7..9) == Some(&[0xff, 0x25]),
        _ => false,
    };
    // A jump runs the code of an ordinary stub, or goes where a slot points.
    let (at, kind) = match jump.flow {
        Flow::IndirectJump { slot: Some(slot) } => (slot, "slot"),
        Flow::Jump { target } => (target, "stub"),
        _ => return None,
    };
    let send = slots.get(&at).filter(|s| known && s.kind == kind && s.name == "_objc_msgSend")?;
    let load = stub.get(usize::from(mode == Mode::A64))?;
    let (selector, text) = macho::objc_selector(&img.data, &img.bin, *load.refs.first()?)?;
    let library = send.library.as_deref().unwrap_or_default();
    let size = (PREFIX.len() + text.len() + library.len()) as u64;
    let fits = size <= *left;
    // One that doesn't fit takes the rest, which ends the reading.
    *left = left.saturating_sub(size);
    fits.then(|| Message { stub: start, name: format!("{PREFIX}{text}"), library: send.library.clone(), load: load.addr, selector })
}
