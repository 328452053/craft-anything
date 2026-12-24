//! What a Mach-O image exports: its export trie (`<mach-o/loader.h>`, `dyld_info_command`).

use crate::binary::{Binary, Export, ForwardedExport, MAX_IMPORTS};
use crate::bytes::Reader;
use object::macho::{EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE, EXPORT_SYMBOL_FLAGS_KIND_MASK, EXPORT_SYMBOL_FLAGS_REEXPORT, EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER};
use std::collections::BTreeSet;

/// A sound trie has fewer than two nodes per exported name.
const MAX_TRIE_NODES: usize = 4 * MAX_IMPORTS;
const MAX_EXPORT_TEXT: usize = 64 << 20;
const DAMAGED: &str = "part of the list of exported names is damaged; names may be missing";
const TOO_LONG: &str = "the file exports more than is kept from one file; the list stops there";

/// Take the exports from the trie of `size` bytes at `off`. The loader finds them there, not in the
/// symbol table, which may have been trimmed and holds no address for a name that leads to another
/// library.
pub(crate) fn read(data: &[u8], off: usize, size: usize, libraries: &[Option<String>], b: &mut Binary) {
    let start = off.min(data.len());
    let end = start.saturating_add(size).min(data.len());
    let mut found = ExportTrie::read(data.get(start..end).unwrap_or(&[]), b.image_base, libraries);
    if end - start < size {
        found.problem = Some("the list of exported names runs past the end of the file; names may be missing");
    }
    if let Some(problem) = found.problem {
        let mut said = format!("exports: {problem}");
        let room = MAX_IMPORTS.saturating_sub(found.exports.len() + found.forwarded.len());
        if room > 0 {
            // The names that are only in the symbol table may be the missing ones.
            let read: BTreeSet<&str> = found.exports.iter().map(|x| x.name.as_str()).chain(found.forwarded.iter().map(|x| x.name.as_str())).collect();
            let others: Vec<Export> = b.exports.drain(..).filter(|x| !read.contains(x.name.as_str())).take(room).collect();
            found.exports.extend(others);
            said.push_str(". What the symbol table has beyond them is listed too");
        }
        b.warnings.push(said);
    } else {
        b.warnings.retain(|w| !w.starts_with("exports: "));
    }
    b.exports = found.exports;
    b.forwarded_exports = found.forwarded;
}

/// The names in an export trie, and what kept part of it from being read. A node says what its
/// name so far exports, if anything, then lists its edges: more characters and the node they lead
/// to.
#[derive(Default)]
struct ExportTrie {
    exports: Vec<Export>,
    forwarded: Vec<ForwardedExport>,
    /// Bytes of text in both.
    text: usize,
    problem: Option<&'static str>,
}

/// Where an exported name leads: to an address, or to a name (the same if empty) in the library
/// with a number.
#[derive(Clone, Copy)]
enum Target<'a> {
    Here(u64),
    There(&'a [u8], u64),
}

impl Target<'_> {
    fn read(info: &[u8], base: u64) -> Option<Target<'_>> {
        let r = Reader::new(info);
        let (flags, n) = r.uleb128(0)?;
        let (value, m) = r.uleb128(n)?;
        let flags = u32::try_from(flags).ok()?;
        if flags & EXPORT_SYMBOL_FLAGS_REEXPORT != 0 {
            let there = std::ffi::CStr::from_bytes_until_nul(info.get(n + m..)?).ok()?;
            return Some(Target::There(there.to_bytes(), value));
        }
        // A resolver picks the code when the library is loaded: the stub that calls it comes first,
        // then the function that bears the name.
        let value = if flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER != 0 { r.uleb128(n + m)?.0 } else { value };
        let absolute = flags & EXPORT_SYMBOL_FLAGS_KIND_MASK == EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE;
        Some(Target::Here(if absolute { value } else { base.checked_add(value)? }))
    }
}

impl ExportTrie {
    fn read(trie: &[u8], base: u64, libraries: &[Option<String>]) -> ExportTrie {
        let r = Reader::new(trie);
        let mut out = ExportTrie::default();
        // No byte belongs to two nodes. In a damaged trie many can lie over each other, and reading
        // the same bytes for each of them would take forever.
        let mut left = trie.len();
        let mut seen = BTreeSet::from([0]);
        let mut name = Vec::new();
        // Nodes to visit, with the length of the parent's name and the characters to add to it.
        let mut todo: Vec<(usize, &[u8], usize)> = vec![(0, &[], 0)];
        while let Some((parent, edge, at)) = todo.pop() {
            name.truncate(parent);
            name.extend_from_slice(edge);
            let info = r.uleb128(at).and_then(|(size, n)| r.slice(at.checked_add(n)?, usize::try_from(size).ok()?).map(|info| (info, at + n + info.len())));
            let Some((info, mut pos)) = info.filter(|(info, _)| info.len() <= left) else {
                out.problem = Some(DAMAGED);
                continue;
            };
            left -= info.len();
            if !info.is_empty() {
                match Target::read(info, base) {
                    Some(target) if out.keep(&name, target, libraries) => {}
                    Some(_) => {
                        out.problem = Some(TOO_LONG);
                        break;
                    }
                    None => out.problem = Some(DAMAGED),
                }
            }
            let Some(edges) = r.u8(pos) else {
                out.problem = Some(DAMAGED);
                continue;
            };
            pos += 1;
            let first = todo.len();
            for _ in 0..edges {
                let rest = trie.get(pos..).unwrap_or(&[]);
                let end = rest.iter().take(left).position(|&c| c == 0);
                left -= end.map_or(rest.len().min(left), |end| end + 1);
                let Some((edge, (child, n))) = end.and_then(|end| Some((rest.get(..end)?, r.uleb128(pos + end + 1)?))) else {
                    out.problem = Some(DAMAGED);
                    break;
                };
                pos += edge.len() + 1 + n;
                left = left.saturating_sub(n);
                match usize::try_from(child) {
                    Ok(child) if child < trie.len() && seen.len() < MAX_TRIE_NODES && seen.insert(child) => todo.push((name.len(), edge, child)),
                    _ => out.problem = Some(DAMAGED),
                }
            }
            if let Some(added) = todo.get_mut(first..) {
                added.reverse();
            }
        }
        out
    }

    /// Keep one name, unless that is more than is kept from one file.
    fn keep(&mut self, name: &[u8], target: Target<'_>, libraries: &[Option<String>]) -> bool {
        let forwarder = match target {
            Target::Here(_) => String::new(),
            Target::There(there, ordinal) => {
                let library = usize::try_from(ordinal).ok().and_then(|ordinal| libraries.get(ordinal.checked_sub(1)?)?.as_deref());
                let there = String::from_utf8_lossy(if there.is_empty() { name } else { there });
                format!("{there} (from {})", library.unwrap_or("a library the file doesn't name"))
            }
        };
        let name = String::from_utf8_lossy(name).into_owned();
        self.text = self.text.saturating_add(name.len() + forwarder.len());
        if self.exports.len() + self.forwarded.len() >= MAX_IMPORTS || self.text > MAX_EXPORT_TEXT {
            return false;
        }
        match target {
            Target::Here(addr) => self.exports.push(Export { name, addr }),
            Target::There(..) => self.forwarded.push(ForwardedExport { name, forwarder }),
        }
        true
    }
}
