//! What a Mach-O image exports: its export trie (`<mach-o/loader.h>`, `dyld_info_command`).

use craft_anything_formats::{Binary, parse_binary};
use craft_anything_testkit::apple::{add_load_commands, export_trie, macho_with_export_trie};
use craft_anything_testkit::{MACHO_BASE, macho64};

/// `_a`, `_ab` and `_abs` go through each other; `_puts` and `_write` lead to the first library,
/// the second under another name; `_lost` leads to a library the file doesn't list; `_chosen` is
/// picked by a function (0x50) that a stub (0x30) calls.
fn sample() -> Vec<u8> {
    export_trie(&[
        (&[], &[("_a", 1), ("_puts", 4), ("_write", 5), ("_lost", 6), ("_chosen", 7)]),
        (&[0, 0x10], &[("b", 2)]),
        (&[1, 0x90, 0x02], &[("s", 3)]),
        (&[2, 7], &[]),
        (&[8, 1, 0], &[]),
        (b"\x08\x01_put_text\0", &[]),
        (&[8, 9, 0], &[]),
        (&[0x10, 0x30, 0x50], &[]),
    ])
}

fn names(b: &Binary) -> Vec<&str> {
    b.exports.iter().map(|x| x.name.as_str()).collect()
}

fn warned(b: &Binary) -> bool {
    b.warnings.iter().any(|w| w.starts_with("exports: "))
}

#[test]
fn exports_come_from_the_trie_and_forwarded_ones_have_no_address() {
    let trie = sample();
    // The older load command holds the trie's place after four others.
    let m = macho64();
    let older = [0x8000_0022, 48, 0, 0, 0, 0, 0, 0, 0, 0, m.len() as u32, trie.len() as u32].map(u32::to_le_bytes).concat();
    let mut older = add_load_commands(m, &[older]);
    older.extend_from_slice(&trie);
    for data in [macho_with_export_trie(&trie), older] {
        let b = parse_binary(&data).unwrap();
        // The symbol table's own names (`_main` and two more) aren't in the trie, so not exported.
        let own: Vec<_> = b.exports.iter().map(|x| (x.name.as_str(), x.addr)).collect();
        assert_eq!(own, [("_a", MACHO_BASE + 0x10), ("_ab", MACHO_BASE + 0x110), ("_abs", 7), ("_chosen", MACHO_BASE + 0x50)]);
        let forwarded: Vec<_> = b.forwarded_exports.iter().map(|x| (x.name.as_str(), x.forwarder.as_str())).collect();
        assert_eq!(forwarded.iter().map(|x| x.0).collect::<Vec<_>>(), ["_puts", "_write", "_lost"]);
        assert!(forwarded[0].1.contains("_puts") && forwarded[0].1.contains("libSystem"));
        assert!(forwarded[1].1.contains("_put_text") && forwarded[1].1.contains("libSystem"));
        assert!(!forwarded[2].1.contains("libSystem"));
        assert!(!warned(&b), "{:?}", b.warnings);
    }
}

#[test]
fn a_damaged_trie_keeps_what_could_be_read_and_says_so() {
    let plain = parse_binary(&macho64()).unwrap();
    let with_symbol_table = |read: &[&'static str]| [read, &names(&plain)].concat();
    let after_first = |info: &[u8], edges: &[(&str, usize)]| export_trie(&[(&[], &[("_first", 1), ("_next", 2)]), (&[0, 0x10], &[]), (info, edges)]);
    let sound = after_first(&[0, 0x20], &[]);
    assert_eq!(names(&parse_binary(&macho_with_export_trie(&sound)).unwrap()), ["_first", "_next"]);
    let mut outside = sound.clone();
    outside[16] = 0x7f;
    let mut long_info = sound.clone();
    long_info[21] = 0x7f;
    let endless_number = [&[0][..], &[0xff; 11]].concat();
    let past_memory = [&[0][..], &[0xff; 9], &[1]].concat();
    for (what, trie) in [
        ("an edge that leads out of the trie", outside),
        ("an edge that leads back", [after_first(&[], &[("_again", 0)]), vec![0; 99]].concat()),
        ("information that runs out of the trie", long_info),
        ("a number that doesn't end", after_first(&endless_number, &[])),
        ("an address past the last one", after_first(&past_memory, &[])),
        ("the end cut off", sound[..sound.len() - 1].to_vec()),
    ] {
        let b = parse_binary(&macho_with_export_trie(&trie)).unwrap();
        assert_eq!(names(&b), with_symbol_table(if what == "the end cut off" { &["_first", "_next"] } else { &["_first"] }), "{what}");
        assert!(warned(&b), "{what}");
    }
    // The file ends inside the trie.
    let mut data = macho_with_export_trie(&sound);
    data.truncate(data.len() - 3);
    let b = parse_binary(&data).unwrap();
    assert_eq!(names(&b), with_symbol_table(&["_first"]));
    assert!(warned(&b));
    // Nothing can be read.
    let b = parse_binary(&macho_with_export_trie(&[0x7f, 0, 0])).unwrap();
    assert_eq!(names(&b), with_symbol_table(&[]));
    assert!(warned(&b));
}

/// Each node's only edge runs over the nodes after it to the same far end. Read for every node of a
/// large file, that would take forever.
#[test]
fn nodes_that_lie_over_each_other_arent_all_read() {
    const LETTERS: std::ops::RangeInclusive<u8> = b'!'..=b'z';
    let first = 2 + 4 * LETTERS.count();
    let mut trie = vec![0, LETTERS.count() as u8];
    for (i, letter) in LETTERS.enumerate() {
        let node = first + 4 * i;
        trie.extend([letter, 0, node as u8 | 0x80, (node >> 7) as u8]);
    }
    trie.extend([2, 2, 0x10, 1].repeat(LETTERS.count()));
    trie.extend([b'a'; 1000]);
    // At that end: a child that was already read, and a number that doesn't end.
    for end in [&[0, 2][..], &[&[0][..], &[0xff; 11]].concat()] {
        let b = parse_binary(&macho_with_export_trie(&[&trie[..], end].concat())).unwrap();
        let read = names(&b).iter().filter(|name| name.len() == 1).count();
        assert!((1..LETTERS.count()).contains(&read), "{read} names");
        assert!(warned(&b));
    }
}

#[test]
fn names_that_grow_with_every_node_stop_at_a_limit() {
    // Nodes in a row, each an export that adds 200 bytes that aren't UTF-8, for which the text gets
    // three each. The last name is the one that brings the text of all, in a trie of 0.1 MB, over
    // 64 MiB.
    const NODES: usize = 473;
    let node = 2 + 1 + 1 + 200 + 1 + 3;
    let mut trie = Vec::new();
    for i in 1..=NODES {
        trie.extend_from_slice(&[2, 0, 0x10, 1]);
        trie.extend_from_slice(&[0xff; 200]);
        let next = i * node;
        trie.extend_from_slice(&[0, next as u8 | 0x80, (next >> 7) as u8 | 0x80, (next >> 14) as u8]);
    }
    trie.extend_from_slice(&[2, 0, 0x10, 0]);
    let b = parse_binary(&macho_with_export_trie(&trie)).unwrap();
    assert_eq!(names(&b).iter().map(|name| name.len()).max(), Some(600 * (NODES - 1)));
    assert!(warned(&b));
}

#[test]
fn more_names_than_are_kept_leave_no_room_for_the_symbol_tables() {
    // Every name of three letters that 47 different ones make.
    const LETTERS: usize = 47;
    const INNER: usize = 1 + LETTERS + LETTERS * LETTERS;
    let start = |node: usize| (2 + 5 * LETTERS) * node.min(INNER) + 4 * node.saturating_sub(INNER);
    let mut trie = Vec::new();
    for node in 0..INNER {
        trie.extend([0, LETTERS as u8]);
        for letter in 0..LETTERS {
            let child = start(LETTERS * node + 1 + letter);
            trie.extend([b'0' + letter as u8, 0, child as u8 | 0x80, (child >> 7) as u8 | 0x80, (child >> 14) as u8]);
        }
    }
    trie.extend([2, 0, 0x10, 0].repeat(LETTERS.pow(3)));
    let b = parse_binary(&macho_with_export_trie(&trie)).unwrap();
    assert!((1..LETTERS.pow(3)).contains(&b.exports.len()));
    assert!(names(&b).iter().all(|name| name.len() == 3), "none is from the symbol table");
    assert!(warned(&b));
}

#[test]
fn damaged_tries_never_panic() {
    let trie = sample();
    for i in 0..trie.len() {
        let _ = parse_binary(&macho_with_export_trie(&trie[..i]));
        for value in [0, 1, 0x7f, 0x80, 0xff] {
            let mut damaged = trie.clone();
            damaged[i] = value;
            let _ = parse_binary(&macho_with_export_trie(&damaged));
        }
    }
}
