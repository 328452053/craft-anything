//! Printable string extraction (ASCII/UTF-8 and UTF-16LE), bounded.

use serde::Serialize;

/// Longest string we keep (longer runs are cut and flagged).
pub const MAX_STRING_CHARS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf8,
    Utf16le,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundString {
    /// Offset of the first byte, relative to the start of the scanned slice plus `base`.
    pub offset: u64,
    /// Length in bytes in the file.
    pub byte_len: u64,
    pub encoding: Encoding,
    pub text: String,
    pub truncated: bool,
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t' || b == b'\n' || b == b'\r'
}

/// Length of a valid multi-byte UTF-8 sequence starting at `i`, if any (2–4 bytes, non-control).
fn utf8_seq(data: &[u8], i: usize) -> Option<usize> {
    let b0 = *data.get(i)?;
    let n = match b0 {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return None,
    };
    let s = data.get(i..i + n)?;
    let ch = std::str::from_utf8(s).ok()?.chars().next()?;
    if ch.is_control() { None } else { Some(n) }
}

/// The narrow text at `start`: where it ends, its characters, and whether one has several bytes.
fn narrow_run(data: &[u8], start: usize) -> (usize, usize, bool) {
    let (mut end, mut chars, mut multibyte) = (start, 0usize, false);
    while let Some(&b) = data.get(end) {
        let Some(n) = (if printable(b) { Some(1) } else { utf8_seq(data, end) }) else { break };
        end += n;
        chars += 1;
        multibyte |= n > 1;
    }
    (end, chars, multibyte)
}

/// What a character of a wide text is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ascii,
    /// Punctuation and symbols, which go with any of the others.
    Sign,
    Latin,
    Greek,
    Cyrillic,
    Hebrew,
    Arabic,
    Devanagari,
    Thai,
    /// Han and kana.
    Han,
    Hangul,
}

fn kind(c: char) -> Option<Kind> {
    Some(match c {
        ' '..='~' | '\t' | '\n' | '\r' => Kind::Ascii,
        '\u{a0}'..='\u{a3}' | '§' | '©' | '«' | '\u{ad}' | '®' | '°' | '±' | '·' | '»' | '¿' | '×' | '\u{2bc}' => Kind::Sign,
        '\u{2000}'..='\u{206f}' | '\u{20a0}'..='\u{20c0}' | '№' | '™' | '\u{2190}'..='\u{21ff}' | '−' | '≈' | '≠' | '≤' | '≥' | '⋯' => {
            Kind::Sign
        }
        '\u{2300}'..='\u{23ff}' | '\u{2500}'..='\u{27bf}' | '\u{3000}'..='\u{301f}' | '\u{fe0f}' | '\u{ff01}'..='\u{ff65}' | '\u{1f000}'..='\u{1faff}' => {
            Kind::Sign
        }
        'À'..='ſ' | 'Ơ' | 'ơ' | 'Ư' | 'ư' | 'Ș'..='ț' | 'Ạ'..='ỹ' => Kind::Latin,
        'Ά'..='ώ' => Kind::Greek,
        'Ѐ'..='џ' | 'Ґ' | 'ґ' => Kind::Cyrillic,
        '\u{5b0}'..='\u{5f4}' => Kind::Hebrew,
        '\u{60c}'..='\u{6ff}' => Kind::Arabic,
        '\u{900}'..='\u{97f}' => Kind::Devanagari,
        '\u{e01}'..='\u{e5b}' => Kind::Thai,
        '\u{3041}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}' => Kind::Han,
        '가'..='힣' => Kind::Hangul,
        _ => return None,
    })
}

/// Whether a character looks like an entry of a table of numbers, given the two before it: the
/// same number or the next one; in the large blocks, where any number is a character, also a round
/// number, one that shares a byte with the two before, or two letters of narrow text.
fn like_a_number(c: u32, before: [u32; 2]) -> bool {
    let word = |b: u32| u8::try_from(b).is_ok_and(|b| b.is_ascii_alphanumeric() || b == b' ' || b == b'_');
    let (high, low) = (c >> 8, c & 0xff);
    (c >= 0x2000 && low == 0)
        || (c >= 0x3100 && word(high) && word(low))
        || before.iter().any(|&b| c.abs_diff(b) < 2 || c.min(b) >= 0x3000 && low == b & 0xff || c.min(b) >= 0x3100 && high == b >> 8)
}

/// Whether UTF-16LE bytes are a text with characters beyond ASCII. Any two bytes are a character,
/// so the whole of it has to be in one writing system, with more than a chance letter of it, and
/// less than half of it may look like a table of numbers. One too long for a single string is left
/// to the search for ASCII ones, which finds what it can of all of it.
fn is_wide_text(bytes: &[u8], min_len: usize) -> bool {
    let units = bytes.as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u));
    let (mut chars, mut ascii, mut ascii_letters, mut signs) = (0usize, 0usize, 0usize, 0usize);
    let (mut letters, mut accented, mut numbers) = (0usize, 0usize, 0usize);
    let mut script = None;
    let mut before = [0u32; 2];
    for c in char::decode_utf16(units) {
        let Some((c, kind)) = c.ok().and_then(|c| Some((c, kind(c)?))) else { return false };
        chars += 1;
        if chars > MAX_STRING_CHARS {
            return false;
        }
        match kind {
            Kind::Ascii => {
                ascii += usize::from(c >= ' ');
                ascii_letters += usize::from(c.is_ascii_alphabetic());
            }
            Kind::Sign => signs += 1,
            _ if *script.get_or_insert(kind) != kind => return false,
            _ => {
                letters += 1;
                // Not the later ones: those of Vietnamese can outnumber its ASCII letters.
                accented += usize::from(c <= 'ſ');
            }
        }
        let c = u32::from(c);
        numbers += usize::from(like_a_number(c, before));
        before = [before[1], c];
    }
    let enough = match script {
        None => signs <= ascii,
        Some(Kind::Latin) => signs <= ascii && accented < ascii_letters,
        Some(_) => letters >= 4,
    };
    chars >= min_len && signs + letters > 0 && numbers * 2 < chars && enough
}

/// The UTF-16LE texts with characters beyond ASCII, as byte ranges in file order. Such a text
/// counts only where a constant stands: from one zero unit to the next.
fn wide_texts(data: &[u8], min_len: usize, max_count: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (n, unit) in data.as_chunks::<2>().0.iter().enumerate() {
        if *unit != [0, 0] {
            continue;
        }
        if out.len() >= max_count {
            break;
        }
        let end = n * 2;
        // Narrow strings before the text may end without a zero unit of their own. A tab is also
        // the upper byte of every Devanagari letter, so text with tabs has to go on to the unit.
        let mut at = start;
        loop {
            let (stop, chars, multibyte) = narrow_run(data, at);
            let tabs = data.get(at..stop).is_some_and(|text| text.contains(&b'\t'));
            if chars < min_len || data.get(stop) != Some(&0) || (tabs && stop < end) {
                break;
            }
            at = stop + 1;
            // Past the end when there is nothing but narrow strings here.
            if at.is_multiple_of(2) || at > end {
                start = at;
            } else if multibyte {
                // No text starts at an odd place, and UTF-8 is none. ASCII may be the start of one: `未打开`.
                start = end;
            }
        }
        if data.get(start..end).is_some_and(|text| is_wide_text(text, min_len)) {
            out.push((start, end));
        }
        start = end + 2;
    }
    out
}

/// Extract strings of at least `min_len` characters. Offsets are `base + position`.
/// Keeps the first `max_count` strings by address across encodings. Strings whose starting address overflows `u64` are omitted.
pub fn extract(data: &[u8], base: u64, min_len: usize, max_count: usize) -> Vec<FoundString> {
    let min_len = min_len.max(2);
    let mut out = Vec::new();
    let mut from = 0usize;
    // The bytes of a wide text aren't searched for other strings: Japanese ones can look like narrow text.
    for (start, end) in wide_texts(data, min_len, max_count).into_iter().chain([(data.len(), data.len())]) {
        let Some(gap_base) = base.checked_add(from as u64) else { break };
        out.extend(extract_ascii_and_utf8(data.get(from..start).unwrap_or(&[]), gap_base, min_len, max_count - out.len()));
        let Some(offset) = base.checked_add(start as u64) else { break };
        if start < end && out.len() < max_count {
            let units: Vec<u16> = data.get(start..end).unwrap_or(&[]).as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).collect();
            let text = String::from_utf16_lossy(&units);
            out.push(FoundString { offset, byte_len: (end - start) as u64, encoding: Encoding::Utf16le, text, truncated: false });
        }
        from = end;
    }
    out
}

/// The narrow strings, and the UTF-16LE ones of ASCII characters.
fn extract_ascii_and_utf8(data: &[u8], base: u64, min_len: usize, max_count: usize) -> Vec<FoundString> {
    let mut out = Vec::new();
    // Pass 1: ASCII / UTF-8 runs.
    let mut i = 0usize;
    while i < data.len() && out.len() < max_count {
        let start = i;
        let (end, chars, multibyte) = narrow_run(data, start);
        i = end;
        if chars >= min_len {
            push(&mut out, data, base, start, i, if multibyte { Encoding::Utf8 } else { Encoding::Ascii });
        }
        if i == start {
            i += 1;
        }
    }
    // Pass 2: UTF-16LE runs of ASCII-range characters (Windows resources and wide literals).
    let mut wide = Vec::new();
    let mut i = 0usize;
    while i + 1 < data.len() && wide.len() < max_count {
        // Once the result is full, only an earlier wide run can displace the last narrow one.
        let cutoff = if out.len() + wide.len() == max_count { out.last().map(|s| s.offset) } else { None };
        if cutoff.is_some_and(|last| base.saturating_add(i as u64) >= last) {
            break;
        }
        let run_start = i;
        let start = i;
        let mut chars = 0usize;
        while let (Some(&lo), Some(&hi)) = (data.get(i), data.get(i + 1)) {
            if hi == 0 && printable(lo) {
                chars += 1;
                i += 2;
            } else {
                break;
            }
        }
        // A unit right after printable ASCII is that string's last byte plus its NUL, not text.
        let mut start = start;
        if chars > 0 && start > 0 && data.get(start - 1).is_some_and(|&b| printable(b)) {
            start += 2;
            chars -= 1;
        }
        if chars >= min_len {
            let Some(offset) = base.checked_add(start as u64) else { break };
            if let Some(last) = cutoff {
                if offset >= last {
                    break;
                }
                out.pop();
            }
            let units: Vec<u16> = data.get(start..i).unwrap_or(&[]).as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take(MAX_STRING_CHARS).collect();
            wide.push(FoundString {
                offset,
                byte_len: (i - start) as u64,
                encoding: Encoding::Utf16le,
                text: String::from_utf16_lossy(&units),
                truncated: chars > MAX_STRING_CHARS,
            });
            continue;
        }
        i = if i == run_start { run_start + 1 } else { i };
    }
    out.extend(wide);
    out.sort_by_key(|s| s.offset);
    out
}

fn push(out: &mut Vec<FoundString>, data: &[u8], base: u64, start: usize, end: usize, encoding: Encoding) {
    let Some(offset) = base.checked_add(start as u64) else { return };
    let bytes = data.get(start..end).unwrap_or(&[]);
    let text = String::from_utf8_lossy(bytes);
    let truncated = text.chars().count() > MAX_STRING_CHARS;
    let text: String = if truncated { text.chars().take(MAX_STRING_CHARS).collect() } else { text.into_owned() };
    out.push(FoundString { offset, byte_len: (end - start) as u64, encoding, text, truncated });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ascii_utf8_and_utf16() {
        let mut d = b"\x00\x01Hello, Craft!\x00ab\x00caf\xc3\xa9 ok\x00".to_vec();
        for c in "Wide text".encode_utf16() {
            d.extend_from_slice(&c.to_le_bytes());
        }
        d.extend_from_slice(&[0, 0]);
        let s = extract(&d, 0x1000, 4, 100);
        let texts: Vec<&str> = s.iter().map(|s| s.text.as_str()).collect();
        assert!(texts.contains(&"Hello, Craft!"), "{texts:?}");
        assert!(texts.contains(&"café ok"));
        assert!(texts.contains(&"Wide text"));
        assert!(!texts.contains(&"ab"));
        assert_eq!(s.iter().find(|s| s.text == "Hello, Craft!").unwrap().offset, 0x1002);
    }

    #[test]
    fn the_limit_keeps_the_earliest_strings_across_encodings() {
        let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let mut data = wide("first");
        data.extend(b"\0\0second\0\0");
        data.extend(wide("third"));
        data.extend(b"\0\0fourth\0");
        let all = extract(&data, 100, 3, 10);
        assert_eq!(all.iter().map(|s| s.text.as_str()).collect::<Vec<_>>(), ["first", "second", "third", "fourth"]);
        for limit in 0..=all.len() {
            assert_eq!(extract(&data, 100, 3, limit), all[..limit]);
        }
    }

    #[test]
    fn wide_texts_beyond_ascii_are_whole() {
        let texts = [
            "設定を保存しました",
            "请选择要打开的文件",
            "未打开文件",
            "설정을 저장했습니다",
            "Größe ändern",
            "Zapisz później",
            "Đã lưu tệp",
            "Loading… please wait",
            "Party 🎉 time",
            "Plain wide text",
            "Ρυθμίσεις",
            "إعدادات",
            "הגדרות",
            "การตั้งค่า",
            "सब हटाएं",
            "Сохранить файл",
        ];
        // The last narrow string's own zero is all that stands between it and the first text.
        let mut data = "size[%u]: %s\0\0abcd\0Größe\0abcdef\0".as_bytes().to_vec();
        for text in texts {
            data.extend(text.encode_utf16().flat_map(u16::to_le_bytes).chain([0, 0]));
        }
        let all = extract(&data, 0, 4, 100);
        assert_eq!(all.iter().map(|s| s.text.as_str()).collect::<Vec<_>>(), [&["size[%u]: %s", "abcd", "Größe", "abcdef"][..], &texts].concat());
        for s in all.iter().filter(|s| s.encoding == Encoding::Utf16le) {
            let bytes: Vec<u8> = s.text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert_eq!(data[s.offset as usize..][..s.byte_len as usize], bytes);
        }
        for limit in 0..=all.len() {
            assert_eq!(extract(&data, 0, 4, limit), all[..limit]);
        }
        // Without the zero at its end the last one could be anything.
        assert_eq!(extract(&data[..data.len() - 2], 0, 4, 100), all[..all.len() - 1]);
    }

    #[test]
    fn numbers_and_narrow_text_are_not_wide_texts() {
        let wide =
            |data: &[u8]| extract(data, 0, 4, usize::MAX).into_iter().filter(|s| s.encoding == Encoding::Utf16le && !s.text.is_ascii()).collect::<Vec<_>>();
        let tables: [&[u16]; 8] = [
            &[0x6d, 0xd8, 0x55, 0x56, 0x57, 0x58],             // counts up
            &[0x412, 0x412, 0x413, 0x413, 0x412],              // repeats
            &[0x7000, 0x70fe, 0x70fe, 0x7dfe, 0x7d7d],         // shares its bytes
            &[0x6a30, 0x9000, 0x7674, 0x9100, 0x778c, 0x9200], // round numbers
            &[0xe5, 0x44, 0x171, 0x16d],                       // accents without a word
            &[0x6a62, 0x35, 0x61f8, 0x8025],                   // a pointer
            &[0x8a2d, 0xc124, 0x9b5a, 0xb2c8, 0x6c38, 0xd558], // Han and Hangul in turn
            &[0x7000, 0x6971, 0x6573, 0x7474, 0x696e, 0x6773], // narrow text at an odd offset
        ];
        for units in tables {
            let data: Vec<u8> = [&[0], units, &[0]].concat().into_iter().flat_map(u16::to_le_bytes).collect();
            assert_eq!(wide(&data), [], "{units:x?}");
        }
        assert_eq!(wide(&craft_anything_testkit::noise(7, 1 << 20)), []);
    }

    /// The bytes of these make characters of one writing system too.
    #[test]
    fn what_was_found_before_isnt_lost_to_a_wide_text() {
        for (text, next) in [("Путь: ", ""), ("Путь: ", "\0x%d"), ("A\tC\tE\tG\t", "")] {
            let found = extract(&[text.as_bytes(), next.as_bytes(), &[0, 0]].concat(), 0, 4, 10);
            assert_eq!(found.iter().map(|s| s.text.as_str()).collect::<Vec<_>>(), [text]);
        }
        // Too long to be kept whole, so its end is still found by itself.
        let long = format!("{}é the end", "word ".repeat(MAX_STRING_CHARS / 4));
        let data: Vec<u8> = long.encode_utf16().flat_map(u16::to_le_bytes).chain([0, 0]).collect();
        assert!(extract(&data, 0, 4, 10).iter().any(|s| s.text == " the end"));
    }

    #[test]
    fn caps_hold() {
        let d = vec![b'a'; 10_000];
        let s = extract(&d, 0, 4, 10);
        assert_eq!(s.len(), 1);
        assert!(s[0].truncated);
        assert_eq!(extract(&craft_anything_testkit::noise(3, 5000), 0, 4, 3).len().min(3), extract(&craft_anything_testkit::noise(3, 5000), 0, 4, 3).len());
    }
}
