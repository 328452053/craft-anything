//! Logs of failed runs, one file each, to open and inspect when something goes wrong: what ran,
//! what it printed, and what we made of it. They stay on this computer, readable only by its
//! owner. The person's message is never written, and secret-looking flags are masked
//! ([`craft_anything_platform::process::printable_command`]).

use crate::journal::scrubbed_line;
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::process::TAIL_KEEP;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Logs kept; the oldest go first.
const KEEP: usize = 50;
/// The most of each output stream kept in a log.
const MAX_STREAM_BYTES: usize = 256 * 1024;
const HIDDEN: &str = "[hidden]";
/// Marks where a run's output was cut in a log.
const CUT_NOTE: &str = "\n[... output left out here ...]\n";

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The folder for failure logs inside a config folder.
pub fn dir_in(config_dir: &Path) -> PathBuf {
    config_dir.join("logs")
}

/// Everything known about a failed run.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// What failed, in words.
    pub what: String,
    /// What ran, with the person's message left out.
    pub command: String,
    /// A command that tests the program without a message.
    pub check: String,
    /// What we made of it.
    pub diagnosis: Option<String>,
    /// The error, when the program didn't run to an exit code.
    pub error: Option<String>,
    pub cwd: Option<PathBuf>,
    pub exit_code: Option<i32>,
    pub duration: Option<Duration>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Credential values the run was given (a key sent to the agent). They are hidden wherever they
    /// appear in the log, whatever shape they have.
    pub known_secrets: Vec<String>,
}

/// `text` with the known credential values hidden, and what looks like a credential by its form.
/// Line breaks and spacing stay as they were. Use it for any agent output, error or command text
/// that is written to a log or shown to the person.
///
/// Both kinds are found in the original text before either is replaced, so one pass can't break
/// the other: replacing a known value first would rewrite a label such as `password` and hide the
/// value after it from the form check. A word that holds a known value and is also secret by its
/// form is hidden whole, so its label goes with it.
pub fn scrubbed(text: &str, known_secrets: &[String]) -> String {
    // Every nonempty value we were given is hidden, whatever its length: we were told it is a
    // credential, and that outranks the chance of hiding ordinary text. A very short one (a single
    // character) can therefore mangle a log; that is the price of never leaking a short key. Empty
    // values are dropped, since an empty pattern would match between every character.
    let known: Vec<&str> = known_secrets.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).collect();
    // Which bytes of `text` are a known value. Overlapping occurrences count too, so "aa" in "aaa"
    // hides all three bytes.
    let mut known_bytes = vec![false; text.len()];
    for secret in known {
        let mut from = 0;
        while let Some(at) = text[from..].find(secret) {
            let start = from + at;
            known_bytes[start..start + secret.len()].fill(true);
            from = start + text[start..].chars().next().map_or(1, char::len_utf8);
        }
    }
    // The form check runs on the original words, so labels are as the program wrote them. Its words
    // line up one for one with the input's, since it only changes text inside a word.
    let shaped = scrubbed_line(text);
    let shaped_words: Vec<&str> = shaped.split_whitespace().collect();
    let words = word_ranges(text);
    if shaped_words.len() != words.len() {
        // Can't happen, but if it did, hiding everything is the safe answer.
        return HIDDEN.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (range, shaped_word) in words.iter().zip(shaped_words) {
        out.push_str(&text[at..range.start]);
        let word = &text[range.clone()];
        let mask = &known_bytes[range.clone()];
        if !mask.contains(&true) {
            out.push_str(shaped_word);
        } else if shaped_word != word {
            // A known value inside a word the form check also changed: the whole word goes.
            out.push_str(HIDDEN);
        } else {
            push_masked(&mut out, word, mask);
        }
        at = range.end;
    }
    out.push_str(&text[at..]);
    out
}

/// The byte ranges of the whitespace-separated words in `text`.
fn word_ranges(text: &str) -> Vec<Range<usize>> {
    let mut words = Vec::new();
    let mut start = None;
    for (i, c) in text.char_indices() {
        match (c.is_whitespace(), start) {
            (false, None) => start = Some(i),
            (true, Some(s)) => {
                words.push(s..i);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        words.push(s..text.len());
    }
    words
}

/// `word` with each run of masked bytes replaced by one [`HIDDEN`]. `mask` has one entry per byte of
/// `word`; masked runs begin and end on character boundaries.
fn push_masked(out: &mut String, word: &str, mask: &[bool]) {
    let mut in_run = false;
    for (i, c) in word.char_indices() {
        if mask[i] {
            if !in_run {
                out.push_str(HIDDEN);
                in_run = true;
            }
        } else {
            out.push(c);
            in_run = false;
        }
    }
}

/// The bytes a run keeps for its log: its head (`start`) and, once the output passed the capture's
/// cap, its last bytes (`end`). What lay between them was dropped before anything could hide it. A
/// known value that straddled that cut is therefore hidden at both ends of what is kept: the part
/// that ends the head, and the part that starts the tail, since neither can be matched whole now.
pub fn kept_output(start: &[u8], end: &[u8], known_secrets: &[String]) -> Vec<u8> {
    if end.len() < TAIL_KEEP {
        // Nothing was dropped, so the two are one stream, which `scrubbed` hides whole.
        return [start, end].concat();
    }
    let start = hide_cut_start(start, known_secrets);
    let end = hide_cut_end(end, known_secrets);
    [start.as_slice(), CUT_NOTE.as_bytes(), end.as_slice()].concat()
}

/// The known values as `scrubbed` matches them: trimmed, and without empty ones.
fn known_values(known: &[String]) -> impl Iterator<Item = &[u8]> {
    known.iter().map(|k| k.trim().as_bytes()).filter(|k| !k.is_empty())
}

/// `start` with a known value's prefix hidden where it runs on into the cut. Whole values are
/// left for [`scrubbed`], which hides them together with what is secret by its form: replacing
/// a whole value here first would break that check (`password=<known>.extra` would become
/// `password=[hidden].extra`, and the suffix would survive). A prefix at the cut is replaced
/// before the form check, which then hides the whole value it labels.
fn hide_cut_start(start: &[u8], known: &[String]) -> Vec<u8> {
    let mut mask = vec![false; start.len()];
    for k in known_values(known) {
        // A prefix of the value that ends the head is the start of an occurrence cut off by it.
        for n in 1..=k.len() {
            if start.ends_with(&k[..n]) {
                mask[start.len() - n..].fill(true);
            }
        }
    }
    expand_mask_to_words(start, &mut mask);
    replace_masked_bytes(start, &mask)
}

/// `end` with a known value's suffix hidden where it runs back into the cut. As in
/// [`hide_cut_start`], whole values are left for [`scrubbed`].
fn hide_cut_end(end: &[u8], known: &[String]) -> Vec<u8> {
    let mut mask = vec![false; end.len()];
    for k in known_values(known) {
        // A suffix of the value at the start of the tail is the end of an occurrence the cut split.
        for n in 1..=k.len() {
            if end.starts_with(&k[k.len() - n..]) {
                mask[..n].fill(true);
            }
        }
    }
    expand_mask_to_words(end, &mut mask);
    replace_masked_bytes(end, &mask)
}

/// Widen each masked run to the whole word holding it. A fragment at the cut can overlap a
/// whole value just inside it (`ababa` for `abab`), whose unmasked start would show; and a
/// labelled value replaced in part (`password=[hidden].extra`) would leave its suffix for the
/// form check to miss. The word goes whole instead.
fn expand_mask_to_words(bytes: &[u8], mask: &mut [bool]) {
    let mut i = 0;
    while i < bytes.len() {
        if !mask[i] {
            i += 1;
            continue;
        }
        let mut start = i;
        while start > 0 && !bytes[start - 1].is_ascii_whitespace() {
            start -= 1;
        }
        let mut end = i;
        while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
            end += 1;
        }
        mask[start..end].fill(true);
        i = end;
    }
}

/// `bytes` with each run of masked bytes replaced by one [`HIDDEN`].
fn replace_masked_bytes(bytes: &[u8], mask: &[bool]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_run = false;
    for (&b, &masked) in bytes.iter().zip(mask) {
        if masked {
            if !in_run {
                out.extend_from_slice(HIDDEN.as_bytes());
                in_run = true;
            }
        } else {
            out.push(b);
            in_run = false;
        }
    }
    out
}

/// A captured stream's head and, when more was printed than its cap, its kept end, with the known
/// values hidden in each. The cut between them is handled as [`kept_output`] handles it, so a value
/// that straddles it is hidden whole, not left as a fragment. An end that is empty means nothing was
/// cut, and the head is the whole stream.
pub fn scrubbed_parts(start: &[u8], end: &[u8], known_secrets: &[String]) -> (Vec<u8>, Vec<u8>) {
    if end.is_empty() {
        return (scrubbed(&String::from_utf8_lossy(start), known_secrets).into_bytes(), Vec::new());
    }
    let start = hide_cut_start(start, known_secrets);
    let end = hide_cut_end(end, known_secrets);
    (scrubbed(&String::from_utf8_lossy(&start), known_secrets).into_bytes(), scrubbed(&String::from_utf8_lossy(&end), known_secrets).into_bytes())
}

fn stream(name: &str, bytes: &[u8], known_secrets: &[String]) -> String {
    if bytes.is_empty() {
        return format!("--- {name}: empty ---\n");
    }
    // Hidden before the cut, so a secret that straddles it can't be left half-shown.
    let text = scrubbed(&String::from_utf8_lossy(bytes), known_secrets);
    let mut start = text.len().saturating_sub(MAX_STREAM_BYTES);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let kept = text.get(start..).unwrap_or_default();
    let note = if start > 0 { format!(" (the last {} of {} bytes kept)", text.len() - start, text.len()) } else { String::new() };
    format!("--- {name}{note} ---\n{kept}\n")
}

fn render(r: &Report, date: &str, time: &str) -> String {
    let known = &r.known_secrets;
    let mut s = format!("Craft Anything {} failure log\nWhen: {date} {time} UTC\nWhat: {}\n", env!("CARGO_PKG_VERSION"), scrubbed(&r.what, known));
    if let Some(d) = &r.diagnosis {
        s.push_str(&format!("Diagnosis: {}\n", scrubbed(d, known)));
    }
    if let Some(e) = &r.error {
        s.push_str(&format!("Error: {}\n", scrubbed(e, known)));
    }
    if let Some(c) = r.exit_code {
        s.push_str(&format!("Exit code: {c}\n"));
    }
    if let Some(d) = r.duration {
        s.push_str(&format!("Ran for: {:.1} s\n", d.as_secs_f64()));
    }
    if let Some(c) = &r.cwd {
        s.push_str(&format!("Working folder: {}\n", c.display()));
    }
    s.push_str(&format!("\nTo test the program:\n{}\n\nWhat ran (the message is left out):\n{}\n\n", scrubbed(&r.check, known), scrubbed(&r.command, known)));
    s.push_str(&stream("stderr", &r.stderr, known));
    s.push('\n');
    s.push_str(&stream("stdout", &r.stdout, known));
    s
}

/// Write a log into `dir`, creating it, and return its path. Removes the oldest beyond [`KEEP`].
pub fn write(dir: &Path, report: &Report) -> Result<PathBuf, ToolError> {
    std::fs::create_dir_all(dir).map_err(|e| ToolError::new(ErrorCode::FileError, format!("Couldn't create the log folder {}: {e}", dir.display())))?;
    let (_, date, time) = crate::journal::now_utc();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = format!("agent-{date}-{}-{}-{n}.log", time.replace(':', ""), std::process::id());
    let path = dir.join(name);
    craft_anything_platform::write_atomic_private(&path, render(report, &date, &time).as_bytes())?;
    prune(dir, KEEP);
    Ok(path)
}

/// Failing to tidy up never fails the run; the next write tries again.
fn prune(dir: &Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut logs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log") && p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("agent-")))
        .collect();
    // Names start with the date and time, so they sort oldest first.
    logs.sort();
    for old in logs.iter().take(logs.len().saturating_sub(keep)) {
        if let Err(e) = std::fs::remove_file(old) {
            log::warn!("couldn't remove the old log {}: {e}", old.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_value_inside_a_labelled_word_hides_the_whole_value_in_kept_output() {
        // Replacing the known value before the form check would leave `.EXTRA-SECRET`
        // showing; both masks are found on the original text instead.
        let known = vec!["SYNTH-KNOWN-VALUE-7".to_string()];
        let (head, tail) = scrubbed_parts(b"password=SYNTH-KNOWN-VALUE-7.EXTRA-SECRET done", b"tail", &known);
        let head = String::from_utf8(head).unwrap();
        assert!(!head.contains("EXTRA-SECRET") && !head.contains("SYNTH"), "{head}");
        assert_eq!(tail, b"tail");
        // A value split by the cut is hidden at both ends.
        let (head, tail) = scrubbed_parts(b"password=SYNTH-KNOWN", b"-VALUE-7.EXTRA done", &known);
        let (head, tail) = (String::from_utf8(head).unwrap(), String::from_utf8(tail).unwrap());
        assert!(!head.contains("SYNTH") && !tail.contains("VALUE-7"), "{head} / {tail}");
    }

    #[test]
    fn a_log_holds_what_is_known_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let report = Report {
            what: "X".into(),
            command: "x --go".into(),
            check: "x --version".into(),
            exit_code: Some(2),
            stderr: b"boom".to_vec(),
            ..Default::default()
        };
        let path = write(&dir.path().join("logs"), &report).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for part in ["What: X", "Exit code: 2", "x --go", "x --version", "boom", "--- stdout: empty ---"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn long_output_keeps_its_end_and_says_so() {
        let mut out = vec![b'a'; MAX_STREAM_BYTES + 10];
        out.extend_from_slice(b"the end");
        let s = stream("stderr", &out, &[]);
        assert!(s.ends_with("the end\n") && s.contains("the last") && s.len() < MAX_STREAM_BYTES + 100);
    }

    /// Synthetic markers in a run's output, error and command never reach the log; ordinary
    /// diagnostic text does. The markers are not real credentials.
    #[test]
    fn a_log_hides_credentials_and_keeps_the_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        // The token-shaped markers are joined at run time, so no literal in this file looks like a
        // real credential to a secret scanner. The values the log is checked for are the same.
        let bearer = ["SYNTH", "BEARER", "9"].join("-");
        let assign = ["SYNTH", "ASSIGN", "10"].join("-");
        let url_token = ["ghp", "SYNTHURL11abcdef"].join("_");
        let known = vec!["SYNTH-KNOWN-VALUE-7".to_string()];
        let report = Report {
            what: "Agent (Synth)".into(),
            command: "agent --token SYNTH-FLAG-VALUE-8 run".into(),
            check: "agent --version".into(),
            error: Some(format!("request refused: Authorization: Bearer {bearer}")),
            exit_code: Some(1),
            stderr: format!("auth failed for SYNTH-KNOWN-VALUE-7\nAPI_KEY={assign}\nwarning: tokens: 12 used\nmissing file src/main.rs:4").into_bytes(),
            stdout: format!("clone https://user:{url_token}@git.example.test/x.git\nbuild finished").into_bytes(),
            known_secrets: known,
            ..Default::default()
        };
        let path = write(&dir.path().join("logs"), &report).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for marker in ["SYNTH-KNOWN-VALUE-7", "SYNTH-FLAG-VALUE-8", bearer.as_str(), assign.as_str(), url_token.as_str()] {
            assert!(!text.contains(marker), "{marker} reached the log: {text}");
        }
        for kept in ["warning: tokens: 12 used", "missing file src/main.rs:4", "build finished", "Exit code: 1", "agent --version"] {
            assert!(text.contains(kept), "{kept} was lost: {text}");
        }
    }

    #[test]
    fn known_values_are_hidden_longest_first_whatever_their_length() {
        let known = vec!["abc".to_string(), "SYNTH-LONG-KEY-12".to_string(), "SYNTH-LONG".to_string()];
        let out = scrubbed("a SYNTH-LONG-KEY-12 b abc c", &known);
        assert_eq!(out, "a [hidden] b [hidden] c", "the long value is hidden whole, and so is the short one");
        assert_eq!(scrubbed("a\n  b", &[]), "a\n  b", "line breaks and spacing are kept");
        let empty = vec![String::new(), "  ".to_string()];
        assert_eq!(scrubbed("a b", &empty), "a b", "an empty value is not a pattern that matches everywhere");
    }

    /// A known value that sits inside a label must not stop the label's value from being hidden, and
    /// the label is left whole or hidden whole. The value is synthetic.
    #[test]
    fn a_known_value_in_a_label_still_hides_the_value_after_it() {
        let out = scrubbed("password=SYNTHETICVALUE", &["a".to_string()]);
        assert!(!out.contains("SYNTHETICVALUE"), "the value was shown: {out}");
        assert!(out.contains("password") || !out.contains("ssword"), "the label was broken without being hidden: {out}");
    }

    /// The other way round: a known value that runs into a word the form check hides still stops
    /// the value on the far side of it. The values are synthetic.
    #[test]
    fn a_known_value_that_straddles_a_shaped_word_is_hidden_whole() {
        let out = scrubbed("token=SYNTH-K1 SYNTH-K2 end", &["SYNTH-K1 SYNTH-K2".to_string()]);
        assert!(!out.contains("SYNTH-K"), "a part of the known value was shown: {out}");
        assert!(out.ends_with(" end"), "the text after it was lost: {out}");
    }

    /// Occurrences that overlap are all hidden, not only the first of each run.
    #[test]
    fn overlapping_known_values_are_all_hidden() {
        let out = scrubbed("aaa b", &["aa".to_string()]);
        assert!(!out.contains('a'), "an overlapping part was shown: {out}");
        assert!(out.ends_with(" b"), "the other word was lost: {out}");
    }

    /// A long run's output is kept as its head and its last bytes, and what lay between them is cut
    /// before the log is written. A known value that the cut splits must not survive as either part,
    /// and the ordinary output on both sides of it stays. The value is synthetic.
    #[test]
    fn a_known_value_split_by_the_output_cut_is_absent_from_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let key = "SYNTH-SPLIT-KEY-7".to_string();
        // The head ends with the key's first bytes, the cut drops its middle, and the tail starts with its last.
        let start = b"diagnostic one\nSYNTH-SPLIT-";
        let end = format!("KEY-7 and then diagnostic two\n{}", "x".repeat(TAIL_KEEP));
        let report =
            Report { what: "X".into(), stdout: kept_output(start, end.as_bytes(), std::slice::from_ref(&key)), known_secrets: vec![key], ..Default::default() };
        let path = write(&dir.path().join("logs"), &report).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for part in ["SYNTH-SPLIT", "KEY-7"] {
            assert!(!text.contains(part), "{part} reached the log: {text}");
        }
        assert!(text.contains("diagnostic one") && text.contains("and then diagnostic two"), "ordinary output was lost: {text}");
    }

    /// A whole known value at the head's edge is hidden whole, and the fragment that runs into the
    /// cut goes with it. Matching only the fragment would leave the start of the value showing.
    #[test]
    fn a_whole_value_at_the_head_edge_is_hidden_with_its_fragment() {
        let out = String::from_utf8_lossy(&hide_cut_start(b"ordinary ababa", &["abab".to_string()])).into_owned();
        assert!(out.starts_with("ordinary "), "the ordinary text was lost: {out}");
        assert!(!out.contains("ab"), "a part of the known value was shown: {out}");
    }

    /// The same at the tail's edge: a whole value that begins the tail, with a fragment after it.
    #[test]
    fn a_whole_value_at_the_tail_edge_is_hidden_with_its_fragment() {
        let out = String::from_utf8_lossy(&hide_cut_end(b"babab end", &["abab".to_string()])).into_owned();
        assert!(out.ends_with(" end"), "the text after it was lost: {out}");
        assert!(!out.contains("ab"), "a part of the known value was shown: {out}");
    }

    #[test]
    fn old_logs_are_removed_and_other_files_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            std::fs::write(dir.path().join(format!("agent-2026-01-0{i}.log")), "").unwrap();
        }
        std::fs::write(dir.path().join("notes.log"), "").unwrap();
        prune(dir.path(), 2);
        let mut left: Vec<String> = std::fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, ["agent-2026-01-03.log", "agent-2026-01-04.log", "notes.log"]);
    }
}
