//! What a person's own tests did before their request (R2.7, #3118).
//!
//! A project of the person's own may already have tests that fail, for reasons that have nothing
//! to do with what they asked for. Judged on their own, those tests fail every round: the builder
//! is sent to fix code it was never asked about, or the request is left looking unfinished. So
//! before the builder's first turn on a request the tests are run once, and the ones that fail
//! are kept in `inbox/own-tests-baseline.json`, a record the builder can't change. After that, a test
//! that was failing already is reported and isn't held against the build; a test that fails now
//! and didn't then still is.
//!
//! Which tests fail can only be read from a toolchain whose output names them: Rust's `cargo
//! test`, Go's `go test` and Python's pytest. For any other, and for a failure the output
//! doesn't account for (tests that don't compile, a crash, output cut short), nothing is excused:
//! the run fails as it did before, and the note says the tests were failing already.

use super::check::{OwnTestsOutcome, OwnTestsRun, last_lines};
use super::*;
use craft_anything_engine::workspace::OWN_TESTS_BASELINE;
use serde::{Deserialize, Serialize};

/// The version of the record's format.
const VERSION: u32 = 1;

/// The most minutes the run before a request may take. A suite that takes longer is cut and
/// recorded as unfinished: the person's request shouldn't wait on an hour of tests.
pub(super) const MINUTES: u64 = 10;

/// How many test names a note spells out before it says how many more there are.
const LISTED: usize = 8;

/// How a person's own tests stood before their request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Baseline {
    version: u32,
    /// The toolchain whose tests ran. A record from another one (the project moved to another
    /// language) isn't about these tests.
    toolchain: String,
    /// When it was taken, in milliseconds since 1970.
    at_ms: u64,
    /// Whether nothing unchecked has been built since it was taken: true as it is taken, false
    /// once a builder's turn starts, and true again when a round of checks holds the tests. A
    /// request that finds it false takes no new record, since what fails now may be that build's
    /// doing.
    #[serde(default)]
    settled: bool,
    #[serde(flatten)]
    state: State,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum State {
    /// Every test passed.
    Passed,
    /// Some failed. `tests` names each one (sorted) when `named`; when not, the output didn't say
    /// which, so nothing can be told apart from them later.
    Failed { tests: Vec<String>, named: bool },
    /// The tests couldn't be run to the end (they weren't started, or were cut at the time
    /// limit), so nothing is known about them.
    Unfinished { why: String },
    /// There was nothing to run: no tests, or no way to run them. The record is kept all the same,
    /// so a later request can tell that a builder has worked since.
    NoTests,
}

impl Baseline {
    /// A record taken now, with nothing built since.
    fn new(toolchain: &str, state: State) -> Baseline {
        Baseline { version: VERSION, toolchain: toolchain.to_string(), at_ms: craft_anything_engine::inbox::now_ms(), settled: true, state }
    }

    /// The record kept in a project, when it's one this version reads.
    pub(super) fn load(root: &Path) -> Option<Baseline> {
        let bytes = std::fs::read(root.join(OWN_TESTS_BASELINE)).ok()?;
        serde_json::from_slice::<Baseline>(&bytes).ok().filter(|b| b.version == VERSION)
    }

    fn save(&self, root: &Path) -> Result<(), ToolError> {
        let path = root.join(OWN_TESTS_BASELINE);
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder).map_err(|e| ToolError::io(folder.display(), e))?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| ToolError::internal(e.to_string()))?;
        craft_anything_platform::fs::write_atomic(&path, &bytes)
    }

    /// Whether a round of checks that found this holds the tests: they pass (or only old ones
    /// fail), or there are none, as there were none before. Tests that were there and no longer
    /// run aren't held.
    fn held_by(&self, outcome: OwnTestsOutcome) -> bool {
        match outcome {
            OwnTestsOutcome::Passed => true,
            OwnTestsOutcome::Skipped => self.state == State::NoTests,
            OwnTestsOutcome::Failed => false,
        }
    }

    /// Which record it is, for a kept round of checks: one judged by another record, or by none,
    /// doesn't stand.
    pub(super) fn key(&self) -> String {
        format!("{} {}", self.toolchain, self.at_ms)
    }

    /// What the run before the request found, in a sentence for the feed.
    fn said(&self) -> String {
        match &self.state {
            State::Passed => "The project's tests all pass before the build starts.".into(),
            State::Failed { tests, named: true } => {
                format!("Tests that already fail before the build starts {}. They won't be held against the build.", listed(tests))
            }
            State::Failed { .. } => format!(
                "The project's tests already fail before the build starts. {} doesn't name which, so a failure the build causes can't be told from them.",
                self.toolchain
            ),
            State::Unfinished { why } => format!("The project's tests didn't finish before the build starts, so nothing is known about them: {why}"),
            State::NoTests => "The project has no tests to run before the build starts.".into(),
        }
    }
}

/// What the run before a request found.
fn record(toolchain: &str, run: &OwnTestsRun) -> Baseline {
    let state = match run.outcome {
        OwnTestsOutcome::Skipped => State::NoTests,
        OwnTestsOutcome::Passed => State::Passed,
        OwnTestsOutcome::Failed if !run.finished => State::Unfinished { why: run.note.clone() },
        OwnTestsOutcome::Failed => match failing_tests(toolchain, &run.output) {
            Some(tests) => State::Failed { tests, named: true },
            None => State::Failed { tests: Vec::new(), named: false },
        },
    };
    Baseline::new(toolchain, state)
}

/// What a check says about a run of the tests, given the record from before the request.
/// Failures that were there already are told apart from the build's when the output names them.
pub(super) fn judge(baseline: Option<&Baseline>, toolchain: &str, run: OwnTestsRun) -> (OwnTestsOutcome, String) {
    let OwnTestsRun { outcome, note, output, finished } = run;
    let Some(before) = baseline.filter(|b| b.toolchain == toolchain) else { return (outcome, note) };
    match (outcome, &before.state) {
        (OwnTestsOutcome::Passed, State::Failed { tests, named: true }) if !tests.is_empty() => {
            (outcome, format!("{note} Failing before your request, passing now {}.", listed(tests)))
        }
        (OwnTestsOutcome::Passed, State::Failed { .. }) => (outcome, format!("{note} Some tests failed before your request; they pass now.")),
        (OwnTestsOutcome::Failed, State::Unfinished { why }) => (
            outcome,
            format!(
                "{note}\nThe tests couldn't be run to the end before your request ({why}), so a failure that was there already can't be told from this build's."
            ),
        ),
        (OwnTestsOutcome::Failed, State::Failed { tests: already, named }) => {
            let now = if *named && finished { failing_tests(toolchain, &output) } else { None };
            let Some(now) = now else {
                let why = if *named { "this run's output doesn't name which fail" } else { "their names can't be read" };
                return (
                    outcome,
                    format!("{note}\nSome tests were already failing before your request, but {why}, so every failure is treated as the build's."),
                );
            };
            let (old, new): (Vec<String>, Vec<String>) = now.into_iter().partition(|t| already.contains(t));
            if new.is_empty() {
                return (OwnTestsOutcome::Passed, format!("Nothing new fails. Already failing before your request, and still failing {}.", listed(&old)));
            }
            let kept = if old.is_empty() { String::new() } else { format!(" Already failing before it, and not held against the build {}.", listed(&old)) };
            (outcome, format!("The project's tests failed. Failing now, passing before your request {}.{kept}\n{}", listed(&new), last_lines(&output, 20)))
        }
        _ => (outcome, note),
    }
}

/// "(3): a, b, c": how many, then the first few names and how many more.
fn listed(tests: &[String]) -> String {
    let shown = tests.iter().take(LISTED).cloned().collect::<Vec<_>>().join(", ");
    match tests.len().saturating_sub(LISTED) {
        0 => format!("({}): {shown}", tests.len()),
        more => format!("({}): {shown} and {more} more", tests.len()),
    }
}

/// The failing tests a toolchain's output names, sorted, when the output accounts for every
/// failure it reports. `None` when it can't be read: a toolchain that doesn't name them, a
/// failure that isn't a test (tests that don't compile, a crash, a time limit), or output that
/// names fewer failures than it counts.
pub(super) fn failing_tests(toolchain: &str, output: &str) -> Option<Vec<String>> {
    let mut found = match toolchain {
        "Rust" => rust_failures(output)?,
        "Go" => go_failures(output)?,
        "Python" => python_failures(output)?,
        _ => return None,
    };
    found.sort();
    found.dedup();
    (!found.is_empty()).then_some(found)
}

/// `cargo test`: each failing test program lists its failures under `failures:` and sums them up
/// in `test result: FAILED. 1 passed; 2 failed; ...` (on stdout), and cargo says how to run each
/// again (`error: test failed, to rerun pass `--lib``, on stderr). The two streams reach here one
/// after the other, not interleaved, so a program's names are paired with its rerun line by
/// order: the first failing program with the first line, and so on. A name is kept with its
/// program, since two programs may each have a test of that name.
///
/// Anything that doesn't add up reads as nothing: a program's names that don't match its own
/// count, names with no summary after them, or a different number of failing programs and rerun
/// lines (a program that crashed says how to rerun it and has no list at all).
fn rust_failures(output: &str) -> Option<Vec<String>> {
    let (mut groups, mut programs, mut current) = (Vec::<Vec<String>>::new(), Vec::<&str>::new(), Vec::<String>::new());
    let mut lines = output.lines().peekable();
    while let Some(line) = lines.next() {
        let line = line.trim_end();
        if line == "failures:" {
            // The list follows at once; the block with each test's own output starts with a
            // blank line, and the names in it aren't a list.
            while let Some(name) = lines.peek().and_then(|l| l.strip_prefix("    ")).map(str::trim).filter(|n| !n.is_empty()) {
                current.push(name.to_string());
                lines.next();
            }
        } else if let Some(sum) = line.strip_prefix("test result: FAILED.") {
            let failed = sum.split(';').find_map(|part| part.trim().strip_suffix(" failed")?.parse::<usize>().ok())?;
            if failed == 0 || failed != current.len() {
                return None;
            }
            groups.push(std::mem::take(&mut current));
        } else if let Some(program) =
            ["error: test failed, to rerun pass `", "error: doctest failed, to rerun pass `"].iter().find_map(|p| line.strip_prefix(p)?.strip_suffix('`'))
        {
            programs.push(program);
        }
    }
    if !current.is_empty() || groups.is_empty() || groups.len() != programs.len() {
        return None;
    }
    Some(groups.into_iter().zip(programs).flat_map(|(names, program)| names.into_iter().map(move |name| format!("{program}: {name}"))).collect())
}

/// `go test ./...`: `--- FAIL: TestName` lines (a subtest's is indented and has its whole name,
/// `TestName/sub`; each is a failure of its own, so a new failing subtest isn't excused by its
/// parent having failed before), then `FAIL<tab>package<tab>time` for the package they belong
/// to. A package that fails with no test named (a crash, `os.Exit`, a build error) can't be
/// read, and neither can output where a test program died outside the usual way: a `panic:` or
/// `fatal error:` (a time limit among them) or the `exit status` of one that stopped itself,
/// since the tests after it never ran, or a `--- FAIL:` that doesn't start its line, which a
/// test's own unfinished output can hide. A program that was killed by a signal says so
/// (`signal: killed`, `SIGSEGV: …`). And a package's failure counts only when the testing
/// package's own `FAIL` line comes right before it: that is how a run that finished says so, and
/// a test that called `os.Exit` leaves no such line, only the package's.
fn go_failures(output: &str) -> Option<Vec<String>> {
    if output.lines().any(go_program_died) {
        return None;
    }
    let (mut found, mut waiting, mut previous) = (Vec::new(), Vec::<String>::new(), "");
    for line in output.lines() {
        let before = std::mem::replace(&mut previous, line);
        if let Some(rest) = line.trim_start().strip_prefix("--- FAIL: ") {
            waiting.push(rest.split(" (").next().unwrap_or(rest).trim().to_string());
        } else if line.contains("--- FAIL:") {
            return None;
        } else if let Some(rest) = line.strip_prefix("FAIL\t") {
            if rest.contains("[build failed]") || rest.contains("[setup failed]") || waiting.is_empty() || before != "FAIL" {
                return None;
            }
            let package = rest.split('\t').next().unwrap_or(rest).trim();
            found.extend(waiting.drain(..).map(|test| format!("{package}: {test}")));
        }
    }
    // Tests named with no package line after them: the output was cut.
    waiting.is_empty().then_some(found)
}

/// A line Go prints when a test program ended outside the usual way.
fn go_program_died(line: &str) -> bool {
    let signal = |name: &str| name.strip_prefix("SIG").is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()));
    ["panic: ", "fatal error: ", "exit status ", "signal: "].iter().any(|p| line.starts_with(p)) || line.split_once(": ").is_some_and(|(name, _)| signal(name))
}

/// pytest's short summary (`FAILED tests/test_a.py::test_x - assert ...`) and the count on its
/// last line (`2 failed, 5 passed in 0.31s`). A collection error names a file, not a test, so it
/// can't be told from a new one in the same file. A run that stopped early (`-x` or `maxfail` in
/// the project's own settings, which the command's `--maxfail=0` overrides, or an interrupt) says
/// so in a banner of `!` and counts only what it ran, so the tests it never got to can't be read.
fn python_failures(output: &str) -> Option<Vec<String>> {
    if output.lines().any(|l| l.starts_with("!!!")) {
        return None;
    }
    let mut found = Vec::new();
    for line in output.lines() {
        let Some(rest) = line.strip_prefix("FAILED ").or_else(|| line.strip_prefix("ERROR ")) else { continue };
        let id = pytest_id(rest)?;
        if !id.contains("::") {
            return None;
        }
        found.push(id.to_string());
    }
    // Two failures with one id can't be told apart later.
    let mut distinct = found.clone();
    distinct.sort();
    distinct.dedup();
    let counted = output.lines().rev().find_map(pytest_failures)?;
    (counted == found.len() && distinct.len() == found.len()).then_some(found)
}

/// The test's id at the start of a summary line, before ` - reason`. A parameter in brackets can
/// hold a ` - ` itself (`test_x[a - b]`), so only one outside the brackets ends the id; brackets
/// that don't close read as nothing.
fn pytest_id(rest: &str) -> Option<&str> {
    let mut depth = 0i32;
    for (i, c) in rest.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ' ' if depth == 0 && rest[i..].starts_with(" - ") => return Some(rest[..i].trim()),
            _ => {}
        }
    }
    (depth == 0).then(|| rest.trim())
}

/// The number of failed tests and errors on pytest's closing line, `None` for any other line.
fn pytest_failures(line: &str) -> Option<usize> {
    let (counts, seconds) = line.trim().trim_matches('=').trim().rsplit_once(" in ")?;
    if !seconds.contains('s') {
        return None;
    }
    let mut failed = None;
    for part in counts.split(", ") {
        let (n, what) = part.split_once(' ')?;
        let n = n.parse::<usize>().ok()?;
        if matches!(what, "failed" | "error" | "errors") {
            *failed.get_or_insert(0) += n;
        }
    }
    failed
}

/// Whether a run is the start of a request about the project: it has a message, or it is the
/// project's first build, whose request is in the manifest (no round of checks yet, and no
/// conversation kept from a builder that already worked on it). Any other run carries on.
pub(super) fn begins_request(ws: &Workspace, new_request: bool, kept: KeptHistory) -> bool {
    new_request || (ws.manifest.checks.is_empty() && kept == KeptHistory::default())
}

impl Worker {
    /// The record this run holds, read from the project the first time it is asked for: from
    /// then on the run has its own copy (or knows there was none), since the project's code, which
    /// the build and the tests run, can write the file.
    fn own_tests_record(&self, root: &Path) -> Option<Baseline> {
        self.kept_checks.lock().unwrap_or_else(PoisonError::into_inner).own_tests.get_or_insert_with(|| Baseline::load(root)).clone()
    }

    /// Whether the person wants their tests run before a request.
    fn baseline_wanted(&self) -> bool {
        self.engine.session().settings.build.baseline_own_tests
    }

    /// The record the checks judge by: none when the person turned it off.
    pub(super) fn own_tests_baseline(&self, root: &Path) -> Option<Baseline> {
        if self.baseline_wanted() { self.own_tests_record(root) } else { None }
    }

    /// Hold `record` for this run and keep it in the project. One that can't be kept is an error:
    /// the next request would go by what is there instead.
    fn hold_own_tests(&self, root: &Path, record: Baseline) -> Result<(), ToolError> {
        record.save(root)?;
        self.kept_checks.lock().unwrap_or_else(PoisonError::into_inner).own_tests = Some(Some(record));
        Ok(())
    }

    /// As a run on a person's own project starts, before its builder changes anything. The start
    /// of a request (`begins`) runs their tests once and keeps what failed, so the checks can tell
    /// a failure the build causes from one that was there already. A run that carries on goes by
    /// the record its request began with, unless that run of the tests was stopped before it
    /// finished and nothing has been built since: then it is made again.
    ///
    /// A record that isn't settled stays, whoever asks. A builder's turn has run since it was
    /// taken and no round has held the tests since, however that ended (a check that failed, a run
    /// that was stopped), so what fails now may be that build's doing, and a person who asks again
    /// to fix it mustn't find it excused.
    ///
    /// Tests that can't be run don't stop the build: that is what the record then says. A record
    /// that can't be written, or an old one that can't be removed when the person turned this off,
    /// does: later checks would go by the wrong one.
    pub(super) fn start_own_tests_baseline(&self, ws: &Workspace, begins: bool) -> Result<(), ToolError> {
        let kept = self.own_tests_record(&ws.root);
        if !self.baseline_wanted() {
            if begins {
                forget(&ws.root)?;
                self.kept_checks.lock().unwrap_or_else(PoisonError::into_inner).own_tests = Some(None);
            }
            return Ok(());
        }
        let cut_short = kept.as_ref().is_some_and(|b| b.settled && matches!(b.state, State::Unfinished { .. }));
        if !begins && !cut_short {
            return Ok(());
        }
        if kept.is_some_and(|b| !b.settled) {
            self.emit(RunEvent::Agent(AgentEvent::Status {
                text: "No check has held the project's tests since the last build, so this one is held to how they were before it.".into(),
            }));
            return Ok(());
        }
        let app = ws.app_dir();
        let Some(tool) = stacks::toolchain_for(&ws.manifest.stack, ws.manifest.toolchain.as_deref(), &app) else {
            return self.hold_own_tests(&ws.root, Baseline::new("", State::NoTests));
        };
        // It takes the place of the last request's record before the tests run, so a run stopped
        // here doesn't leave that one behind.
        self.hold_own_tests(&ws.root, Baseline::new(&tool.name, State::Unfinished { why: "the run was stopped".into() }))?;
        self.emit(RunEvent::Agent(AgentEvent::Status {
            text: "Running the project's own tests once before the build starts, to know which already fail…".into(),
        }));
        let run = match check::own_tests_run(&app, Some(tool), MINUTES, &CheckStop::from(&self.stop), &[]) {
            Ok(run) => run,
            Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
            Err(e) => OwnTestsRun { outcome: OwnTestsOutcome::Failed, note: e.message, output: String::new(), finished: false },
        };
        let record = record(&tool.name, &run);
        self.emit(RunEvent::Agent(AgentEvent::Status { text: record.said() }));
        self.hold_own_tests(&ws.root, record)
    }

    /// A builder's turn is about to change the project: until a round holds the tests, what fails
    /// may be its doing. Said before the turn starts, so one that is stopped leaves it said. A
    /// build that was under way before there was a record gets one that excuses nothing.
    pub(super) fn own_tests_unchecked(&self, root: &Path) -> Result<(), ToolError> {
        let record = match self.own_tests_record(root) {
            Some(record) => record,
            None if self.baseline_wanted() => Baseline::new("", State::Unfinished { why: "the build had already begun".into() }),
            None => return Ok(()),
        };
        self.hold_own_tests(root, Baseline { settled: false, ..record })
    }

    /// A round of checks found this about the person's tests. The record is written again either
    /// way: the project's code has run since, and what it may have made of the file isn't what the
    /// next request should go by. The builder's own checks in the middle of its turn settle
    /// nothing, as it goes on changing things after them.
    pub(super) fn own_tests_checked(&self, root: &Path, round: u32, outcome: OwnTestsOutcome) -> Result<(), ToolError> {
        if round == self_check::SELF_CHECK_ROUND {
            return Ok(());
        }
        match self.own_tests_record(root) {
            Some(record) => self.hold_own_tests(root, Baseline { settled: record.settled || record.held_by(outcome), ..record }),
            None => Ok(()),
        }
    }
}

/// Take away the record of an earlier request. One that is there and can't be removed is an
/// error: it would go on excusing tests this request never saw.
fn forget(root: &Path) -> Result<(), ToolError> {
    let path = root.join(OWN_TESTS_BASELINE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ToolError::io(path.display(), e).with_remediation("Remove it by hand, then try again.")),
    }
}

#[cfg(test)]
mod tests {
    use super::check::own_tests_run;
    use super::*;

    // The three outputs below are what the real tools printed (cargo 1.97, Go 1.25, pytest 9) for
    // a small project with failing tests, kept as they came.

    /// `cargo test --quiet --no-fail-fast`: two failing unit tests, a failing integration test and
    /// a failing doc-test, one passing test among them. As the check reads it: what the program
    /// printed on stdout, then what it printed on stderr.
    const CARGO: &str = r#"
running 3 tests
. 1/3
tests::negative --- FAILED
tests::carries --- FAILED

failures:

---- tests::negative stdout ----

thread 'tests::negative' (10800) panicked at src\lib.rs:12:29:
assertion `left == right` failed
  left: -1
 right: 1

---- tests::carries stdout ----

thread 'tests::carries' (5472) panicked at src\lib.rs:11:28:
assertion `left == right` failed
  left: 4
 right: 5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    tests::carries
    tests::negative

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 2 tests
. 1/2
integration_fails --- FAILED

failures:

---- integration_fails stdout ----

thread 'integration_fails' (27316) panicked at tests\more.rs:1:34:
assertion `left == right` failed
  left: 3
 right: 4
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    integration_fails

test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


running 1 test
src\lib.rs - add (line 3) --- FAILED

failures:

---- src\lib.rs - add (line 3) stdout ----
Test executable failed (exit code: 101).

stderr:

thread 'main' (35544) panicked at src\lib.rs:5:1:
assertion `left == right` failed
  left: 4
 right: 5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace



failures:
    src\lib.rs - add (line 3)

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.23s

error: test failed, to rerun pass `--lib`
error: test failed, to rerun pass `--test more`
error: doctest failed, to rerun pass `--doc`
error: 3 targets failed:
    `--lib`
    `--test more`
    `--doc`
"#;

    /// `go test ./...` over two packages, one with a failing subtest.
    const GO: &str = "--- FAIL: TestAdds (0.00s)
    main_test.go:7: 4 is not 5
--- FAIL: TestCarries (0.00s)
    --- FAIL: TestCarries/negative (0.00s)
        main_test.go:14: no
FAIL
FAIL\texample.invalid/probe\t0.363s
--- FAIL: TestOne (0.00s)
    other_test.go:7: one is not two
FAIL
FAIL\texample.invalid/probe/other\t0.359s
FAIL
";

    /// `python -m pytest -q -p no:cacheprovider` with two failing tests.
    const PYTEST: &str = "FF.                                                                      [100%]
================================== FAILURES ===================================
________________________________ test_carries _________________________________

    def test_carries():
>       assert add(2, 2) == 5
E       assert 4 == 5
E        +  where 4 = add(2, 2)

tests\\test_adds.py:6: AssertionError
________________________________ test_negative ________________________________

    def test_negative():
>       assert add(-1, 0) == 1
E       assert -1 == 1
E        +  where -1 = add(-1, 0)

tests\\test_adds.py:10: AssertionError
=========================== short test summary info ===========================
FAILED tests/test_adds.py::test_carries - assert 4 == 5
FAILED tests/test_adds.py::test_negative - assert -1 == 1
2 failed, 1 passed in 0.07s
";

    fn tests(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// The four failures in [`CARGO`], as the record keeps them.
    fn cargos() -> Vec<String> {
        tests(&["--doc: src\\lib.rs - add (line 3)", "--lib: tests::carries", "--lib: tests::negative", "--test more: integration_fails"])
    }

    #[test]
    fn the_failing_tests_are_read_from_each_toolchains_own_output() {
        assert_eq!(failing_tests("Rust", CARGO), Some(cargos()), "each with the test program it is in");
        assert_eq!(
            failing_tests("Go", GO),
            Some(tests(&[
                "example.invalid/probe/other: TestOne",
                "example.invalid/probe: TestAdds",
                "example.invalid/probe: TestCarries",
                "example.invalid/probe: TestCarries/negative"
            ])),
            "a subtest is a failure of its own, and a package is part of the name"
        );
        assert_eq!(failing_tests("Python", PYTEST), Some(tests(&["tests/test_adds.py::test_carries", "tests/test_adds.py::test_negative"])));
        assert_eq!(failing_tests("Node.js", "FAIL src/a.test.js\n"), None, "a toolchain whose output doesn't name them");
    }

    /// The same name in two test programs is two tests.
    #[test]
    fn a_test_name_in_two_test_programs_is_two_tests() {
        let both = CARGO.replace("    integration_fails\n", "    tests::carries\n").replace("integration_fails --- FAILED", "tests::carries --- FAILED");
        let found = failing_tests("Rust", &both).unwrap();
        assert!(found.contains(&"--lib: tests::carries".to_string()) && found.contains(&"--test more: tests::carries".to_string()), "{found:?}");
    }

    /// A failure the output doesn't account for is nobody's old failure.
    #[test]
    fn a_failure_that_is_not_a_named_test_is_never_read_as_one() {
        let no_compile = "error[E0425]: cannot find value `x` in this scope\nerror: could not compile `probe` (lib test) due to 1 previous error\n";
        assert_eq!(failing_tests("Rust", no_compile), None, "tests that don't compile");
        let fewer = CARGO.replace("    tests::negative\n", "");
        assert_eq!(failing_tests("Rust", &fewer), None, "the program counts two failures and names one");
        assert_eq!(failing_tests("Go", "FAIL\texample.invalid/probe [build failed]\n"), None);
        assert_eq!(failing_tests("Go", "panic: boom\nFAIL\texample.invalid/probe\t0.1s\n"), None, "a package that fails with no test named");
        assert_eq!(failing_tests("Go", "panic: test timed out after 10m0s\n--- FAIL: TestSlow (600.00s)\nFAIL\texample.invalid/probe\t600.1s\n"), None);
        assert_eq!(failing_tests("Go", "--- FAIL: TestCut (0.00s)\n"), None, "output cut before its package line");
        // What go 1.25 printed for a test that called os.Exit(1) after an old failure: the package's
        // line, and no `FAIL` of the testing package's own before it.
        let exited = "--- FAIL: TestOld (0.00s)\n    a_test.go:8: old failure\nFAIL\texample.invalid/exit\t0.447s\nFAIL\n";
        assert_eq!(failing_tests("Go", exited), None, "a test that exited the program never finished the run");
        assert_eq!(failing_tests("Go", &format!("{GO}signal: killed\n")), None, "a test program killed by a signal");
        assert_eq!(failing_tests("Go", &format!("{GO}SIGSEGV: segmentation violation\n")), None);
        let stopped = "--- FAIL: TestOld (0.00s)\nFAIL\nexit status 1\nFAIL\texample.invalid/probe\t0.1s\n";
        assert_eq!(failing_tests("Go", stopped), None, "a test that stopped the whole program, with the tests after it never run");
        assert_eq!(failing_tests("Go", &format!("{GO}panic: runtime error: index out of range\n")), None, "a named failure, then a program that panicked");
        let collection = "ERROR tests/test_adds.py\n!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!\n1 error in 0.28s\n";
        assert_eq!(failing_tests("Python", collection), None, "a file that wouldn't load names no test");
        // `pytest -x` on the project of PYTEST: one failure named, the other test never run, and a
        // summary that adds up.
        let stopped = "FAILED tests/test_adds.py::test_carries - assert 4 == 5\n!!!!!!!!!!!!!!!!!!!!!!!!!! stopping after 1 failures !!!!!!!!!!!!!!!!!!!!!!!!!!\n1 failed in 0.11s\n";
        assert_eq!(failing_tests("Python", stopped), None, "a run that stopped at its first failure never saw the rest");
        assert_eq!(failing_tests("Python", &PYTEST.replace("2 failed, 1 passed", "3 failed, 1 passed")), None, "the summary counts more than it names");
    }

    /// A parameter can hold ` - `, which also ends the id in a summary line; the id is still one.
    #[test]
    fn a_pytest_id_with_a_dash_in_its_parameter_is_one_id() {
        let summary =
            |a: &str, b: &str| format!("FAILED tests/t.py::test_x[{a}] - assert 1 == 2\nFAILED tests/t.py::test_x[{b}] - assert 1 == 2\n2 failed in 0.1s\n");
        assert_eq!(
            failing_tests("Python", &summary("a - b", "a - c")),
            Some(tests(&["tests/t.py::test_x[a - b]", "tests/t.py::test_x[a - c]"])),
            "cut at the dash in the brackets, the two would be one"
        );
        assert_eq!(failing_tests("Python", &summary("a", "a")), None, "two failures with one id can't be told apart later");
        assert_eq!(failing_tests("Python", "FAILED tests/t.py::test_x[a - b\n1 failed in 0.1s\n"), None, "brackets that don't close");
    }

    /// A subtest that fails is not excused because its parent was failing before.
    #[test]
    fn a_new_failing_subtest_is_not_excused_by_its_failing_parent() {
        let go = |subtests: &str| format!("--- FAIL: TestCarries (0.00s)\n{subtests}FAIL\nFAIL\texample.invalid/probe\t0.1s\n");
        let before = failing_tests("Go", &go("    --- FAIL: TestCarries/negative (0.00s)\n")).unwrap();
        let baseline = Baseline { toolchain: "Go".into(), ..baseline(State::Failed { tests: before, named: true }) };
        let now = go("    --- FAIL: TestCarries/negative (0.00s)\n    --- FAIL: TestCarries/carry (0.00s)\n");
        let run = OwnTestsRun { outcome: OwnTestsOutcome::Failed, note: "failed".into(), output: now, finished: true };
        let (outcome, note) = judge(Some(&baseline), "Go", run);
        assert!(outcome == OwnTestsOutcome::Failed && note.contains("TestCarries/carry"), "{note}");
        // A failure line that doesn't start its line can't be read: a test's output may run into it.
        assert_eq!(failing_tests("Go", "partial output--- FAIL: TestNew (0.00s)\nFAIL\nFAIL\texample.invalid/probe\t0.1s\n"), None);
    }

    /// A person's own project with no tests of its own, and a worker on it.
    fn own_project() -> (tempfile::TempDir, Workspace, Worker) {
        use craft_anything_engine::workspace::ExistingFiles;
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("index.html"), "<p>hi</p>").unwrap();
        let ws = Workspace::create_at(d.path(), "Mine", "Add a form", TargetRef::None, Some(ExistingFiles::Edit)).unwrap();
        let worker = super::super::tests::check_worker(&ws, false);
        (d, ws, worker)
    }

    fn one_failing() -> State {
        State::Failed { tests: tests(&["--lib: a"]), named: true }
    }

    #[test]
    fn a_request_takes_a_new_record_only_once_a_round_has_held_the_tests() {
        let (_d, ws, worker) = own_project();
        let kept = || Baseline::load(&ws.root).unwrap();
        worker.hold_own_tests(&ws.root, Baseline::new("Rust", one_failing())).unwrap();
        // A builder's turn, and then nothing that holds the tests: a run stopped before its round,
        // the builder's own check, a round they fail, one where they are gone.
        worker.own_tests_unchecked(&ws.root).unwrap();
        for found in
            [None, Some((self_check::SELF_CHECK_ROUND, OwnTestsOutcome::Passed)), Some((1, OwnTestsOutcome::Failed)), Some((2, OwnTestsOutcome::Skipped))]
        {
            if let Some((round, outcome)) = found {
                worker.own_tests_checked(&ws.root, round, outcome).unwrap();
            }
            worker.start_own_tests_baseline(&ws, true).unwrap();
            assert_eq!((kept().state, kept().settled), (one_failing(), false), "after {found:?}");
        }
        // A round holds them: a run that carries on keeps the record, and a request takes its own.
        worker.own_tests_checked(&ws.root, 3, OwnTestsOutcome::Passed).unwrap();
        worker.start_own_tests_baseline(&ws, false).unwrap();
        assert_eq!((kept().state, kept().settled), (one_failing(), true));
        worker.start_own_tests_baseline(&ws, true).unwrap();
        assert_eq!(kept().state, State::NoTests, "taken again: this project has none");
        // Where there were none before, none now is as it was.
        worker.own_tests_unchecked(&ws.root).unwrap();
        worker.own_tests_checked(&ws.root, 4, OwnTestsOutcome::Skipped).unwrap();
        assert!(kept().settled);
    }

    /// A pause while the tests run before a request must not leave their old failures to the build,
    /// and one after the builder has worked must not excuse what it did.
    #[test]
    fn a_run_of_the_tests_that_was_stopped_is_made_again_only_while_nothing_was_built() {
        let (_d, ws, worker) = own_project();
        let stopped = || Baseline::new("Rust", State::Unfinished { why: "the run was stopped".into() });
        worker.hold_own_tests(&ws.root, stopped()).unwrap();
        worker.start_own_tests_baseline(&ws, false).unwrap();
        assert_eq!(Baseline::load(&ws.root).unwrap().state, State::NoTests, "made again by the run that carries on");
        worker.hold_own_tests(&ws.root, stopped()).unwrap();
        worker.own_tests_unchecked(&ws.root).unwrap();
        for begins in [false, true] {
            worker.start_own_tests_baseline(&ws, begins).unwrap();
            assert_eq!(Baseline::load(&ws.root).unwrap().state, stopped().state, "begins={begins}");
        }
    }

    /// The project's code can write the file while a run goes on. The run goes by what it read
    /// first, a record or none, and puts the file right.
    #[test]
    fn a_run_goes_by_its_own_copy_of_the_record() {
        let forge = |ws: &Workspace| {
            let all = State::Failed { tests: tests(&["--lib: a", "--lib: b"]), named: true };
            Baseline::new("Rust", all).save(&ws.root).unwrap();
        };
        let (_d, ws, worker) = own_project();
        worker.hold_own_tests(&ws.root, Baseline::new("Rust", one_failing())).unwrap();
        worker.own_tests_unchecked(&ws.root).unwrap();
        // Written again after a round, and as a turn starts or fails.
        let after_a_round = || worker.own_tests_checked(&ws.root, 1, OwnTestsOutcome::Failed);
        let around_a_turn = || worker.own_tests_unchecked(&ws.root);
        for rewrite in [&after_a_round as &dyn Fn() -> Result<(), ToolError>, &around_a_turn] {
            forge(&ws);
            assert_eq!(worker.own_tests_baseline(&ws.root).unwrap().state, one_failing());
            rewrite().unwrap();
            let kept = Baseline::load(&ws.root).unwrap();
            assert_eq!((kept.state, kept.settled), (one_failing(), false), "the next request reads what this one held");
        }

        let (_d, ws, worker) = own_project();
        worker.start_own_tests_baseline(&ws, false).unwrap();
        forge(&ws);
        assert_eq!(worker.own_tests_baseline(&ws.root), None, "it carried on without one");
    }

    /// A build that began before there was a record (an earlier version, or this turned off) has
    /// changed the project unchecked too.
    #[test]
    fn a_build_with_no_record_leaves_one_that_excuses_nothing() {
        let (_d, ws, worker) = own_project();
        worker.engine.session().settings.build.baseline_own_tests = false;
        worker.own_tests_unchecked(&ws.root).unwrap();
        assert!(Baseline::load(&ws.root).is_none(), "turned off, nothing is written");
        worker.engine.session().settings.build.baseline_own_tests = true;
        worker.own_tests_unchecked(&ws.root).unwrap();
        worker.start_own_tests_baseline(&ws, true).unwrap();
        let kept = Baseline::load(&ws.root).unwrap();
        assert!(!kept.settled && matches!(kept.state, State::Unfinished { .. }), "{kept:?}");
    }

    #[test]
    fn turned_off_no_record_is_gone_by_and_the_next_request_takes_it_away() {
        let (d, ws, worker) = own_project();
        // A file of the person's own with the record's name isn't ours.
        let theirs = d.path().join("own-tests-baseline.json");
        std::fs::write(&theirs, "theirs").unwrap();
        worker.hold_own_tests(&ws.root, Baseline::new("Rust", one_failing())).unwrap();
        worker.engine.session().settings.build.baseline_own_tests = false;
        assert_eq!(worker.own_tests_baseline(&ws.root), None);
        worker.start_own_tests_baseline(&ws, false).unwrap();
        assert!(Baseline::load(&ws.root).is_some(), "a run that carries on changes nothing");
        worker.start_own_tests_baseline(&ws, true).unwrap();
        assert!(Baseline::load(&ws.root).is_none());
        worker.engine.session().settings.build.baseline_own_tests = true;
        assert_eq!(worker.own_tests_baseline(&ws.root), None, "nor does this run remember it");
        assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "theirs");
    }

    /// A project's first build has no message: its request is in the manifest.
    #[test]
    fn a_first_build_begins_a_request_and_one_that_carries_on_does_not() {
        let (_d, mut ws, _) = own_project();
        let none = KeptHistory::default();
        assert!(begins_request(&ws, false, none));
        for kept in [KeptHistory { in_mode: true, ..none }, KeptHistory { elsewhere: true, ..none }] {
            assert!(!begins_request(&ws, false, kept), "a builder has worked on it: {kept:?}");
        }
        ws.manifest.checks.push(CheckResult::new(CheckResult::BUILD, 1, true, "built"));
        assert!(!begins_request(&ws, false, none), "it has been checked");
        assert!(begins_request(&ws, true, KeptHistory { in_mode: true, elsewhere: true }), "a message is a request");
    }

    /// A test program that died says how to rerun it and has no list of failures at all. The old
    /// failures of the other programs can't excuse what nobody read.
    #[test]
    fn a_test_program_that_crashed_excuses_nothing() {
        let (head, rest) = CARGO.split_once("running 2 tests").unwrap();
        let (_, tail) = rest.split_once("finished in 0.00s\n").unwrap();
        let crashed = format!("{head}{tail}");
        assert!(
            crashed.contains("rerun pass `--test more`") && !crashed.contains("integration_fails"),
            "the integration tests' output is gone, as if they aborted"
        );
        assert_eq!(failing_tests("Rust", &crashed), None);
        let before = baseline(State::Failed { tests: cargos(), named: true });
        assert_eq!(judge(Some(&before), "Rust", failed_with(&crashed)).0, OwnTestsOutcome::Failed, "still the build's");
    }

    /// The check gets stdout, then stderr; a terminal shows them as they happened. The same
    /// failures read the same either way.
    #[test]
    fn the_same_failures_are_read_whether_or_not_the_streams_are_interleaved() {
        let one = "failures:\n    a::one\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let two = "failures:\n    two\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
        let (lib, test) = ("error: test failed, to rerun pass `--lib`\n", "error: test failed, to rerun pass `--test t`\n");
        let expected = Some(tests(&["--lib: a::one", "--test t: two"]));
        assert_eq!(failing_tests("Rust", &format!("{one}{lib}{two}{test}")), expected, "interleaved");
        assert_eq!(failing_tests("Rust", &format!("{one}{two}{lib}{test}")), expected, "one stream after the other");
    }

    fn baseline(state: State) -> Baseline {
        Baseline { version: VERSION, toolchain: "Rust".into(), at_ms: 1, settled: false, state }
    }

    fn failed_with(output: &str) -> OwnTestsRun {
        OwnTestsRun {
            outcome: OwnTestsOutcome::Failed,
            note: format!("The project's tests failed:\n{}", last_lines(output, 20)),
            output: output.into(),
            finished: true,
        }
    }

    fn passed() -> OwnTestsRun {
        OwnTestsRun { outcome: OwnTestsOutcome::Passed, note: "`cargo test` passed.".into(), output: String::new(), finished: true }
    }

    fn already_failing() -> Baseline {
        baseline(State::Failed { tests: cargos(), named: true })
    }

    #[test]
    fn tests_that_failed_before_the_request_are_not_held_against_the_build() {
        let (outcome, note) = judge(Some(&already_failing()), "Rust", failed_with(CARGO));
        assert_eq!(outcome, OwnTestsOutcome::Passed, "nothing new fails: {note}");
        assert!(note.starts_with("Nothing new fails") && note.contains("--lib: tests::carries"), "the person still sees them: {note}");
    }

    #[test]
    fn a_test_that_fails_now_and_did_not_before_is_the_builds() {
        let before = baseline(State::Failed { tests: tests(&["--lib: tests::carries"]), named: true });
        let (outcome, note) = judge(Some(&before), "Rust", failed_with(CARGO));
        assert_eq!(outcome, OwnTestsOutcome::Failed);
        let (new, kept) = note.split_once("Already failing before it").expect("the old one is said apart");
        assert!(new.contains("(3): --doc:") && new.contains("--lib: tests::negative") && new.contains("--test more: integration_fails"), "{note}");
        assert!(!new.contains("--lib: tests::carries") && kept.contains("(1): --lib: tests::carries"), "the old one isn't blamed: {note}");
        assert!(note.contains("test result: FAILED"), "the end of the output is still there for the builder: {note}");
    }

    #[test]
    fn without_a_record_that_fits_every_failure_counts_as_before() {
        let run = || failed_with(CARGO);
        let plain = run().note;
        assert_eq!(judge(None, "Rust", run()), (OwnTestsOutcome::Failed, plain.clone()), "no record");
        assert_eq!(judge(Some(&baseline(State::Passed)), "Rust", run()), (OwnTestsOutcome::Failed, plain.clone()), "everything passed before");
        assert_eq!(judge(Some(&already_failing()), "Go", run()), (OwnTestsOutcome::Failed, plain), "a record of another toolchain's tests");
    }

    #[test]
    fn what_cannot_be_told_apart_is_said_and_still_fails() {
        let (outcome, note) = judge(Some(&baseline(State::Failed { tests: Vec::new(), named: false })), "Rust", failed_with(CARGO));
        assert_eq!(outcome, OwnTestsOutcome::Failed);
        assert!(note.contains("already failing before your request") && note.contains("their names can't be read"), "{note}");
        let (outcome, note) = judge(Some(&already_failing()), "Rust", failed_with("error: could not compile `probe` (lib test)\n"));
        assert_eq!(outcome, OwnTestsOutcome::Failed, "tests that no longer compile aren't an old failure: {note}");
        let (outcome, note) = judge(Some(&baseline(State::Unfinished { why: "cut at 10 minutes".into() })), "Rust", failed_with(CARGO));
        assert!(outcome == OwnTestsOutcome::Failed && note.contains("cut at 10 minutes"), "{note}");
        let cut = OwnTestsRun { finished: false, ..failed_with("") };
        assert_eq!(judge(Some(&already_failing()), "Rust", cut).0, OwnTestsOutcome::Failed, "a run that couldn't be made excuses nothing");
    }

    #[test]
    fn tests_that_pass_now_are_said_to_have_been_failing() {
        let (outcome, note) = judge(Some(&already_failing()), "Rust", passed());
        assert!(outcome == OwnTestsOutcome::Passed && note.contains("Failing before your request, passing now (4):"), "{note}");
        let skipped = OwnTestsRun { outcome: OwnTestsOutcome::Skipped, note: "No tests ran.".into(), output: String::new(), finished: true };
        assert_eq!(judge(Some(&already_failing()), "Rust", skipped), (OwnTestsOutcome::Skipped, "No tests ran.".into()));
    }

    #[test]
    fn the_record_says_what_the_run_before_the_request_found() {
        assert_eq!(record("Rust", &passed()).state, State::Passed);
        let found = record("Rust", &failed_with(CARGO)).state;
        assert!(matches!(&found, State::Failed { tests, named: true } if *tests == cargos()), "{found:?}");
        let unnamed = record("Node.js", &failed_with("FAIL src/a.test.js\n")).state;
        assert!(matches!(unnamed, State::Failed { named: false, .. }), "{unnamed:?}");
        let cut = record("Rust", &OwnTestsRun { finished: false, note: "Couldn't run the tests: stopped".into(), ..failed_with("") }).state;
        assert!(matches!(&cut, State::Unfinished { why } if why.contains("stopped")), "a run that couldn't be made is not a failing test: {cut:?}");
        let none = OwnTestsRun { outcome: OwnTestsOutcome::Skipped, note: String::new(), output: String::new(), finished: true };
        assert_eq!(record("Rust", &none).state, State::NoTests, "nothing to run is still recorded, so a later build can't pass for old");
    }

    #[test]
    fn the_record_is_kept_in_the_project_and_read_back() {
        let d = tempfile::tempdir().unwrap();
        assert!(Baseline::load(d.path()).is_none());
        let kept = already_failing();
        kept.save(d.path()).unwrap();
        assert_eq!(Baseline::load(d.path()), Some(kept));
        let on_disk: serde_json::Value = serde_json::from_slice(&std::fs::read(d.path().join(OWN_TESTS_BASELINE)).unwrap()).unwrap();
        assert!(on_disk["state"] == "failed" && on_disk["named"] == true && on_disk["tests"].is_array(), "{on_disk}");
        std::fs::write(d.path().join(OWN_TESTS_BASELINE), br#"{"version":99,"toolchain":"Rust","at_ms":1,"state":"passed"}"#).unwrap();
        assert!(Baseline::load(d.path()).is_none(), "a newer format isn't guessed at");
        std::fs::write(d.path().join(OWN_TESTS_BASELINE), b"not json").unwrap();
        assert!(Baseline::load(d.path()).is_none(), "a damaged record is no record");
        forget(d.path()).unwrap();
        assert!(!d.path().join(OWN_TESTS_BASELINE).exists());
        forget(d.path()).unwrap();
        // One that is there and can't be removed isn't passed over: it would go on excusing tests.
        std::fs::create_dir(d.path().join(OWN_TESTS_BASELINE)).unwrap();
        assert!(forget(d.path()).is_err());
    }

    #[test]
    fn the_names_in_a_note_are_cut_after_a_few() {
        let many: Vec<String> = (1..=11).map(|n| format!("t{n:02}")).collect();
        assert_eq!(listed(&many), "(11): t01, t02, t03, t04, t05, t06, t07, t08 and 3 more");
        assert_eq!(listed(&many[..2]), "(2): t01, t02");
    }

    /// The whole thing with the real `cargo`, on a project made in a temp folder and built there:
    /// failures that are there at the start, a new one, a fix, and tests that stop compiling.
    #[test]
    #[ignore = "requires cargo on PATH; builds and runs a tiny crate that has no dependencies"]
    fn a_real_cargo_projects_old_failures_are_told_from_new_ones() {
        let temp = tempfile::tempdir().unwrap();
        let (app, target) = (temp.path().join("app"), temp.path().join("target"));
        std::fs::create_dir_all(app.join("src")).unwrap();
        let env = [("CARGO_TARGET_DIR", target.as_os_str())];
        std::fs::write(app.join("Cargo.toml"), "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
        let project = |carries: i32, negative: i32, fine: i32| {
            let lib = format!(
                "pub fn add(a: i32, b: i32) -> i32 {{ a + b }}\n#[cfg(test)]\nmod tests {{\n    use super::*;\n    #[test] fn carries() {{ assert_eq!(add(2, 2), {carries}); }}\n    #[test] fn negative() {{ assert_eq!(add(-1, 0), {negative}); }}\n    #[test] fn fine() {{ assert_eq!(add(1, 1), {fine}); }}\n}}\n"
            );
            std::fs::write(app.join("src/lib.rs"), lib).unwrap();
        };
        let tool = stacks::toolchain_in(&app).expect("Cargo.toml names the Rust toolchain");
        assert_eq!(tool.name, "Rust");
        let run = |tool| own_tests_run(&app, Some(tool), 10, &CheckStop::default(), &env).unwrap();

        // Two tests fail before the request.
        project(5, 1, 2);
        let before = run(tool);
        assert!(before.outcome == OwnTestsOutcome::Failed && before.finished, "{}", before.note);
        let kept = record(&tool.name, &before);
        assert_eq!(kept.state, State::Failed { tests: tests(&["--lib: tests::carries", "--lib: tests::negative"]), named: true });
        // The build leaves them alone: nothing new fails, so the check passes and says what fails.
        let (outcome, note) = judge(Some(&kept), "Rust", run(tool));
        assert!(outcome == OwnTestsOutcome::Passed && note.contains("Nothing new fails") && note.contains("tests::negative"), "{note}");
        // The build breaks a third test: that one is the build's, and the other two are said apart.
        project(5, 1, 3);
        let (outcome, note) = judge(Some(&kept), "Rust", run(tool));
        assert!(outcome == OwnTestsOutcome::Failed && note.contains("(1): --lib: tests::fine") && note.contains("Already failing before it"), "{note}");
        // It fixes one of the two, and the other remains.
        project(5, -1, 2);
        let (outcome, note) = judge(Some(&kept), "Rust", run(tool));
        assert!(outcome == OwnTestsOutcome::Passed && note.contains("Nothing new fails") && note.contains("(1): --lib: tests::carries"), "{note}");
        // Everything passes now.
        project(4, -1, 2);
        let (outcome, note) = judge(Some(&kept), "Rust", run(tool));
        assert!(outcome == OwnTestsOutcome::Passed && note.contains("Failing before your request, passing now (2):"), "{note}");
        // The tests stop compiling: that isn't an old failure, and nothing is excused.
        std::fs::write(app.join("src/lib.rs"), "#[cfg(test)]\nmod tests {\n    #[test] fn broken() { let _: i32 = \"x\"; }\n}\n").unwrap();
        let (outcome, note) = judge(Some(&kept), "Rust", run(tool));
        assert!(outcome == OwnTestsOutcome::Failed && note.contains("doesn't name which fail"), "{note}");
    }
}
