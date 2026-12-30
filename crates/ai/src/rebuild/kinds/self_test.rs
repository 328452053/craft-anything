//! A game that draws isn't yet a game that plays: a first slice can draw a level with no player
//! in it. The brief asks every game for a `--self-test <file.json>` option (play the core loop
//! with scripted input, measure it from the game's own state, save the results, exit), and
//! [`SelfTestCheck`] holds the build to it: it starts the finished game that way after the
//! screenshot check, and the game isn't ready until every step of the core loop passes.

use super::screenshot::{NO_PROGRAM, OwnRun, run_with};
use super::*;
use craft_anything_engine::self_test::{SELF_TEST_VERSION as VERSION, SelfTestReport as Report};
use craft_anything_engine::workspace::Claim;

/// What every game brief asks for, so the check can see the core loop played.
pub const SELF_TEST_CONTRACT: &str = "Give the game a `--self-test <file.json>` option too: start a game the way a player would, drive the player with scripted input for a few seconds, measure from the game's own state whether each step of the core loop works, save the results to that file and exit: {\"version\": 1, \"steps\": [{\"step\": \"move\", \"passed\": true, \"detail\": \"walked 3.1 m forward\"}, {\"step\": \"act\", \"passed\": true, \"detail\": \"fired 5 shots, 2 hit\"}, {\"step\": \"hud\", \"passed\": true, \"detail\": \"health, ammo and the objective are drawn\"}]}. \"move\": the player (or what they steer) moves; \"act\": their main action works (firing, mining, jumping, eating…); \"hud\": the on-screen information the original shows (score, health, ammo…) is drawn. If the original has no such step (a non-game program: nothing moves, no on-screen information), record that step with \"applicable\": false and a detail saying why, instead of inventing a feature or faking a pass; at least one step must apply and pass. Craft Anything runs it after each build, and the game isn't ready until every applicable step passes.";

/// The core loop, as the steps a self-test must pass: (step, what it shows).
const CORE_LOOP: [(&str, &str); 3] = [("move", "the player moves"), ("act", "the player's main action works"), ("hud", "the on-screen information is drawn")];

pub struct SelfTestCheck;

impl SelfTestCheck {
    pub const ID: &'static str = "game-self-test";
}

impl Check for SelfTestCheck {
    fn id(&self) -> &'static str {
        Self::ID
    }

    fn run(&self, cx: &mut CheckCx) -> Result<CheckResult, ToolError> {
        let round = cx.round;
        let file = cx.ws.checks_dir().join(format!("round-{round}")).join("self-test.json");
        let (passed, note, claims) = match run_with(cx, "--self-test", &file)? {
            OwnRun::NoProgram => (false, NO_PROGRAM.to_string(), Vec::new()),
            OwnRun::NoFile(why) => (false, format!("The game didn't save a report with --self-test.{why} {SELF_TEST_CONTRACT}"), Vec::new()),
            OwnRun::Saved { bytes, .. } => {
                let (passed, note) = verdict(&bytes);
                (passed, note, claims(&bytes))
            }
        };
        let artifacts = file.strip_prefix(&cx.ws.root).ok().map(Path::to_path_buf).filter(|_| file.is_file()).into_iter().collect();
        Ok(CheckResult { artifacts, claims, ..CheckResult::new(self.id(), round, passed, note) })
    }
}

/// Each step of a saved self-test as a claim of its own: the core loop's steps (one the game
/// didn't test fails as "not tested"; one the original doesn't have makes none), then any steps
/// the game added that apply. An unreadable report makes none ([`verdict`] says why).
pub fn claims(bytes: &[u8]) -> Vec<Claim> {
    let Ok(report) = serde_json::from_slice::<Report>(bytes) else { return Vec::new() };
    let core = |s: &str| CORE_LOOP.iter().any(|(step, _)| s.trim().eq_ignore_ascii_case(step));
    let mut out: Vec<Claim> = CORE_LOOP
        .iter()
        .filter_map(|(step, shows)| {
            let title = format!("In play, {shows}");
            let entries: Vec<_> = report.steps.iter().filter(|s| s.step.trim().eq_ignore_ascii_case(step)).collect();
            match entries.as_slice() {
                [s] if !s.applicable && !s.detail.trim().is_empty() => None,
                [s] if !s.applicable => Some(Claim::new(title, false, "marked not applicable without saying why")),
                [_, _, ..] => Some(Claim::new(title, false, "reported more than once")),
                [s] => Some(Claim::new(
                    title,
                    s.passed,
                    if s.detail.trim().is_empty() { "the self-test says it failed".into() } else { s.detail.trim().to_string() },
                )),
                [] => Some(Claim::new(title, false, "not tested")),
            }
        })
        .collect();
    out.extend(
        report
            .steps
            .iter()
            .filter(|s| s.applicable && !core(&s.step))
            .take(20)
            .map(|s| Claim::new(format!("Self-test step \"{}\"", s.step.trim()), s.passed, s.detail.trim())),
    );
    out
}

/// Whether a self-test report shows the core loop working, with the note. Every applicable core
/// step must pass, and at least one must apply; a step the original doesn't have (marked
/// `applicable: false`) is named in the note with its detail, not counted either way.
pub fn verdict(bytes: &[u8]) -> (bool, String) {
    let report: Report = match serde_json::from_slice(bytes) {
        Ok(r) => r,
        Err(e) => return (false, format!("The --self-test file can't be read: {e}. {SELF_TEST_CONTRACT}")),
    };
    if report.version > VERSION {
        return (false, format!("The --self-test file says version {}; this Craft Anything reads version {VERSION}.", report.version));
    }
    let named = |step: &str, detail: &str| if detail.trim().is_empty() { step.to_string() } else { format!("{step} ({})", detail.trim()) };
    let (mut played, mut not, mut failing, mut na) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (step, shows) in CORE_LOOP {
        let entries: Vec<_> = report.steps.iter().filter(|s| s.step.trim().eq_ignore_ascii_case(step)).collect();
        match entries.as_slice() {
            [s] if !s.applicable && !s.detail.trim().is_empty() => na.push(named(step, &s.detail)),
            [s] if !s.applicable => {
                failing.push(step);
                not.push(format!("{step}: {shows}, marked not applicable without saying why"))
            }
            [_, _, ..] => {
                failing.push(step);
                not.push(format!("{step}: {shows}, reported more than once"))
            }
            [s] if s.passed => played.push(named(step, &s.detail)),
            [s] => {
                failing.push(step);
                not.push(format!("{step}: {shows}, failed{}", if s.detail.trim().is_empty() { String::new() } else { format!(" ({})", s.detail.trim()) }))
            }
            [] => {
                failing.push(step);
                not.push(format!("{step}: {shows}, not tested"))
            }
        }
    }
    let not_applicable = if na.is_empty() { String::new() } else { format!(" Not applicable: {}.", na.join("; ")) };
    if na.len() == CORE_LOOP.len() {
        return (
            false,
            format!(
                "The self-test shows nothing applicable: at least one core-loop step must apply to the original and pass, so the build has to measure something real.{not_applicable}"
            ),
        );
    }
    if not.is_empty() {
        return (true, format!("The self-test plays the core loop: {}.{not_applicable}", played.join(", ")));
    }
    // A game with every step applying keeps its wording; otherwise only the steps that apply are asked for.
    let advice = if na.is_empty() {
        "Build what's missing so a player can move, act and see the on-screen information, then measure each step from the game's own state in --self-test."
            .to_string()
    } else {
        format!("Build what's missing for the steps that apply ({}), then measure each from the game's own state in --self-test.", failing.join(", "))
    };
    (
        false,
        format!(
            "The self-test doesn't show the core loop working yet: {} of {} applicable steps don't pass ({}). {advice}{not_applicable}",
            not.len(),
            CORE_LOOP.len() - na.len(),
            not.join("; ")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_core_loop_passes_only_when_every_step_does() {
        let all = br#"{"version": 1, "steps": [{"step": "move", "passed": true, "detail": "moved 4 cells"}, {"step": "Act", "passed": true}, {"step": "hud", "passed": true, "detail": "score 1"}]}"#;
        let (ok, note) = verdict(all);
        assert!(ok, "{note}");
        assert_eq!(note, "The self-test plays the core loop: move (moved 4 cells), act, hud (score 1).");

        // A first slice: the level draws, but nobody plays in it.
        let slice = br#"{"steps": [{"step": "move", "passed": false, "detail": "no player in the level"}, {"step": "hud", "passed": true}]}"#;
        let (ok, note) = verdict(slice);
        assert!(!ok);
        assert!(
            note.contains("2 of 3 applicable steps don't pass (move") && note.contains("move: the player moves, failed (no player in the level)"),
            "{note}"
        );
        assert!(note.contains("act: the player's main action works, not tested") && !note.contains("hud:"), "{note}");

        for bad in [&b"not json"[..], br#"{"version": 1}"#, br#"{"steps": [{"step": "move"}]}"#] {
            let (ok, note) = verdict(bad);
            assert!(!ok && note.contains("can't be read") && note.contains("--self-test <file.json>"), "{note}");
        }
        let (ok, note) = verdict(br#"{"version": 2, "steps": []}"#);
        assert!(!ok && note.contains("version 2"), "{note}");
    }

    #[test]
    fn a_step_the_original_lacks_passes_the_core_loop_and_is_named() {
        // A console program that prints one line: nothing moves, so move doesn't apply.
        let printer = br#"{"steps": [{"step": "move", "passed": false, "applicable": false, "detail": "the original prints one line; no player"}, {"step": "act", "passed": true, "detail": "ran the program with input"}, {"step": "hud", "passed": true, "detail": "the line is printed"}]}"#;
        let (ok, note) = verdict(printer);
        assert!(ok, "{note}");
        assert!(note.contains("act (ran the program with input)") && note.contains("hud (the line is printed)"), "{note}");
        assert!(note.contains("Not applicable: move (the original prints one line; no player)"), "{note}");
    }

    #[test]
    fn a_self_test_with_nothing_applicable_fails() {
        let none = br#"{"steps": [{"step": "move", "passed": false, "applicable": false, "detail": "no player"}, {"step": "act", "passed": false, "applicable": false, "detail": "nothing to do"}, {"step": "hud", "passed": false, "applicable": false, "detail": "no screen info"}]}"#;
        let (ok, note) = verdict(none);
        assert!(!ok && note.contains("nothing applicable") && note.contains("at least one core-loop step must apply"), "{note}");
        assert!(note.contains("move (no player)") && note.contains("hud (no screen info)"), "{note}");
    }

    #[test]
    fn an_applicable_failing_step_still_fails_beside_a_not_applicable_one() {
        // move doesn't apply, but the act that does is broken: the build is still not ready.
        let broken = br#"{"steps": [{"step": "move", "passed": false, "applicable": false, "detail": "no player"}, {"step": "act", "passed": false, "detail": "fire does nothing"}, {"step": "hud", "passed": true}]}"#;
        let (ok, note) = verdict(broken);
        assert!(!ok, "{note}");
        assert!(note.contains("1 of 2 applicable steps don't pass (act: the player's main action works, failed (fire does nothing))"), "{note}");
        assert!(note.contains("Not applicable: move (no player)") && note.contains("Build what's missing for the steps that apply (act)"), "{note}");
        assert!(!note.contains("a player can move"), "a non-game build isn't told to build a moving player: {note}");
    }

    #[test]
    fn a_game_with_every_step_applying_keeps_its_wording() {
        let (ok, note) = verdict(
            br#"{"steps": [{"step": "move", "passed": false, "detail": "no player"}, {"step": "act", "passed": true}, {"step": "hud", "passed": true}]}"#,
        );
        assert!(!ok && note.contains("Build what's missing so a player can move, act and see the on-screen information"), "{note}");
        assert!(!note.contains("Not applicable"), "{note}");
    }

    #[test]
    fn a_step_the_original_lacks_makes_no_claim() {
        let printer = br#"{"steps": [{"step": "move", "passed": false, "applicable": false, "detail": "no player"}, {"step": "act", "passed": true}, {"step": "hud", "passed": true}, {"step": "reload", "passed": false, "applicable": false, "detail": "no ammo"}]}"#;
        let titles: Vec<String> = claims(printer).into_iter().map(|c| c.title).collect();
        assert_eq!(titles, ["In play, the player's main action works", "In play, the on-screen information is drawn"], "neither held nor failed");
    }

    #[test]
    fn a_not_applicable_step_without_a_reason_and_a_duplicate_step_fail() {
        let blank = br#"{"steps": [{"step": "move", "passed": false, "applicable": false, "detail": "  "}, {"step": "act", "passed": true}, {"step": "hud", "passed": true}]}"#;
        let (ok, note) = verdict(blank);
        assert!(!ok && note.contains("marked not applicable without saying why"), "{note}");
        assert!(claims(blank).iter().any(|c| !c.passed && c.detail.contains("without saying why")));
        let dup = br#"{"steps": [{"step": "move", "passed": false, "applicable": false, "detail": "no player"}, {"step": "Move", "passed": true}, {"step": "act", "passed": true}, {"step": "hud", "passed": true}]}"#;
        let (ok, note) = verdict(dup);
        assert!(!ok && note.contains("reported more than once"), "{note}");
        assert!(claims(dup).iter().any(|c| !c.passed && c.detail.contains("more than once")));
    }

    #[test]
    fn each_step_of_the_self_test_is_a_claim() {
        assert!(claims(all_steps()).iter().all(|c| c.passed) && claims(all_steps()).len() == 3);
        let slice = br#"{"steps": [{"step": "move", "passed": false, "detail": "no player in the level"}, {"step": "hud", "passed": true}, {"step": "reload", "passed": false, "detail": "ammo stays at 0"}]}"#;
        let got: Vec<(String, bool, String)> = claims(slice).into_iter().map(|c| (c.title, c.passed, c.detail)).collect();
        assert_eq!(
            got,
            [
                ("In play, the player moves".to_string(), false, "no player in the level".to_string()),
                ("In play, the player's main action works".to_string(), false, "not tested".to_string()),
                ("In play, the on-screen information is drawn".to_string(), true, String::new()),
                ("Self-test step \"reload\"".to_string(), false, "ammo stays at 0".to_string()),
            ],
            "the core loop first (untested steps fail), then the game's own steps"
        );
        assert!(claims(b"not json").is_empty());
    }

    fn all_steps() -> &'static [u8] {
        br#"{"version": 1, "steps": [{"step": "move", "passed": true, "detail": "moved 4 cells"}, {"step": "Act", "passed": true}, {"step": "hud", "passed": true, "detail": "score 1"}]}"#
    }
}
