//! "Start a new builder conversation" on a project's page (#2436): the row is there for a project
//! the builder has worked on, its click saves the request through the tool, and the page then
//! says the next turn starts fresh instead of offering it again.

mod support;

use craft_anything_engine::feed::{self, FeedItem};
use craft_anything_engine::workspace::{FRESH_CONVERSATION_NOTE, Status, TargetRef, Workspace};
use craft_anything_engine::{Consent, Engine};
use craft_anything_ui_egui::{CraftApp, Route, demo};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use std::time::{Duration, Instant};

const ROW: &str = "Start a new builder conversation";
const ASKED: &str = "The builder's next turn starts a new conversation.";

/// The app on the desktop app's engine, with the AI layer's tools (demo::engine has only the engine's).
fn with_ai_tools() -> Harness<'static, CraftApp> {
    let mut session = craft_anything_engine::testing::session();
    session.settings.mode = craft_anything_engine::Mode::Beginner;
    session.settings.first_run_done = true;
    session.settings.language = "en".into();
    let engine = Engine::shared(session, craft_anything_ai::rebuild::tools::specs());
    let mut h = support::builder().with_size(egui::vec2(1280.0, 820.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        demo::app(engine)
    });
    h.run_steps(2);
    h
}

fn step_until(h: &mut Harness<'_, CraftApp>, what: &str, done: impl Fn(&Harness<'_, CraftApp>) -> bool) {
    let until = Instant::now() + Duration::from_secs(30);
    while !done(h) {
        assert!(Instant::now() < until, "{what}");
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_project_page_starts_a_new_builder_conversation() {
    let d = tempfile::Builder::new().prefix("ca").tempdir().unwrap();
    let mut ws = Workspace::create(d.path(), "Notes", "A notes app", TargetRef::None).unwrap();
    ws.manifest.agent_session = Some("session-1".into());
    ws.manifest.last_reply = "Made the list and the editor.".into();
    ws.save().unwrap();
    let mut h = with_ai_tools();
    h.state_mut().open_workspace(ws.clone());
    h.run_steps(4);
    assert!(h.query_all_by_label(ASKED).next().is_none(), "nothing asked yet");
    h.get_by_label(ROW).click();
    let until = Instant::now() + Duration::from_secs(30);
    while h.query_all_by_label(ASKED).next().is_none() || h.query_by_label(ROW).is_some() {
        assert!(Instant::now() < until, "the page never said the next turn starts fresh");
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
    let saved = Workspace::open(&ws.root).unwrap().manifest;
    assert!(saved.fresh_conversation, "the request is saved in the project");
    assert_eq!(saved.agent_session.as_deref(), Some("session-1"), "nothing is deleted before the next turn");
}

#[test]
fn a_project_the_builder_never_worked_on_offers_no_new_conversation() {
    let d = tempfile::Builder::new().prefix("ca").tempdir().unwrap();
    let ws = Workspace::create(d.path(), "Notes", "A notes app", TargetRef::None).unwrap();
    let mut h = support::builder().with_size(egui::vec2(1280.0, 820.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        demo::app(demo::engine(craft_anything_engine::Mode::Beginner, true))
    });
    h.run_steps(2);
    h.state_mut().open_workspace(ws);
    h.run_steps(4);
    assert!(h.query_by_label(ROW).is_none(), "no conversation to start again");
}

/// #2436 review: an API builder paused before its first reply has only its transcript, and that
/// conversation can be started again too.
#[test]
fn a_project_with_only_an_api_transcript_offers_a_new_conversation() {
    let d = tempfile::Builder::new().prefix("ca").tempdir().unwrap();
    let ws = Workspace::create(d.path(), "Notes", "A notes app", TargetRef::None).unwrap();
    std::fs::write(ws.transcript_path(), "{}").unwrap();
    let mut h = support::builder().with_size(egui::vec2(1280.0, 820.0)).with_max_steps(32).build_eframe(move |cc| {
        CraftApp::setup_context(&cc.egui_ctx);
        demo::app(demo::engine(craft_anything_engine::Mode::Beginner, true))
    });
    h.run_steps(2);
    h.state_mut().open_workspace(ws);
    let until = Instant::now() + Duration::from_secs(30);
    while h.query_by_label(ROW).is_none() {
        assert!(Instant::now() < until, "the row never showed");
        h.step();
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// #2436 review: asking after a failed build, here from the command palette, shows on the open
/// project's page as the button does, and its line in the feed doesn't take "Try again" away.
#[test]
fn asking_from_the_palette_shows_on_the_page_and_keeps_try_again() {
    let d = tempfile::Builder::new().prefix("ca").tempdir().unwrap();
    let mut ws = Workspace::create(d.path(), "Notes", "A notes app", TargetRef::None).unwrap();
    ws.manifest.agent_session = Some("session-1".into());
    ws.manifest.status = Status::NeedsYou;
    ws.save().unwrap();
    feed::append(&ws, FeedItem::Error { message: "The builder stopped.".into(), remediation: None, log: None }).unwrap();
    let mut h = with_ai_tools();
    h.state_mut().open_workspace(ws.clone());
    step_until(&mut h, "the failed build never offered Try again", |h| h.query_by_label("Try again").is_some());

    let tool = craft_anything_ai::rebuild::tools::FRESH_CONVERSATION_TOOL;
    h.state_mut().run_tool(tool, serde_json::json!({"project": ws.root}), Route::Palette, Consent::Granted);
    step_until(&mut h, "the page never showed what the palette asked", |h| {
        h.query_all_by_label(ASKED).next().is_some() && h.query_all_by_label(FRESH_CONVERSATION_NOTE).next().is_some()
    });
    assert!(h.query_by_label("Try again").is_some(), "the failed build can still be tried again");
}
