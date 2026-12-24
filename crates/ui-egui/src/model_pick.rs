//! Choosing a model from what a service or server lists. The endpoint form and the key cards share
//! it: the person types an address or pastes a key, and once they stop typing the models come
//! (never saved, never on the UI thread), with the likeliest one already chosen. An own server's
//! list starts on Automatic instead: it says which model it has loaded when it is added.

use crate::i18n::{tr, trf};
use crate::theme::Tokens;
use crate::{CraftApp, Done, widgets};
use craft_anything_ai::openai::ListedModel;
use craft_anything_ai::{BackendKind, TestReport};
use craft_anything_engine::evidence::ToolError;
use craft_anything_engines::assets::comfyui::{self, ComfyStatus};
use egui::{Ui, Vec2};
use std::collections::BTreeMap;
use std::time::Duration;

/// How long the inputs sit still before the models are asked for.
pub const DEBOUNCE: f64 = 0.6;
/// The last entry of the list: any id, for ones it doesn't offer.
const CUSTOM: &str = "Custom model or alias…";
/// A key shorter than this (without spaces) isn't a key yet.
pub const MIN_KEY: usize = 8;
/// The height of the status line, always reserved so nothing moves when text appears.
pub const STATUS_H: f32 = 18.0;

/// Which control a listing is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    /// The endpoint form.
    Form,
    /// A card that asks for a key, by the AI's name.
    Card(String),
}

/// What a list starts on, before the person picks from it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Start {
    /// The service's own model when listed, else the first that can chat; nothing when none can.
    #[default]
    Chat,
    /// Nothing: an own server is asked which chat model it has loaded when it is added or tested,
    /// and a pick made here for the person would take that question's place.
    Automatic,
    /// The first entry: ComfyUI's checkpoints make pictures, so none is a chat model to look for.
    First,
}

/// What a listing is asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub kind: BackendKind,
    pub base_url: Option<String>,
    pub key: String,
}

/// What [`ModelChoice::step`] wants done this frame.
#[derive(Debug, PartialEq)]
pub enum Poll {
    Idle,
    /// Look again in this many seconds.
    Wait(f64),
    Fire(Ask),
}

/// The models a service offers and the one picked.
#[derive(Debug, Clone, Default)]
pub struct ModelChoice {
    /// The inputs as of the last frame, and when they last changed (the UI clock, in seconds).
    typed: Option<(Ask, f64)>,
    /// The inputs the list, or the request in flight, is for.
    asked: Option<Ask>,
    /// The request being waited for. A result carrying another number is stale and dropped.
    pub awaiting: Option<u64>,
    pub models: Vec<String>,
    pub error: Option<String>,
    /// The model picked from the list. Empty: none, so the service's default or the server's own
    /// choice is used.
    pub picked: String,
    /// What the list starts on.
    pub start: Start,
    /// The list was asked for with nothing typed: a card whose key is in the environment.
    pub wanted: bool,
    /// The typing field has the keyboard focus: the list that takes its place gets it.
    field_focused: bool,
    /// The typing field takes the keyboard focus, from a link that is gone once it is pressed.
    pub focus_field: bool,
    /// "Custom model or alias…" is chosen.
    pub custom: bool,
    /// What was typed for it (also used when there is no list).
    pub typed_model: String,
    /// The service's own default, preselected when it is listed.
    pub default_model: String,
    /// What the list said about some of its models (OpenRouter: free, no tool calls, context),
    /// by id. Only entries that said something.
    pub notes: BTreeMap<String, ListedModel>,
}

/// Below this many tokens a model's context window is called small: the builder's tools and
/// a project's files take a large part of it.
pub const SMALL_CONTEXT: u64 = 32_768;

impl ModelChoice {
    pub fn loading(&self) -> bool {
        self.awaiting.is_some()
    }

    /// Whether there is something to ask about, so that a card shows its model control.
    pub fn shown(&self) -> bool {
        self.typed.is_some()
    }

    /// The model to add the AI with: the listed one picked, or what was typed. Empty: none chosen.
    pub fn chosen(&self) -> &str {
        if self.custom || self.models.is_empty() { self.typed_model.trim() } else { self.picked.trim() }
    }

    /// The link that asks for the list was pressed: ask with nothing typed, so with the key in the
    /// environment, and without the wait that typing gets. Also once more, after a list didn't come.
    pub fn want(&mut self, ask: Ask) {
        self.wanted = true;
        self.asked = None;
        self.typed = Some((ask, f64::NEG_INFINITY));
    }

    /// Forget the list (the inputs no longer name anything to ask).
    fn reset(&mut self) {
        self.typed = None;
        self.asked = None;
        self.awaiting = None;
        self.models.clear();
        self.notes.clear();
        self.error = None;
        self.picked.clear();
        self.custom = false;
    }

    /// How many listed models are free.
    pub fn free_count(&self) -> usize {
        self.models.iter().filter(|m| self.notes.get(*m).is_some_and(|n| n.free)).count()
    }

    /// What to know about the model that would be added, from what the list said; `None` when
    /// it said nothing worth saying.
    pub fn chosen_note(&self) -> Option<String> {
        let n = self.notes.get(self.chosen())?;
        let mut parts = Vec::new();
        if n.free {
            parts.push(tr("Free models have their own daily request limits and can be busy."));
        }
        if n.tools == Some(false) {
            parts.push(tr("This model can't call tools, so builds ask it in plain text, which works less well."));
        }
        if let Some(window) = n.context_length.filter(|w| *w < SMALL_CONTEXT) {
            parts.push(trf("Its context window is only {tokens} tokens, so long builds may not fit.", &[("tokens", &window.to_string())]));
        }
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    /// A listing with details came back: the ids as [`ModelChoice::apply`] takes them, and what
    /// was said about each kept beside them.
    pub fn apply_listed(&mut self, result: Result<Vec<ListedModel>, ToolError>) {
        let listed = result.as_ref().map(|l| l.iter().map(|m| m.id.clone()).collect()).map_err(Clone::clone);
        self.apply(listed);
        if let Ok(list) = result {
            self.notes = list.into_iter().filter(|m| m.free || m.tools == Some(false) || m.context_length.is_some()).map(|m| (m.id.clone(), m)).collect();
        }
    }

    /// Debounce: the inputs of this frame, `None` when they can't be asked about yet.
    pub fn step(&mut self, now: f64, ask: Option<Ask>) -> Poll {
        let Some(ask) = ask else {
            if self.typed.is_some() || self.asked.is_some() || self.awaiting.is_some() {
                self.reset();
            }
            return Poll::Idle;
        };
        if self.typed.as_ref().map(|(a, _)| a) != Some(&ask) {
            self.typed = Some((ask.clone(), now));
            // The list (or the answer on its way) is for other inputs: drop it, so it can't be
            // added with another server's model. A model typed by hand stays.
            if self.asked.as_ref().is_some_and(|a| *a != ask) {
                self.asked = None;
                self.awaiting = None;
                self.models.clear();
                self.notes.clear();
                self.error = None;
                self.picked.clear();
            }
        }
        if self.asked.as_ref() == Some(&ask) {
            return Poll::Idle;
        }
        let due = self.typed.as_ref().map_or(now, |(_, since)| since + DEBOUNCE);
        if now >= due {
            self.asked = Some(ask.clone());
            Poll::Fire(ask)
        } else {
            Poll::Wait(due - now)
        }
    }

    /// A listing came back for the current request.
    pub fn apply(&mut self, result: Result<Vec<String>, ToolError>) {
        self.awaiting = None;
        self.notes.clear();
        match result {
            Ok(models) if !models.is_empty() => {
                self.error = None;
                if !models.contains(&self.picked) {
                    // Never a model that can't chat: a list of those leaves the choice empty, and
                    // adding the server then says it has no chat model.
                    self.picked = match self.start {
                        Start::Automatic => String::new(),
                        Start::First => models.first().cloned().unwrap_or_default(),
                        Start::Chat => Some(&self.default_model)
                            .filter(|d| models.contains(d))
                            .cloned()
                            .or_else(|| craft_anything_ai::first_chat_model(&models))
                            .unwrap_or_default(),
                    };
                }
                self.models = models;
            }
            Ok(_) => {
                self.models.clear();
                self.error = Some(tr("It lists no models yet."));
            }
            Err(e) => {
                self.models.clear();
                self.error = Some(e.message);
            }
        }
    }
}

/// A listing finished: kept only when it answers the request still being waited for.
pub(crate) fn listed(app: &mut CraftApp, slot: &Slot, seq: u64, result: Result<Vec<ListedModel>, ToolError>) {
    let choice = choice_mut(app, slot);
    if choice.awaiting == Some(seq) {
        choice.apply_listed(result);
    }
}

pub(crate) fn choice_mut<'a>(app: &'a mut CraftApp, slot: &Slot) -> &'a mut ModelChoice {
    match slot {
        Slot::Form => &mut app.server_form.choice,
        Slot::Card(name) => app.card_models.entry(name.clone()).or_default(),
    }
}

/// A key someone has pasted: long enough to be one.
pub fn key_looks_real(key: &str) -> bool {
    key.chars().filter(|c| !c.is_whitespace()).count() >= MIN_KEY
}

/// Run one choice's debounce this frame and start the listing when it is due.
pub(crate) fn drive(app: &mut CraftApp, ui: &Ui, slot: &Slot, ask: Option<Ask>, default_model: &str, start: Start) {
    let now = ui.input(|i| i.time);
    let choice = choice_mut(app, slot);
    choice.default_model = default_model.to_string();
    choice.start = start;
    match choice.step(now, ask) {
        Poll::Idle => {}
        Poll::Wait(s) => ui.ctx().request_repaint_after(Duration::from_secs_f64(s.max(0.02))),
        Poll::Fire(ask) => app.list_models_for(slot.clone(), ask),
    }
}

/// The model control, `width` wide in all: a list of what was found, with a last entry to type any
/// id (the list and the typing field then share the width); with no list, the typing field alone.
/// With nothing picked it reads Automatic, which an own server's list also offers as its first entry.
/// Read [`ModelChoice::chosen`]. Returns the first control's rect, for lining a label up with it.
pub(crate) fn model_picker(ui: &mut Ui, id_salt: impl std::hash::Hash + std::fmt::Debug, choice: &mut ModelChoice, width: f32) -> egui::Rect {
    let field = |ui: &mut Ui, text: &mut String, name: &str, hint: &str, w: f32| {
        let r = ui.add(widgets::field(ui, text, hint).desired_width(w));
        widgets::named(r, name)
    };
    if choice.models.is_empty() {
        let r = field(ui, &mut choice.typed_model, "Model", "model name", width);
        // So a list that comes doesn't put a model of its own in the place of the one that stands here.
        choice.custom = !choice.typed_model.trim().is_empty();
        if std::mem::take(&mut choice.focus_field) {
            r.request_focus();
        }
        choice.field_focused = r.has_focus();
        return r.rect;
    }
    let gap = ui.spacing().item_spacing.x;
    let combo_w = if choice.custom { ((width - gap) / 2.0).max(60.0) } else { width };
    let automatic = !choice.custom && choice.picked.is_empty();
    let shown = if choice.custom {
        tr(CUSTOM)
    } else if automatic {
        tr("Automatic")
    } else {
        choice.picked.clone()
    };
    let (mut pick, mut custom) = (None, false);
    let r = widgets::combo(ui, egui::ComboBox::from_id_salt((&id_salt, "model")), combo_w, shown, |ui| {
        if choice.start == Start::Automatic && ui.selectable_label(automatic, tr("Automatic")).clicked() {
            pick = Some(String::new());
        }
        for m in &choice.models {
            if widgets::menu_item_truncated(ui, !choice.custom && *m == choice.picked, row_label(m, choice.notes.get(m))).on_hover_text(m).clicked() {
                pick = Some(m.clone());
            }
        }
        if ui.selectable_label(choice.custom, tr(CUSTOM)).clicked() {
            custom = true;
        }
    });
    let list = widgets::named(r.response, "Model");
    let rect = list.rect;
    if let Some(m) = pick {
        choice.picked = m;
        choice.custom = false;
    }
    if custom {
        choice.custom = true;
    }
    let takes_over = if choice.custom { field(ui, &mut choice.typed_model, "Custom model", "model name", combo_w) } else { list };
    if std::mem::take(&mut choice.field_focused) {
        takes_over.request_focus();
    }
    rect
}

/// A model's row in the list: its id, then what the list said that matters when choosing it, as
/// words rather than colour.
pub fn row_label(id: &str, note: Option<&ListedModel>) -> String {
    let mut label = id.to_string();
    // OpenRouter's own `:free` suffix already says it.
    if note.is_some_and(|n| n.free) && !id.ends_with(":free") {
        label.push_str(" · ");
        label.push_str(&tr("free"));
    }
    if note.is_some_and(|n| n.tools == Some(false)) {
        label.push_str(" · ");
        label.push_str(&tr("no tools"));
    }
    label
}

/// One line that always keeps its height: the models being looked for, how many were found, or
/// why not; `test` (a test's outcome) takes the line when there is one. In a given width, so it can
/// share a row with buttons. `checkpoints` counts what was found as ComfyUI checkpoints rather than
/// models.
pub(crate) fn status_line_w(ui: &mut Ui, choice: &ModelChoice, test: Option<&TestLine>, width: f32, checkpoints: bool) {
    let t = Tokens::get(ui.ctx());
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width.max(0.0), STATUS_H), egui::Sense::hover());
    let mut line = ui.new_child(egui::UiBuilder::new().max_rect(rect).layout(egui::Layout::left_to_right(egui::Align::Center)));
    // It answers what was typed or pressed elsewhere, so it is announced too.
    ui.ctx().accesskit_node_builder(line.unique_id(), |node| node.set_live(egui::accesskit::Live::Polite));
    let small = |text: String, color| egui::Label::new(egui::RichText::new(text).size(crate::theme::CAPTION).color(color)).truncate();
    let loading = |ui: &mut Ui, text: &str| {
        ui.add(widgets::Spinner::new().size(crate::theme::CAPTION).color(t.accent));
        ui.add(small(tr(text), t.text_faint));
    };
    match test {
        Some(TestLine::Running) => loading(&mut line, "Testing… a model that isn't loaded yet can take a minute"),
        Some(TestLine::Said(words)) => {
            line.add(small(words.clone(), t.success)).on_hover_text(words);
        }
        Some(TestLine::Answered(s)) => {
            line.add(small(trf("Answered in {seconds} s", &[("seconds", &format!("{s:.1}"))]), t.success));
        }
        Some(TestLine::Failed(e)) => {
            line.add(small(e.clone(), t.danger)).on_hover_text(e);
        }
        None if choice.loading() => loading(&mut line, if checkpoints { "Looking for checkpoints…" } else { "Looking for models…" }),
        None => {
            if let Some(e) = &choice.error {
                line.add(small(e.clone(), t.danger)).on_hover_text(e);
            } else if let Some(note) = choice.chosen_note() {
                line.add(small(note.clone(), t.text_faint)).on_hover_text(note);
            } else if !checkpoints && choice.models.len() > 1 && choice.free_count() > 0 {
                let words = trf("{n} models found, {free} free", &[("n", &choice.models.len().to_string()), ("free", &choice.free_count().to_string())]);
                line.add(small(words, t.text_faint));
            } else if choice.models.len() == 1 {
                line.add(small(tr(if checkpoints { "1 checkpoint found" } else { "1 model found" }), t.text_faint));
            } else if !choice.models.is_empty() {
                let words = if checkpoints { "{n} checkpoints found" } else { "{n} models found" };
                line.add(small(trf(words, &[("n", &choice.models.len().to_string())]), t.text_faint));
            }
        }
    }
}

/// What a test of the form's endpoint says.
#[derive(Debug, Clone, PartialEq)]
pub enum TestLine {
    Running,
    Answered(f64),
    /// Passed, in these words (the ComfyUI check: its version, card and checkpoints).
    Said(String),
    Failed(String),
}

/// What Settings → Builds holds for ComfyUI: the checkpoints its server lists (picked or typed)
/// and the last Test.
#[derive(Debug, Clone, Default)]
pub struct ComfyForm {
    address: String,
    pub choice: ModelChoice,
    pub test: Option<FormTest>,
}

/// A test of the form's endpoint: which request it is, what it was for, and how it went.
#[derive(Debug, Clone)]
pub struct FormTest {
    pub seq: u64,
    /// A fingerprint of what was tried; the line is hidden once the form no longer matches it.
    pub signature: u64,
    pub line: TestLine,
}

/// A saved AI's test, shown under its row.
#[derive(Debug, Clone)]
pub enum RowTest {
    Running,
    Answered(TestReport),
    Failed(String),
}

/// The words under a row for a finished test.
pub fn row_test_words(r: &TestReport) -> String {
    if r.version_only {
        return trf("Installed: {reply}", &[("reply", &r.reply)]);
    }
    let reply: String = r.reply.chars().take(60).collect();
    trf("Answered in {seconds} s: {reply}", &[("seconds", &format!("{:.1}", r.latency_ms as f64 / 1000.0)), ("reply", &reply)])
}

/// The models of every key card, by AI name.
pub type CardModels = BTreeMap<String, ModelChoice>;

impl CraftApp {
    /// Ask a service or server for its models, off the UI thread, tagged so only the latest
    /// request for its control is kept.
    pub fn list_models_for(&mut self, slot: Slot, ask: Ask) {
        self.model_seq = self.model_seq.wrapping_add(1);
        let seq = self.model_seq;
        let choice = choice_mut(self, &slot);
        choice.awaiting = Some(seq);
        choice.error = None;
        let hub = self.hub.clone();
        self.jobs.spawn(tr("List an AI's models"), false, move |_| {
            let key = Some(ask.key.clone()).filter(|k| !k.trim().is_empty());
            let result = hub.list_model_details_at(ask.kind, ask.base_url.as_deref(), key);
            Ok(Done::ModelsListed { slot, seq, result })
        });
    }

    /// Try the endpoint in the form with a tiny request, without adding it.
    pub fn test_endpoint(&mut self) {
        let Some((config, key)) = crate::settings_ui::form_config(&self.server_form) else { return };
        self.model_seq = self.model_seq.wrapping_add(1);
        let seq = self.model_seq;
        let signature = crate::settings_ui::form_signature(&self.server_form);
        self.server_form.test = Some(FormTest { seq, signature, line: TestLine::Running });
        let hub = self.hub.clone();
        self.jobs.spawn(tr("Test an AI"), false, move |_| {
            let result = hub.test_config(&config, key);
            Ok(Done::EndpointTested { seq, result })
        });
    }

    /// Ask the ComfyUI server in Settings → Builds for its version, card and checkpoints; the line
    /// beside the Test button shows the answer.
    pub fn test_comfyui(&mut self) {
        let Ok(address) = comfyui::clean_address(&self.settings.assets.comfyui.address) else { return };
        self.model_seq = self.model_seq.wrapping_add(1);
        let seq = self.model_seq;
        let signature = comfy_signature(&self.settings.assets.comfyui.address);
        self.comfy_form.test = Some(FormTest { seq, signature, line: TestLine::Running });
        self.jobs.spawn(tr("Test ComfyUI"), false, move |_| {
            let result = comfyui::check(&address);
            Ok(Done::ComfyTested { seq, result })
        });
    }

    /// Try a saved AI with a tiny request; its row shows the answer.
    pub fn test_backend(&mut self, name: &str) {
        self.row_tests.insert(name.to_string(), RowTest::Running);
        let (hub, name) = (self.hub.clone(), name.to_string());
        self.jobs.spawn(tr("Test an AI"), false, move |_| {
            let result = hub.test_backend(&name);
            Ok(Done::BackendTested { name, result })
        });
    }
}

/// What a ComfyUI test is for, so its line hides once the address changes.
pub(crate) fn comfy_signature(address: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    address.trim().hash(&mut h);
    h.finish()
}

/// An edited address has no checked checkpoint list. Keep any typed checkpoint and ignore
/// a late response from the old address.
pub(crate) fn bind_comfy_address(form: &mut ComfyForm, address: &str) {
    let address = address.trim();
    if form.address != address {
        address.clone_into(&mut form.address);
        form.test = None;
        form.choice.reset();
    }
}

/// Complete the explicit Settings Test. Its reply also supplies the checkpoint selector.
pub(crate) fn comfy_tested(app: &mut CraftApp, seq: u64, result: Result<ComfyStatus, ToolError>) {
    let signature = comfy_signature(&app.settings.assets.comfyui.address);
    let checkpoint = &app.settings.assets.comfyui.checkpoint;
    let form = &mut app.comfy_form;
    if let Some(test) = form.test.as_mut().filter(|t| t.seq == seq && t.signature == signature) {
        test.line = match result {
            Ok(status) => {
                let words = status.words();
                let choice = &mut form.choice;
                choice.start = Start::First;
                if !checkpoint.is_empty() {
                    if status.checkpoints.contains(checkpoint) {
                        choice.picked.clone_from(checkpoint);
                        choice.custom = false;
                    } else {
                        choice.typed_model.clone_from(checkpoint);
                        choice.custom = true;
                    }
                }
                choice.apply(Ok(status.checkpoints));
                TestLine::Said(words)
            }
            Err(e) => TestLine::Failed(e.message),
        };
    }
}

/// The endpoint test finished.
pub(crate) fn endpoint_tested(app: &mut CraftApp, seq: u64, result: Result<TestReport, ToolError>) {
    if let Some(test) = app.server_form.test.as_mut().filter(|t| t.seq == seq) {
        test.line = match result {
            Ok(r) => TestLine::Answered(r.latency_ms as f64 / 1000.0),
            Err(e) => TestLine::Failed(e.message),
        };
    }
}

/// A saved AI's test finished.
pub(crate) fn backend_tested(app: &mut CraftApp, name: String, result: Result<TestReport, ToolError>) {
    app.row_tests.insert(name, result.map_or_else(|e| RowTest::Failed(e.message), RowTest::Answered));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(key: &str) -> Ask {
        Ask { kind: BackendKind::OpenaiCompatible, base_url: Some("http://127.0.0.1:9/v1".into()), key: key.into() }
    }

    fn models(ids: &[&str]) -> Result<Vec<String>, ToolError> {
        Ok(ids.iter().map(|s| s.to_string()).collect())
    }

    /// Editing keeps the wait going; only a pause of 600 ms fires, once per set of inputs.
    #[test]
    fn a_listing_waits_for_the_typing_to_stop() {
        let mut c = ModelChoice::default();
        assert!(matches!(c.step(0.0, Some(ask("a"))), Poll::Wait(_)));
        assert!(matches!(c.step(0.5, Some(ask("ab"))), Poll::Wait(w) if w > 0.5), "an edit starts the wait again");
        assert!(matches!(c.step(1.0, Some(ask("ab"))), Poll::Wait(_)));
        assert_eq!(c.step(1.2, Some(ask("ab"))), Poll::Fire(ask("ab")));
        assert_eq!(c.step(1.3, Some(ask("ab"))), Poll::Idle, "asked once");
        assert!(matches!(c.step(1.4, Some(ask("abc"))), Poll::Wait(_)), "a new key asks again");
    }

    /// New inputs drop the old list and the answer still on its way; a typed model stays.
    #[test]
    fn new_inputs_drop_the_old_list_and_its_late_answer() {
        let mut c = ModelChoice::default();
        c.step(0.0, Some(ask("a")));
        assert_eq!(c.step(1.0, Some(ask("a"))), Poll::Fire(ask("a")));
        c.awaiting = Some(1);
        c.apply(models(&["old-model"]));
        c.step(2.0, Some(ask("a")));
        assert_eq!(c.step(3.0, Some(ask("a"))), Poll::Idle);
        // Asked again for the same inputs, then they change while the answer is on its way.
        c.typed_model = "my-alias".into();
        c.custom = true;
        c.awaiting = Some(2);
        assert!(matches!(c.step(4.0, Some(ask("b"))), Poll::Wait(_)));
        assert!(c.models.is_empty() && !c.loading() && c.picked.is_empty(), "{c:?}");
        assert_eq!(c.chosen(), "my-alias", "a typed model stays");
        assert_eq!(c.step(5.0, Some(ask("b"))), Poll::Fire(ask("b")), "the new inputs are asked about");
    }

    /// Inputs that stop naming something to ask about empty the list.
    #[test]
    fn losing_the_address_forgets_the_list() {
        let mut c = ModelChoice::default();
        c.step(0.0, Some(ask("")));
        assert!(matches!(c.step(1.0, Some(ask(""))), Poll::Fire(_)));
        c.awaiting = Some(1);
        c.apply(models(&["a-model"]));
        assert_eq!(c.chosen(), "a-model");
        assert_eq!(c.step(2.0, None), Poll::Idle);
        assert!(c.models.is_empty() && !c.loading() && c.chosen().is_empty());
    }

    /// The service's own model wins when listed; otherwise the first that can chat.
    #[test]
    fn the_likeliest_model_is_preselected() {
        let mut c = ModelChoice { default_model: "gpt-5".into(), ..Default::default() };
        c.apply(models(&["text-embedding-3", "gpt-5", "gpt-4"]));
        assert_eq!(c.picked, "gpt-5");
        let mut c = ModelChoice { default_model: "gone".into(), ..Default::default() };
        c.apply(models(&["nomic-embed-text", "qwen3:8b"]));
        assert_eq!(c.picked, "qwen3:8b");
        c.picked = "qwen3:8b".into();
        c.apply(models(&["nomic-embed-text", "qwen3:8b", "x"]));
        assert_eq!(c.picked, "qwen3:8b", "a pick that is still offered stays");
    }

    /// A list with nothing that can chat leaves the choice empty, and an own server's list starts on
    /// nothing at all: the model is then the service's default or the one the server has loaded,
    /// never one picked for the person.
    #[test]
    fn a_model_is_never_picked_for_the_person_where_the_server_decides() {
        let mut c = ModelChoice::default();
        c.apply(models(&["nomic-embed-text", "bge-m3"]));
        assert!(c.picked.is_empty() && c.chosen().is_empty(), "{c:?}");
        let mut c = ModelChoice { start: Start::Automatic, ..Default::default() };
        c.apply(models(&["deepseek-r1:8b", "qwen3:8b"]));
        assert!(c.chosen().is_empty(), "an own server's list starts on Automatic: {c:?}");
        c.picked = "qwen3:8b".into();
        c.apply(models(&["deepseek-r1:8b", "qwen3:8b"]));
        assert_eq!(c.chosen(), "qwen3:8b", "a pick the person made stays while it is offered");
        c.apply(models(&["deepseek-r1:8b"]));
        assert!(c.chosen().is_empty(), "and goes back to Automatic when it no longer is: {c:?}");
    }

    /// A checkpoint list starts on its first entry whatever it is called: the chat-model filter is
    /// for AI servers, and would leave a checkpoint named like an embedding model unpicked.
    #[test]
    fn a_checkpoint_list_starts_on_its_first_entry() {
        let mut c = ModelChoice { start: Start::First, ..Default::default() };
        c.apply(models(&["embed-style.safetensors", "sd_xl_base_1.0.safetensors"]));
        assert_eq!(c.chosen(), "embed-style.safetensors");
    }

    /// A failed listing leaves the typing field, and what was typed is the model.
    #[test]
    fn what_the_list_says_about_a_model_is_shown_and_dropped_with_its_list() {
        let listed = |id: &str, free: bool, tools: Option<bool>, context_length: Option<u64>| ListedModel { id: id.into(), free, tools, context_length };
        let mut c = ModelChoice::default();
        c.step(0.0, Some(ask("a")));
        c.step(1.0, Some(ask("a")));
        c.apply_listed(Ok(vec![
            listed("vendor/paid", false, Some(true), Some(200_000)),
            listed("vendor/small:free", true, Some(false), Some(8192)),
            listed("vendor/zero", true, Some(true), None),
        ]));
        assert_eq!(c.models, ["vendor/paid", "vendor/small:free", "vendor/zero"]);
        assert_eq!(c.free_count(), 2);
        assert_eq!(c.chosen(), "vendor/paid");
        assert_eq!(c.chosen_note(), None, "a paid model with tools and a large window needs no note");

        c.picked = "vendor/small:free".into();
        let note = c.chosen_note().unwrap();
        assert!(note.contains("daily request limits") && note.contains("can't call tools") && note.contains("8192"), "{note}");
        c.picked = "vendor/zero".into();
        let note = c.chosen_note().unwrap();
        assert!(note.contains("daily request limits") && !note.contains("tools") && !note.contains("context"), "{note}");
        c.custom = true;
        c.typed_model = "vendor/typed".into();
        assert_eq!(c.chosen_note(), None, "an id typed by hand has no listing to speak for it");

        assert_eq!(row_label("vendor/zero", c.notes.get("vendor/zero")), "vendor/zero · free");
        assert_eq!(row_label("vendor/small:free", c.notes.get("vendor/small:free")), "vendor/small:free · no tools", "the suffix already says free");
        assert_eq!(row_label("vendor/paid", c.notes.get("vendor/paid")), "vendor/paid");

        // Other inputs, or a plain list, leave no note behind for a model that's no longer listed.
        c.step(2.0, Some(ask("b")));
        assert!(c.notes.is_empty() && c.free_count() == 0);
        c.apply_listed(Ok(vec![listed("vendor/zero", true, None, None)]));
        c.apply(models(&["vendor/zero"]));
        assert!(c.notes.is_empty());
    }

    #[test]
    fn a_failed_listing_falls_back_to_typing() {
        let mut c = ModelChoice::default();
        c.apply(Err(ToolError::invalid("nothing is listening")));
        assert_eq!(c.error.as_deref(), Some("nothing is listening"));
        c.typed_model = " my-alias ".into();
        assert_eq!(c.chosen(), "my-alias");
        c.apply(models(&["a", "b"]));
        c.custom = true;
        assert_eq!(c.chosen(), "my-alias", "the custom entry uses what was typed");
    }

    #[test]
    fn a_key_needs_eight_characters() {
        assert!(!key_looks_real("  sk-abc  "));
        assert!(key_looks_real("sk-abcdef"));
        assert!(!key_looks_real("        x"));
    }

    #[test]
    fn a_row_test_says_what_ran() {
        let mut r = TestReport {
            backend: "A".into(),
            model: "m".into(),
            latency_ms: 1250,
            reply: "r".repeat(80),
            version_only: false,
            program: None,
            saved_program_replaced: None,
            billing: None,
            account: None,
        };
        let words = row_test_words(&r);
        assert!(words.starts_with("Answered in 1.2 s: ") || words.starts_with("Answered in 1.3 s: "), "{words}");
        assert!(words.ends_with(&"r".repeat(60)) && !words.ends_with(&"r".repeat(61)), "{words}");
        r.version_only = true;
        r.reply = "opencode 1.2".into();
        assert_eq!(row_test_words(&r), "Installed: opencode 1.2");
    }
}
