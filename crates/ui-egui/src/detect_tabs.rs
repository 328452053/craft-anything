//! Splitting what Detect found into the two things a person is choosing between: a coding agent
//! already installed (many run on the person's own subscription once signed in, with no key) and an
//! API provider (a key, billed per token, or a model server). Without the split, eight more
//! providers push the coding agents off the screen. Coding agents come first: people went looking
//! for a key they didn't need (#186). A third tab holds the form for an endpoint Detect can't find.
//! The line naming the searches a scan left out is here too, for every screen that lists results.

use craft_anything_ai::Detected;
use craft_anything_ai::detect::{DetectReason, LeftOut, Part};

/// Which half of the detected list is showing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DetectTab {
    #[default]
    Providers,
    Harnesses,
    /// The form for any endpoint. Nothing found belongs here, and it is never chosen for the person.
    Custom,
}

impl DetectTab {
    /// The tab's name on screen, before its count. "Harness" is jargon; a person knows a coding agent.
    pub fn label(self) -> String {
        use crate::i18n::tr;
        match self {
            DetectTab::Harnesses => tr("Coding agents"),
            DetectTab::Providers => tr("Providers"),
            DetectTab::Custom => tr("Custom endpoint"),
        }
    }

    /// One line under the tabs saying what the shown kind needs, so nobody goes looking for a key
    /// they don't need (#186). Not every coding agent runs without a key (Aider and Codex can use
    /// one), so the line says "many". The form's tab explains itself.
    pub fn blurb(self) -> Option<String> {
        use crate::i18n::tr;
        match self {
            DetectTab::Harnesses => Some(tr("Many sign in with your own subscription, so no key is needed.")),
            DetectTab::Providers => Some(tr("An API key, billed per use, or a model server such as llama.cpp.")),
            DetectTab::Custom => None,
        }
    }
}

/// The tab a found backend belongs to: an agent program is a harness, everything else answers over
/// HTTP and is a provider (a local model server included).
pub fn tab_of(d: &Detected) -> DetectTab {
    if d.suggestion.kind.is_harness() { DetectTab::Harnesses } else { DetectTab::Providers }
}

/// Whether a detected backend accepts a pasted API key before it is added (#1358).
///
/// Allows pasting a custom key even when a key was already found in the environment (such as
/// `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or a known hosted provider's variable), so a person can
/// override a stale environment key without adding the provider manually by address. Local servers
/// and coding agent harnesses do not take a pasted key here.
pub(crate) fn can_paste_key(d: &Detected) -> bool {
    d.needs_key
        || d.suggestion.kind.needs_key()
        || d.suggestion.base_url.as_deref().is_some_and(|b| craft_anything_ai::openai::is_opencode_go(b) || craft_anything_ai::providers::of_base(b).is_some())
}

/// How many of each were found, for the tab labels.
pub fn counts(detected: &[Detected]) -> (usize, usize) {
    detected.iter().fold((0, 0), |(p, h), d| match tab_of(d) {
        DetectTab::Providers => (p + 1, h),
        DetectTab::Harnesses => (p, h + 1),
        DetectTab::Custom => (p, h),
    })
}

/// Which tab to show. A tab the person clicked stays, even when it is empty: that is how its "nothing
/// of this kind was found" line is read. The automatic first choice is coding agents whenever one
/// was found (#186), otherwise the tab that has something, so adding the only provider never opens
/// on an empty screen. [`buttons`] counts a coding-agent search that gave no answer as found, so that
/// its tab opens first and names the search.
pub fn resolve(chosen: Option<DetectTab>, providers: usize, harnesses: usize) -> DetectTab {
    match chosen {
        Some(tab) => tab,
        None if harnesses == 0 && providers > 0 => DetectTab::Providers,
        None => DetectTab::Harnesses,
    }
}

/// Draw the tabs (the shared segmented switch, so they match every other switch) and return the
/// one that is showing. An empty tab still opens, and says what is missing; its count says "(0)".
pub fn bar(ui: &mut egui::Ui, chosen: &mut Option<DetectTab>, detected: &[Detected]) -> DetectTab {
    let tab = ui.horizontal_wrapped(|ui| buttons(ui, chosen, detected, &[])).inner;
    blurb(ui, tab);
    tab
}

/// The shown tab's line on what it needs, if it has one.
pub fn blurb(ui: &mut egui::Ui, tab: DetectTab) {
    if let Some(line) = tab.blurb() {
        let t = crate::theme::Tokens::get(ui.ctx());
        ui.add(egui::Label::new(egui::RichText::new(line).color(t.text_dim).size(crate::theme::SMALL)).wrap());
    }
}

/// The tab a search belongs to: where [`tab_of`] would list what it finds.
fn tab_of_part(part: &Part) -> DetectTab {
    if part.finds_agents() { DetectTab::Harnesses } else { DetectTab::Providers }
}

/// The plain-words reason a detected AI card carries, in the app's language. Reasons the AI crate
/// gives structured parts for are translated part by part; anything else is shown as given.
pub(crate) fn reason_words(detected: &Detected) -> String {
    use crate::i18n::{tr, trf};
    let Some(parts) = &detected.reason_parts else { return detected.reason.clone() };
    match parts {
        DetectReason::FoundInEnvironment { variable } => trf("Found {var} in your environment", &[("var", variable)]),
        DetectReason::FoundAgent { name, path } => trf("Found {name} at {path}", &[("name", name), ("path", path)]),
        DetectReason::FoundServerAt { name, address } => trf("Found {name} running at {address}", &[("name", name), ("address", address)]),
        DetectReason::FoundServerOneModel { name } => trf("Found {name} running with 1 model", &[("name", name)]),
        DetectReason::FoundServerModels { name, models } => {
            let count = models.to_string();
            trf("Found {name} running with {n} models", &[("name", name), ("n", &count)])
        }
        DetectReason::SshHost { host, agent } => {
            trf("SSH host {host} from ~/.ssh/config (adding it checks that {label} is installed there)", &[("host", host), ("label", agent)])
        }
        DetectReason::GeminiNeedsKey => tr("Gemini: paste a free key from Google AI Studio (aistudio.google.com/api-keys)"),
        DetectReason::OpenRouterNeedsKey => tr("OpenRouter: paste your key (it starts with sk-or-), then choose any model it offers"),
        DetectReason::OpenCodeGoReady => tr("OpenCode Go, with its key in your environment"),
    }
}

/// One line naming the searches of `tab` that the last scan left out, so a short list isn't taken for
/// all there is. It is a live region: it appears when the scan ends, away from keyboard focus. Nothing
/// is drawn when each of the tab's searches answered.
pub(crate) fn left_out_line(ui: &mut egui::Ui, left_out: &[LeftOut], tab: DetectTab) {
    use crate::i18n::{tr, trf};
    let searches: Vec<String> = left_out
        .iter()
        .filter(|l| tab_of_part(&l.part) == tab)
        .map(|l| match &l.part {
            Part::AgentSearch => tr("coding agents other than OpenCode"),
            Part::OpenCodeSearch => "OpenCode".to_string(),
            Part::LocalServer { base, .. } => trf("the server at {address}", &[("address", base)]),
        })
        .collect();
    if searches.is_empty() {
        return;
    }
    let line = trf("Some searches didn't finish, so something may be missing: {searches}.", &[("searches", &searches.join(", "))]);
    let t = crate::theme::Tokens::get(ui.ctx());
    let shown = ui.add(egui::Label::new(egui::RichText::new(line).color(t.text_dim)).wrap());
    shown.ctx.accesskit_node_builder(shown.id, |node| node.set_live(egui::accesskit::Live::Polite));
}

/// Draw the tab buttons in the caller's layout, so adjacent actions share its spacing and wrapping.
pub fn buttons(ui: &mut egui::Ui, chosen: &mut Option<DetectTab>, detected: &[Detected], left_out: &[LeftOut]) -> DetectTab {
    let (providers, harnesses) = counts(detected);
    // An agent may be there when its search gave no answer, so that counts towards the first choice:
    // the coding agents' tab then opens first, where [`left_out_line`] names the search.
    let agent_unsearched = left_out.iter().any(|l| tab_of_part(&l.part) == DetectTab::Harnesses);
    let showing = resolve(*chosen, providers, harnesses + usize::from(agent_unsearched));
    // Coding agents first: many need no key, and a key is what people thought they had to find.
    let tabs = [DetectTab::Harnesses, DetectTab::Providers, DetectTab::Custom];
    let labels =
        [format!("{} ({harnesses})", DetectTab::Harnesses.label()), format!("{} ({providers})", DetectTab::Providers.label()), DetectTab::Custom.label()];
    let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
    let at = tabs.iter().position(|t| *t == showing).unwrap_or_default();
    let size = crate::theme::ControlSize::Medium;
    let slot = ui.available_rect_before_wrap();
    let room = (slot.right().min(ui.clip_rect().right()) - slot.left()).max(0.0);
    let picked = if crate::widgets::segmented_width(ui, &labels, size) <= room {
        crate::widgets::segmented(ui, &labels, at, size)
    } else {
        // An indivisible switch would widen a narrow or zoomed page. Keep each choice in
        // the caller's wrapping row, with its label, selected state and ordinary keyboard action.
        let mut picked = None;
        for (i, label) in labels.iter().enumerate() {
            let text = egui::RichText::new(*label).font(crate::theme::medium(size.text()));
            let button = egui::Button::selectable(i == at, text).min_size(egui::vec2(0.0, size.height()));
            if ui.add(button).clicked() {
                picked = Some(i);
            }
        }
        picked
    };
    if let Some(i) = picked {
        *chosen = tabs.get(i).copied();
    }
    showing
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_ai::{BackendConfig, BackendKind, Detected};

    fn detected(kind: BackendKind) -> Detected {
        let suggestion = BackendConfig { name: "X".into(), kind, model: "m".into(), base_url: None, ssh_host: None, enabled: true };
        Detected { suggestion, reason: String::new(), needs_key: false, reason_parts: None }
    }

    #[test]
    fn reasons_use_structured_parts_and_keep_unknown_text() {
        let mut agent = detected(BackendKind::AgentCli);
        agent.reason = "Found Codex at /opt/AI at work/codex".into();
        agent.reason_parts = Some(DetectReason::FoundAgent { name: "Codex".into(), path: "/opt/AI at work/codex".into() });
        assert_eq!(reason_words(&agent), "Found Codex at /opt/AI at work/codex");

        let mut server = detected(BackendKind::OpenaiCompatible);
        server.reason = "Found Ollama running at http://127.0.0.1:11434/v1".into();
        server.reason_parts = Some(DetectReason::FoundServerAt { name: "Ollama".into(), address: "http://127.0.0.1:11434/v1".into() });
        assert_eq!(reason_words(&server), "Found Ollama running at http://127.0.0.1:11434/v1");

        let mut plain = detected(BackendKind::Openai);
        plain.reason = "Fixture reason".into();
        assert_eq!(reason_words(&plain), "Fixture reason");
    }

    /// An agent app is a harness; an API backend and a local server are providers.
    #[test]
    fn the_two_kinds_land_on_their_own_tab() {
        assert_eq!(tab_of(&detected(BackendKind::AgentCli)), DetectTab::Harnesses);
        assert_eq!(tab_of(&detected(BackendKind::Openai)), DetectTab::Providers);
        assert_eq!(tab_of(&detected(BackendKind::OpenaiCompatible)), DetectTab::Providers);
        let all = [detected(BackendKind::AgentCli), detected(BackendKind::Anthropic), detected(BackendKind::Gemini)];
        assert_eq!(counts(&all), (2, 1));
    }

    /// The first choice is coding agents whenever one was found, then the tab with something; a click
    /// is always honoured, so an empty tab can show what it is missing.
    #[test]
    fn the_default_gives_way_but_a_click_does_not() {
        assert_eq!(resolve(None, 0, 3), DetectTab::Harnesses, "only harnesses were found");
        assert_eq!(resolve(None, 2, 0), DetectTab::Providers);
        assert_eq!(resolve(None, 5, 1), DetectTab::Harnesses, "a coding agent may need no key, so it comes first (#186)");
        assert_eq!(resolve(None, 0, 0), DetectTab::Harnesses, "nothing at all: the first tab, coding agents");
        assert_eq!(resolve(Some(DetectTab::Harnesses), 2, 0), DetectTab::Harnesses, "a clicked empty tab stays");
        assert_eq!(resolve(Some(DetectTab::Providers), 0, 3), DetectTab::Providers, "a clicked empty tab stays");
        assert_eq!(resolve(Some(DetectTab::Harnesses), 2, 3), DetectTab::Harnesses);
    }

    /// #1358: hosted API providers accept a pasted key even when found in the environment, while
    /// local servers and agent harnesses do not.
    #[test]
    fn can_paste_key_covers_env_detected_providers_only() {
        let with_url = |kind, url: Option<&str>, needs_key| Detected {
            suggestion: BackendConfig { name: "X".into(), kind, model: "m".into(), base_url: url.map(str::to_string), ssh_host: None, enabled: true },
            reason: String::new(),
            needs_key,
            reason_parts: None,
        };
        for kind in [BackendKind::Openai, BackendKind::Anthropic, BackendKind::Openrouter, BackendKind::Gemini] {
            assert!(can_paste_key(&with_url(kind, None, false)), "{kind:?} with env key must be pastable");
            assert!(can_paste_key(&with_url(kind, None, true)), "{kind:?} without env key must be pastable");
        }
        assert!(can_paste_key(&with_url(BackendKind::OpenaiCompatible, None, true)), "explicit needs_key stays pastable");
        assert!(can_paste_key(&with_url(BackendKind::OpenaiCompatible, Some(craft_anything_ai::openai::OPENCODE_GO_BASE), false)));
        for provider in craft_anything_ai::providers::PROVIDERS {
            assert!(can_paste_key(&with_url(provider.kind, Some(provider.base_url), false)), "hosted provider {} must be pastable", provider.name);
        }
        assert!(!can_paste_key(&with_url(BackendKind::OpenaiCompatible, Some("http://127.0.0.1:11434/v1"), false)));
        assert!(!can_paste_key(&with_url(BackendKind::OpenaiCompatible, Some("http://192.168.1.20:11434/v1"), false)));
        assert!(!can_paste_key(&with_url(BackendKind::OpenaiCompatible, None, false)));
        assert!(!can_paste_key(&with_url(BackendKind::AgentCli, None, false)));
    }

    /// The coding agents' line doesn't promise every agent runs without a key: Aider and Codex can
    /// run on one (#186 review).
    #[test]
    fn the_coding_agents_line_does_not_promise_no_key_for_all() {
        let line = DetectTab::Harnesses.blurb().unwrap_or_default();
        assert!(line.starts_with("Many "), "{line}");
        assert!(DetectTab::Providers.blurb().is_some_and(|l| l.contains("API key")));
        assert_eq!(DetectTab::Custom.blurb(), None);
    }

    /// The form's tab holds nothing Detect found and is never chosen for the person, but a click stays.
    #[test]
    fn the_custom_tab_is_only_ever_clicked() {
        for kind in [BackendKind::AgentCli, BackendKind::Openai, BackendKind::OpenaiCompatible, BackendKind::Openrouter] {
            assert_ne!(tab_of(&detected(kind)), DetectTab::Custom);
        }
        for (p, h) in [(0, 0), (0, 3), (2, 0), (2, 3)] {
            assert_ne!(resolve(None, p, h), DetectTab::Custom);
            assert_eq!(resolve(Some(DetectTab::Custom), p, h), DetectTab::Custom);
        }
    }
}
