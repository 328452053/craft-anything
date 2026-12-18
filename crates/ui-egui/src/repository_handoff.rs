//! An external link may ask to open a public repository. Only the person can start the clone.

use crate::i18n::{tr, trf};
use crate::state::{MakeDraft, Modal, Screen};
use crate::{CraftApp, Done, theme, widgets};
use craft_anything_engine::tools::repository_tools::{CLONE_TOOL, Repository};
use craft_anything_engine::workspace::{self, FolderState};
use craft_anything_engine::{CallOptions, Caller, Engine, Session, Settings};
use serde_json::json;
use std::path::PathBuf;

#[derive(Default)]
pub(crate) struct Handoff {
    pending: Option<Repository>,
    confirmed_on_screen: Option<Repository>,
    pub(crate) job: Option<u64>,
}

impl CraftApp {
    /// Poll the native macOS receiver when the event loop wakes the window.
    #[cfg(target_os = "macos")]
    pub fn set_repository_link_source(&mut self, source: fn() -> Option<String>) {
        self.repository_link_source = Some(source);
    }

    /// Receive a URL from Crafting Hub. This only prepares a confirmation in the window.
    pub fn receive_repository_link(&mut self, link: &str) {
        if let Some(repo) = Repository::from_link(link) {
            self.repository_handoff.pending = Some(repo);
        } else {
            self.toast(tr("This repository link couldn't be opened."), true);
        }
    }

    pub(crate) fn offer_repository_handoff(&mut self, ctx: &egui::Context) {
        if self.settings.first_run_done
            && self.state.modal.is_none()
            && !self.state.settings_open
            && self.repository_handoff.job.is_none()
            && let Some(repo) = self.repository_handoff.pending.take()
        {
            self.repository_handoff.confirmed_on_screen = Some(repo);
            self.state.modal = Some(Modal::OpenRepository);
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }
}

pub(crate) fn modal(app: &mut CraftApp, ui: &mut egui::Ui, close: &mut bool) {
    let Some(repository) = app.repository_handoff.confirmed_on_screen.as_ref() else {
        *close = true;
        return;
    };
    ui.label(theme::heading(tr("Open repository"), theme::SECTION));
    ui.add_space(theme::space::XS);
    ui.label(trf("Clone {repository} into a new folder, then open it as a local project.", &[("repository", &repository.slug())]));
    ui.add_space(theme::space::MD);
    ui.horizontal_wrapped(|ui| {
        if widgets::primary(ui, "Choose folder and clone…").clicked() && !app.headless {
            let Some(repository) = app.repository_handoff.confirmed_on_screen.take() else { return };
            let initial = app.settings.projects_dir();
            app.repository_handoff.job = Some(app.jobs.spawn(tr("Clone repository"), true, move |job| {
                let folder =
                    pollster::block_on(rfd::AsyncFileDialog::new().set_directory(initial).set_title(tr("Choose where to save the repository")).pick_folder());
                let Some(parent) = folder else { return Ok(Done::RepositoryImported(None)) };
                let parent = parent.path().to_str().ok_or_else(|| tr("That folder's name has characters Craft Anything can't read. Pick another folder."))?;
                // The clone has no open project, and never needs to hold the window's session lock.
                let engine = Engine::new(Session::new(Settings::default()));
                let params = json!({ "repository": repository.slug(), "folder": parent, "confirm": true });
                let result =
                    engine.call(CLONE_TOOL, params, CallOptions::new(Caller::Ui).with_cancel(job.cancel.clone())).map_err(|err| tr(&err.for_people()))?;
                let folder = result.to_json()["result"]["folder"]
                    .as_str()
                    .map(PathBuf::from)
                    .ok_or_else(|| tr("The repository was cloned, but its folder could not be opened."))?;
                Ok(Done::RepositoryImported(Some(folder)))
            }));
            *close = true;
        }
        if widgets::secondary(ui, None, "Cancel").clicked() {
            dismiss(app);
            *close = true;
        }
    });
}

pub(crate) fn dismiss(app: &mut CraftApp) {
    app.repository_handoff.confirmed_on_screen = None;
}

pub(crate) fn open_copy(app: &mut CraftApp, folder: PathBuf) {
    // A downloaded workspace can contain another person's saved session. Prepare the normal
    // new-project form only for source files that do not claim Craft Anything's own paths.
    if !matches!(workspace::folder_state(&folder), Ok(FolderState::HasFiles { .. }))
        || workspace::OWN_NAMES.iter().any(|name| folder.join(name).symlink_metadata().is_ok())
    {
        app.toast(trf("Repository cloned to {folder}. Review its files before opening the folder.", &[("folder", &folder.display().to_string())]), true);
        return;
    }
    app.state.make = MakeDraft { mine: true, ..Default::default() };
    app.state.screen = Screen::Home;
    crate::folders::picked_own(app, folder);
    app.toast(tr("Repository cloned. Describe what you'd like to do with it."), false);
}
