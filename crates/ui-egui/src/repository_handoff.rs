//! An external link may ask to open a public repository. Only the person can start the clone.

use crate::i18n::{tr, trf};
use crate::state::{MakeDraft, Modal, Screen};
use crate::{CraftApp, Done, theme, widgets};
use craft_anything_engine::workspace::{self, FolderState};
use craft_anything_platform::{process::Process, which::which};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone)]
struct Repository {
    owner: String,
    name: String,
}

impl Repository {
    fn parse(link: &str) -> Option<Self> {
        let (owner, name) = link.strip_prefix("craft-anything://open/github/")?.split_once('/')?;
        let alphanumeric = |b: u8| b.is_ascii_alphanumeric();
        let valid_owner = owner.len() <= 39
            && owner.bytes().next().is_some_and(alphanumeric)
            && owner.bytes().last().is_some_and(alphanumeric)
            && owner.bytes().all(|b| alphanumeric(b) || b == b'-');
        let valid_name = (1..=100).contains(&name.len())
            && !matches!(name, "." | ".." | "-")
            && !name.ends_with(".git")
            && name.bytes().all(|b| alphanumeric(b) || matches!(b, b'.' | b'_' | b'-'));
        (valid_owner && valid_name).then(|| Self { owner: owner.to_owned(), name: name.to_owned() })
    }

    fn display(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    fn clone_into(&self, parent: &Path, cancel: impl Fn() -> bool + Send + Sync + Clone + 'static) -> Result<PathBuf, String> {
        let git = which("git").ok_or_else(|| tr("Install Git to open a repository from Crafting Hub."))?;
        // Own an empty directory for this attempt. Failed or cancelled clones remove only that
        // directory, and another import cannot replace a project with the same repository name.
        let folder = tempfile::Builder::new()
            .prefix(&format!("{}-", self.name))
            .tempdir_in(parent)
            .map_err(|_| tr("Couldn't create a folder there. Choose a location you can write to."))?;
        let url = format!("https://github.com/{}.git", self.display());
        let result = Process::new(git)
            .cwd(folder.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false"])
            .args(["clone", "--template=", "--no-recurse-submodules", "--", &url, "."])
            .timeout(Duration::from_secs(300))
            .cancel_when(cancel.clone())
            .run_checked();
        if cancel() {
            return Err(tr("Repository import was cancelled."));
        }
        result.map_err(|_| tr("Couldn't clone the repository. Check that it's public and reachable, then try again."))?;
        Ok(folder.keep())
    }
}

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
        if let Some(repo) = Repository::parse(link) {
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
    ui.label(trf("Clone {repository} into a new folder, then open it as a local project.", &[("repository", &repository.display())]));
    ui.add_space(theme::space::MD);
    ui.horizontal_wrapped(|ui| {
        if widgets::primary(ui, "Choose folder and clone…").clicked() && !app.headless {
            let Some(repository) = app.repository_handoff.confirmed_on_screen.take() else { return };
            let initial = app.settings.projects_dir();
            app.repository_handoff.job = Some(app.jobs.spawn(tr("Clone repository"), true, move |job| {
                let folder =
                    pollster::block_on(rfd::AsyncFileDialog::new().set_directory(initial).set_title(tr("Choose where to save the repository")).pick_folder());
                let Some(parent) = folder else { return Ok(Done::RepositoryImported(None)) };
                let cancel = job.cancel.clone();
                repository.clone_into(parent.path(), move || cancel.is_cancelled()).map(|path| Done::RepositoryImported(Some(path)))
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

#[cfg(test)]
mod tests {
    use super::Repository;

    #[test]
    fn a_handoff_can_only_name_one_github_repository() {
        let repo = Repository::parse("craft-anything://open/github/test-org/Sketch-Book").expect("repository link");
        assert_eq!(repo.display(), "test-org/Sketch-Book");
        for link in [
            "craft-anything://open/github/owner/../repo",
            "craft-anything://open/github/owner/%2e%2e",
            "craft-anything://open/github/owner/repo?branch=main",
            "craft-anything://open/github/owner/repo#anchor",
            "craft-anything://open/github/-owner/repo",
            "craft-anything://open/github/owner/--upload-pack=other",
            "craft-anything://open/github/owner/repo\\child",
            "craft-anything://open/gitlab/owner/repo",
            "craft-anything://open@other.test/github/owner/repo",
            "https://github.com/owner/repo",
        ] {
            assert!(Repository::parse(link).is_none(), "{link}");
        }
    }
}
