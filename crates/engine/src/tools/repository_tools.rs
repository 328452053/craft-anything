//! Cloning a public repository chosen by the person, without starting its code.

use crate::tool::{Caller, Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{ErrorCode, ToolError};
use craft_anything_platform::{process::Process, which::which};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

/// Clone a public GitHub repository into a new directory.
pub const CLONE_TOOL: &str = "project_repository_clone";

/// A validated public GitHub repository name.
pub struct Repository {
    owner: String,
    name: String,
}

impl Repository {
    /// The only external link format the desktop app accepts.
    pub fn from_link(link: &str) -> Option<Self> {
        Self::parse(link.strip_prefix("craft-anything://open/github/")?)
    }

    fn parse(slug: &str) -> Option<Self> {
        let (owner, name) = slug.split_once('/')?;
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

    /// The repository name shown for confirmation and passed to the engine.
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CloneParams {
    /// A public repository on GitHub, written as owner/repository.
    repository: String,
    /// The absolute path to an existing, writable parent folder.
    folder: PathBuf,
    /// Confirm that Git should copy the repository into a new folder.
    #[serde(default)]
    confirm: bool,
}

pub(crate) fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: CLONE_TOOL,
        title: "Clone a public repository",
        summary: "Copy a public GitHub repository (owner/repository) into a new directory under an existing local folder, then return its path. Only the person can confirm this in the app or on the command line.",
        beginner: "Downloads a copy of the source so you can work on it locally.",
        toolset: Toolset::Projects,
        effects: Effects::WRITES_FILESYSTEM.union(Effects::LAUNCHES_PROCESS).union(Effects::ACCESSES_NETWORK),
        requires: Requires::Nothing,
        input_schema: schema_of::<CloneParams>,
        run: clone_repository,
    }]
}

fn clone_repository(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    if !matches!(ctx.caller, Caller::Ui | Caller::Cli) {
        return Err(ToolError::new(ErrorCode::NoPermission, "Only the person can choose and clone a repository."));
    }
    let params: CloneParams = parse_params(params)?;
    if !params.confirm {
        return Err(ToolError::new(ErrorCode::ConsentRequired, "Confirm where to clone the repository first."));
    }
    let repo = Repository::parse(&params.repository).ok_or_else(|| ToolError::invalid("Use a GitHub repository name in the form owner/repository."))?;
    if !params.folder.is_absolute() || !params.folder.is_dir() {
        return Err(ToolError::invalid("Choose an existing local folder for the repository."));
    }
    if ctx.cancel.is_cancelled() {
        return Err(ToolError::cancelled());
    }
    let git = which("git").ok_or_else(|| ToolError::new(ErrorCode::EngineMissing, "Install Git to open a repository from Crafting Hub."))?;
    // Own an empty directory for this attempt. Failed or cancelled clones remove only that
    // directory, and another import cannot replace a project with the same repository name.
    let folder = tempfile::Builder::new()
        .prefix(&format!("{}-", repo.name))
        .tempdir_in(&params.folder)
        .map_err(|_| ToolError::new(ErrorCode::FileError, "Couldn't create a folder there. Choose a location you can write to."))?;
    let url = format!("https://github.com/{}.git", repo.slug());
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
        .cancel_when({
            let cancel = ctx.cancel.clone();
            move || cancel.is_cancelled()
        })
        .run_checked();
    if ctx.cancel.is_cancelled() {
        return Err(ToolError::cancelled());
    }
    result.map_err(|_| ToolError::new(ErrorCode::ProgramFailed, "Couldn't clone the repository. Check that it's public and reachable, then try again."))?;
    Ok(ToolOutput::Value(json!({ "folder": folder.keep() })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Engine, Session, Settings};

    #[test]
    fn a_handoff_can_only_name_one_github_repository() {
        let repo = Repository::from_link("craft-anything://open/github/test-org/Sketch-Book").expect("repository link");
        assert_eq!(repo.slug(), "test-org/Sketch-Book");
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
            assert!(Repository::from_link(link).is_none(), "{link}");
        }
    }

    #[test]
    fn a_clone_requires_the_person_and_confirmation_before_it_creates_files() {
        let engine = Engine::new(Session::new(Settings::default()));
        let parent = tempfile::tempdir().unwrap();
        let params = |confirm| json!({"repository":"test-org/repo","folder":parent.path(),"confirm":confirm});
        for caller in [Caller::Agent, Caller::Mcp] {
            let err = engine.call(CLONE_TOOL, params(true), CallOptions::new(caller)).unwrap_err();
            assert_eq!(err.code, ErrorCode::NoPermission);
        }
        let err = engine.call(CLONE_TOOL, params(false), CallOptions::new(Caller::Cli)).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConsentRequired);
        assert!(std::fs::read_dir(parent.path()).unwrap().next().is_none());
    }
}
