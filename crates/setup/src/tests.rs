//! End-to-end setup tests on a temporary home with fixture configs that carry comments.

use crate::clients::{mcp_args, mcp_command};
use crate::plan::apply_with;
use crate::*;
use craft_anything_evidence::ToolError;
use std::path::{Path, PathBuf};

const CLAUDE: &str =
    "// Claude Code state\n{\n  \"numStartups\": 3, /* keep */\n  \"mcpServers\": {\n    \"other\": {\"command\": \"other-server\"}, // theirs\n  },\n}\n";
const CODEX: &str = "# Codex config\nmodel = \"o\" # chosen\n\n[mcp_servers.other]\ncommand = \"other-server\" # theirs\n";
const HERMES: &str = "# Hermes\nmodel: x # inline\nmcp_servers:\n  # friend\n  other:\n    command: other-server\n";

struct Fx {
    _dir: tempfile::TempDir,
    host: Host,
    cli: PathBuf,
}

fn fixture() -> Fx {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_path_buf();
    let mut host = Host::with_home(&home);
    host.os = Os::Linux;
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude.json"), CLAUDE).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::write(home.join(".codex/config.toml"), CODEX).unwrap();
    std::fs::create_dir_all(home.join(".hermes")).unwrap();
    std::fs::write(home.join(".hermes/config.yaml"), HERMES).unwrap();
    std::fs::create_dir_all(home.join(".cursor")).unwrap(); // detected, no config yet
    let cli = home.join("bin").join("craft-anything-cli");
    std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
    std::fs::write(&cli, "#!/bin/sh\n").unwrap();
    Fx { _dir: dir, host, cli }
}

fn req(fx: &Fx, clients: &[&str]) -> PlanRequest {
    PlanRequest {
        clients: clients.iter().map(|s| s.to_string()).collect(),
        all_detected: clients.is_empty(),
        command: mcp_command(fx.cli.display().to_string(), &fx.host.home),
        include_skill: true,
    }
}

fn read(p: impl AsRef<Path>) -> String {
    std::fs::read_to_string(p).unwrap()
}

#[test]
fn detects_installed_clients() {
    let fx = fixture();
    let d = detected(&fx.host);
    for id in ["claude_code", "codex", "hermes", "cursor"] {
        assert!(d.contains(&id), "{id}");
    }
    assert!(!d.contains(&"windsurf"));
}

#[test]
fn full_setup_preserves_comments_backs_up_and_is_idempotent() {
    let fx = fixture();
    let h = &fx.host.home;
    let p = plan(&fx.host, &req(&fx, &[])).unwrap();
    assert!(!p.blocked);
    let kinds: Vec<(String, ActionKind)> = p.actions.iter().map(|a| (a.client.clone(), a.action)).collect();
    assert!(kinds.contains(&("cursor".into(), ActionKind::Create)));
    assert!(kinds.contains(&("codex".into(), ActionKind::Update)));
    assert!(p.actions.iter().find(|a| a.client == "codex").unwrap().preview.contains("+ "));
    // planning writes nothing
    assert_eq!(read(h.join(".codex/config.toml")), CODEX);

    let r = apply(&p);
    assert_eq!(r.status, "configured", "{r:?}");
    let claude = read(h.join(".claude.json"));
    assert!(claude.contains("// Claude Code state") && claude.contains("/* keep */") && claude.contains("// theirs"));
    let codex = read(h.join(".codex/config.toml"));
    assert!(codex.contains("# chosen") && codex.contains("# theirs") && codex.contains("startup_timeout_sec = 30"));
    let hermes = read(h.join(".hermes/config.yaml"));
    assert!(hermes.contains("# friend") && hermes.contains("enabled: true"));
    assert!(h.join(".cursor/mcp.json").exists());
    // backups hold the originals; created files get none
    assert_eq!(read(h.join(".codex/config.toml.craft-anything.backup")), CODEX);
    assert!(!h.join(".cursor/mcp.json.craft-anything.backup").exists());
    // skill landed in the shared folder and Claude Code's own
    assert!(h.join(".agents/skills/craft-anything/SKILL.md").exists());
    assert!(h.join(".claude/skills/craft-anything/SKILL.md").exists());
    assert!(h.join(".hermes/skills/craft-anything/SKILL.md").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(h.join(".codex/config.toml")).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Second run: nothing to do.
    let p2 = plan(&fx.host, &req(&fx, &[])).unwrap();
    assert_eq!(p2.change_count(), 0, "{:?}", p2.actions.iter().map(|a| (&a.client, a.action)).collect::<Vec<_>>());
    assert_eq!(apply(&p2).status, "unchanged");
    // With no scope, setup refreshes exactly the apps we already own.
    let refresh = plan(&fx.host, &PlanRequest { clients: vec![], all_detected: false, ..req(&fx, &[]) }).unwrap();
    assert_eq!(refresh.actions.len(), 4);

    // A new command updates; the first backup is never overwritten.
    let mut moved = req(&fx, &["codex"]);
    moved.command = mcp_command("/opt/new/craft-anything-cli".into(), &fx.host.home);
    let r = apply(&plan(&fx.host, &moved).unwrap());
    assert_eq!(r.status, "configured");
    assert_eq!(read(h.join(".codex/config.toml.craft-anything.backup")), CODEX);

    // Doctor sees the aligned registrations and the stale one.
    let rep = doctor(&fx.host, &DoctorRequest { cli_path: Some(fx.cli.clone()), self_test: false, engines: false, ..Default::default() });
    let get = |n: &str| rep.checks.iter().find(|c| c.name == n).unwrap().status;
    assert_eq!(get("registration:claude_code"), CheckStatus::Ok);
    assert_eq!(get("registration:codex"), CheckStatus::Fail); // points at a missing binary
    assert!(!rep.healthy);

    // Uninstall removes only ours and keeps comments and the other servers.
    let u = uninstall(&fx.host);
    assert_eq!(u.status, "removed", "{u:?}");
    let claude = read(h.join(".claude.json"));
    assert!(claude.contains("// theirs") && claude.contains("other-server") && !claude.contains("craft-anything-cli"));
    let codex = read(h.join(".codex/config.toml"));
    assert!(codex.contains("# theirs") && !codex.contains("craft-anything-cli"));
    let hermes = read(h.join(".hermes/config.yaml"));
    assert_eq!(hermes, HERMES);
    assert!(!h.join(".agents/skills/craft-anything/SKILL.md").exists());
    assert_eq!(uninstall(&fx.host).status, "nothing_to_remove");
}

#[test]
fn malformed_config_blocks_plan_and_uninstall() {
    let fx = fixture();
    let h = &fx.host.home;
    assert_eq!(apply(&plan(&fx.host, &req(&fx, &["cursor"])).unwrap()).status, "configured");
    std::fs::write(h.join(".codex/config.toml"), "model = [broken").unwrap();
    let p = plan(&fx.host, &req(&fx, &["codex", "claude_code"])).unwrap();
    assert!(p.blocked);
    assert_eq!(p.actions.iter().find(|a| a.client == "codex").unwrap().action, ActionKind::Invalid);
    let r = apply(&p);
    assert_eq!(r.status, "blocked");
    assert_eq!(read(h.join(".claude.json")), CLAUDE);
    let u = uninstall(&fx.host);
    assert_eq!(u.status, "blocked");
    assert!(read(h.join(".cursor/mcp.json")).contains("craft-anything-cli"));
}

/// #238: Pi's folder exists but its mcp.json doesn't yet; setup creates it. An empty file is
/// still refused.
#[test]
fn pi_config_is_created_when_missing() {
    let fx = fixture();
    let pi = fx.host.home.join(".pi/agent/mcp.json");
    std::fs::create_dir_all(pi.parent().unwrap()).unwrap();
    let p = plan(&fx.host, &req(&fx, &["pi"])).unwrap();
    assert!(!p.blocked, "{p:?}");
    assert_eq!(apply(&p).status, "configured");
    let v: serde_json::Value = serde_json::from_str(&read(&pi)).unwrap();
    assert_eq!(v["mcpServers"]["craft-anything"]["args"][0], "mcp");
    std::fs::write(&pi, "").unwrap();
    assert!(plan(&fx.host, &req(&fx, &["pi"])).unwrap().blocked);
}

#[test]
fn strict_json_client_rejects_comments() {
    let fx = fixture();
    let pi = fx.host.home.join(".pi/agent/mcp.json");
    std::fs::create_dir_all(pi.parent().unwrap()).unwrap();
    std::fs::write(&pi, "{ // nope\n}").unwrap();
    let p = plan(&fx.host, &req(&fx, &["pi"])).unwrap();
    assert!(p.blocked);
    std::fs::write(&pi, "{\"mcpServers\": {}}").unwrap();
    let p = plan(&fx.host, &req(&fx, &["pi"])).unwrap();
    assert!(!p.blocked);
    assert_eq!(apply(&p).status, "configured");
    let v: serde_json::Value = serde_json::from_str(&read(&pi)).unwrap();
    assert_eq!(v["mcpServers"]["craft-anything"]["type"], "stdio");
}

#[test]
fn failed_readback_rolls_everything_back() {
    let fx = fixture();
    let h = &fx.host.home;
    let p = plan(&fx.host, &req(&fx, &["claude_code", "cursor", "codex"])).unwrap();
    // Writes "succeed" but the third file's content is wrong, so its read-back fails.
    let calls = std::cell::Cell::new(0);
    let bad = |path: &Path, b: &[u8]| -> Result<(), ToolError> {
        calls.set(calls.get() + 1);
        if calls.get() == 3 { craft_anything_platform::write_atomic(path, b"[mcp_servers]\n") } else { craft_anything_platform::write_atomic(path, b) }
    };
    let r = apply_with(&p, &bad);
    assert_eq!(r.status, "failed");
    assert_eq!(read(h.join(".claude.json")), CLAUDE);
    assert_eq!(read(h.join(".codex/config.toml")), CODEX);
    assert!(!h.join(".cursor/mcp.json").exists(), "created file must be removed");
    assert!(r.results.iter().any(|x| x.outcome == Outcome::RolledBack));
    assert!(r.results.iter().any(|x| x.outcome == Outcome::Failed));
}

/// Turns the fixture's configs into links: to a file, through two links, and to no file yet.
#[cfg(unix)]
fn link_configs(home: &Path) -> [(PathBuf, PathBuf); 3] {
    use std::os::unix::fs::symlink;
    let dotfiles = home.join("dotfiles");
    std::fs::create_dir_all(&dotfiles).unwrap();
    std::fs::rename(home.join(".codex/config.toml"), dotfiles.join("codex.toml")).unwrap();
    symlink(dotfiles.join("codex.toml"), home.join(".codex/config.toml")).unwrap();
    std::fs::rename(home.join(".claude.json"), dotfiles.join("claude.json")).unwrap();
    symlink("claude.json", dotfiles.join("claude-link.json")).unwrap();
    symlink("dotfiles/claude-link.json", home.join(".claude.json")).unwrap();
    symlink("../dotfiles/cursor.json", home.join(".cursor/mcp.json")).unwrap();
    [
        (home.join(".codex/config.toml"), dotfiles.join("codex.toml")),
        (home.join(".claude.json"), dotfiles.join("claude.json")),
        (home.join(".cursor/mcp.json"), dotfiles.join("cursor.json")),
    ]
}

#[cfg(unix)]
fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).unwrap().file_type().is_symlink()
}

#[cfg(unix)]
#[test]
fn setup_and_uninstall_write_through_linked_configs() {
    let fx = fixture();
    let links = link_configs(&fx.host.home);
    let p = plan(&fx.host, &req(&fx, &["claude_code", "cursor", "codex"])).unwrap();
    let r = apply(&p);
    assert_eq!(r.status, "configured", "{r:?}");
    for (link, target) in &links {
        assert!(is_link(link), "{}", link.display());
        assert!(read(target).contains("craft-anything"), "{}", target.display());
    }
    uninstall(&fx.host);
    for (link, target) in &links {
        assert!(is_link(link), "{}", link.display());
        assert!(!read(target).contains("craft-anything-cli"), "{}", target.display());
    }
}

#[cfg(unix)]
#[test]
fn a_failed_setup_restores_linked_configs_and_keeps_the_links() {
    let fx = fixture();
    let links = link_configs(&fx.host.home);
    let p = plan(&fx.host, &req(&fx, &["claude_code", "cursor", "codex"])).unwrap();
    let calls = std::cell::Cell::new(0);
    let bad = |path: &Path, b: &[u8]| -> Result<(), ToolError> {
        calls.set(calls.get() + 1);
        if calls.get() == 3 { craft_anything_platform::write_atomic(path, b"[mcp_servers]\n") } else { craft_anything_platform::write_atomic(path, b) }
    };
    assert_eq!(apply_with(&p, &bad).status, "failed");
    for (link, _) in &links {
        assert!(is_link(link), "{}", link.display());
    }
    assert_eq!(read(&links[0].1), CODEX);
    assert_eq!(read(&links[1].1), CLAUDE);
    assert!(!links[2].1.exists(), "the file created behind a link is removed");
}

#[cfg(unix)]
#[test]
fn two_apps_linked_to_one_config_are_both_set_up() {
    let fx = fixture();
    let h = &fx.host.home;
    let (first, second, shared) = (h.join(".claude.json"), h.join(".cursor/mcp.json"), h.join("shared.json"));
    std::fs::rename(&first, &shared).unwrap();
    for link in [&first, &second] {
        std::os::unix::fs::symlink(&shared, link).unwrap();
    }
    let r = apply(&plan(&fx.host, &req(&fx, &["claude_code", "cursor"])).unwrap());
    assert_eq!(r.status, "configured", "{r:?}");
    assert!(is_link(&first) && is_link(&second));
    assert!(read(&shared).contains("craft-anything-cli"));
    assert_eq!(read(h.join(".cursor/mcp.json.craft-anything.backup")), CLAUDE);
}

#[test]
fn file_changed_after_plan_is_refused() {
    let fx = fixture();
    let p = plan(&fx.host, &req(&fx, &["codex"])).unwrap();
    std::fs::write(fx.host.home.join(".codex/config.toml"), "# edited meanwhile\n").unwrap();
    let r = apply(&p);
    assert_eq!(r.status, "failed");
    assert_eq!(read(fx.host.home.join(".codex/config.toml")), "# edited meanwhile\n");
}

#[test]
fn unknown_client_and_manual_client() {
    let fx = fixture();
    let e = plan(&fx.host, &req(&fx, &["nope"])).unwrap_err();
    assert!(e.remediation.unwrap().contains("claude_code"));
    let p = plan(&fx.host, &req(&fx, &["dsh"])).unwrap();
    assert_eq!(p.actions[0].action, ActionKind::Manual);
    assert!(p.actions[0].remediation.is_some());
    assert!(!p.blocked);
    let p = plan(&fx.host, &req(&fx, &["claude-code"])).unwrap();
    assert_eq!(p.actions[0].client, "claude_code");
}

#[test]
fn foreign_entry_with_our_name_is_replaced_but_not_uninstalled() {
    let fx = fixture();
    let cursor = fx.host.home.join(".cursor/mcp.json");
    std::fs::write(&cursor, "{\"mcpServers\": {\"craft-anything\": {\"command\": \"npx\", \"args\": [\"something\"]}}}").unwrap();
    assert_eq!(uninstall(&fx.host).status, "nothing_to_remove");
    let p = plan(&fx.host, &req(&fx, &["cursor"])).unwrap();
    assert!(p.actions[0].reason.as_deref().unwrap_or_default().contains("replaced"));
}

/// The arguments a person added after `mcp` outlive a new program path, whatever the app's file
/// format or entry shape, and aren't what makes an entry out of date. Losing `--restricted` would
/// turn the tools that act on the machine back on.
#[test]
fn setup_and_doctor_keep_the_arguments_added_after_mcp() {
    let fx = fixture();
    std::fs::create_dir_all(fx.host.home.join(".config/opencode")).unwrap(); // its command is one array
    let ids = ["claude_code", "codex", "hermes", "opencode"];
    let ours: Vec<Client> = clients(&fx.host).into_iter().filter(|c| ids.contains(&c.id)).collect();
    assert_eq!(ours.len(), ids.len());
    // The retained inbox sits inside the home folder, so the home roots still let the server start.
    let inbox = fx.host.home.join("in box");
    std::fs::create_dir_all(&inbox).unwrap();
    let added: Vec<String> = vec!["mcp".into(), "--restricted".into(), "--inbox".into(), inbox.display().to_string()];
    let old: Vec<String> = [vec!["/old/craft-anything-cli".to_string()], added.to_vec()].concat();
    for c in &ours {
        let text = std::fs::read_to_string(&c.config).unwrap_or_default();
        std::fs::write(&c.config, config::set_entry(c, &text, &c.desired_entry(&old)).unwrap()).unwrap();
    }

    let p = plan(&fx.host, &req(&fx, &ids)).unwrap();
    assert_eq!(p.actions.iter().filter(|a| a.action == ActionKind::Update).count(), ids.len(), "the program moved");
    assert_eq!(apply(&p).status, "configured");

    // The rootless entry takes the home roots; the arguments the person added after `mcp` stay.
    let current: Vec<String> = [vec![fx.cli.display().to_string()], mcp_args(&fx.host.home), added[1..].to_vec()].concat();
    for c in &ours {
        let entry = config::read_entry(c, &read(&c.config)).unwrap().unwrap();
        assert_eq!(clients::entry_command(&entry).unwrap(), current, "{}", c.id);
    }
    assert!(plan(&fx.host, &req(&fx, &ids)).unwrap().actions.iter().all(|a| a.action == ActionKind::AlreadyCurrent));
    let rep = doctor(
        &fx.host,
        &DoctorRequest { cli_path: Some(fx.cli.clone()), clients: ids.map(String::from).to_vec(), self_test: false, engines: false, ..Default::default() },
    );
    for c in &ours {
        let check = rep.checks.iter().find(|x| x.name == format!("registration:{}", c.id)).unwrap();
        assert_eq!(check.status, CheckStatus::Ok, "{check:?}");
    }
}

/// An entry with only a read root can't start `mcp`: doctor warns about it, and a refresh is
/// blocked rather than inferring a write root from the read root. The config is left unchanged
/// until the person chooses the missing root.
#[test]
fn a_read_only_entry_blocks_the_refresh_instead_of_gaining_a_write_root() {
    let fx = fixture();
    let folder = fx.host.home.join("notes");
    std::fs::create_dir_all(&folder).unwrap();
    let folder = folder.display().to_string();
    let c = clients(&fx.host).into_iter().find(|c| c.id == "claude_code").unwrap();
    let old: Vec<String> = vec![fx.cli.display().to_string(), "mcp".into(), "--automation-read-root".into(), folder];
    let text = std::fs::read_to_string(&c.config).unwrap_or_default();
    std::fs::write(&c.config, config::set_entry(&c, &text, &c.desired_entry(&old)).unwrap()).unwrap();
    let before_text = read(&c.config);
    let request = DoctorRequest { cli_path: Some(fx.cli.clone()), clients: vec!["claude_code".into()], self_test: false, engines: false, ..Default::default() };

    let before = doctor(&fx.host, &request);
    let check = before.checks.iter().find(|x| x.name == "registration:claude_code").unwrap();
    assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
    assert!(check.message.contains("--automation-write-root"), "{check:?}");

    let p = plan(&fx.host, &req(&fx, &["claude_code"])).unwrap();
    let action = p.actions.iter().find(|a| a.client == "claude_code").unwrap();
    assert_eq!(action.action, ActionKind::Invalid, "{action:?}");
    assert!(action.reason.as_deref().unwrap_or_default().contains("--automation-write-root"), "{action:?}");
    assert_ne!(apply(&p).status, "configured");
    assert_eq!(read(&c.config), before_text, "a blocked refresh writes nothing");
}

/// An absolute root that isn't an existing folder blocks the refresh even when a retained path is
/// relative, since the server refuses that root whatever the client's working folder is.
#[test]
fn a_missing_absolute_root_blocks_despite_a_relative_inbox() {
    let fx = fixture();
    let c = clients(&fx.host).into_iter().find(|c| c.id == "claude_code").unwrap();
    let old: Vec<String> = vec![
        fx.cli.display().to_string(),
        "mcp".into(),
        "--automation-read-root".into(),
        fx.host.home.display().to_string(),
        "--automation-write-root".into(),
        fx.host.home.join("no-such-folder").display().to_string(),
        "--inbox".into(),
        "relative-inbox".into(),
    ];
    let text = std::fs::read_to_string(&c.config).unwrap_or_default();
    std::fs::write(&c.config, config::set_entry(&c, &text, &c.desired_entry(&old)).unwrap()).unwrap();
    let before_text = read(&c.config);

    let p = plan(&fx.host, &req(&fx, &["claude_code"])).unwrap();
    let action = p.actions.iter().find(|a| a.client == "claude_code").unwrap();
    assert_eq!(action.action, ActionKind::Invalid, "{action:?}");
    assert!(action.reason.as_deref().unwrap_or_default().contains("not an existing folder"), "{action:?}");
    assert_eq!(read(&c.config), before_text, "a blocked refresh writes nothing");
}

/// A rootless entry with a `--inbox` outside the home folder: a refresh would give it home roots that
/// don't contain the inbox, so the plan is blocked and nothing is written. Doctor says why.
#[test]
fn a_retained_inbox_outside_the_roots_blocks_the_refresh() {
    let fx = fixture();
    let elsewhere = tempfile::tempdir().unwrap();
    let inbox = elsewhere.path().join("inbox").display().to_string();
    let c = clients(&fx.host).into_iter().find(|c| c.id == "claude_code").unwrap();
    let old: Vec<String> = vec![fx.cli.display().to_string(), "mcp".into(), "--inbox".into(), inbox.clone()];
    let text = std::fs::read_to_string(&c.config).unwrap_or_default();
    std::fs::write(&c.config, config::set_entry(&c, &text, &c.desired_entry(&old)).unwrap()).unwrap();
    let before_text = read(&c.config);

    let p = plan(&fx.host, &req(&fx, &["claude_code"])).unwrap();
    let action = p.actions.iter().find(|a| a.client == "claude_code").unwrap();
    assert_eq!(action.action, ActionKind::Invalid, "{action:?}");
    assert!(action.reason.as_deref().unwrap_or_default().contains("--inbox"), "{action:?}");
    assert_ne!(apply(&p).status, "configured");
    assert_eq!(read(&c.config), before_text, "a blocked refresh writes nothing");

    let rep = doctor(
        &fx.host,
        &DoctorRequest { cli_path: Some(fx.cli.clone()), clients: vec!["claude_code".into()], self_test: false, engines: false, ..Default::default() },
    );
    let check = rep.checks.iter().find(|x| x.name == "registration:claude_code").unwrap();
    assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
    assert!(check.message.contains("--automation-read-root"), "{check:?}");
}

/// When the CLI has moved, setup changes the program in our entry and nothing else a person has
/// there, as they wrote it: losing `env` can turn restricted mode off.
#[test]
fn setup_keeps_the_settings_a_person_added_to_our_entry() {
    // The roots are relative: they are kept as written, and only absolute roots must be existing folders.
    let claude = r#"{"mcpServers": {"craft-anything": {
  "command": "/old/craft-anything-cli", // moved
  "args": ["mcp", "--automation-read-root", ".", "--automation-write-root", "."],
  "env": {"CRAFT_ANYTHING_MCP_RESTRICTED": "1"} /* mine */
}}}
"#;
    let grok = "[mcp_servers.craft-anything]\ncommand = \"/old/craft-anything-cli\" # moved\nargs = [\"mcp\", \"--automation-read-root\", \".\", \"--automation-write-root\", \".\"]\nstartup_timeout_sec = 30\n\n[mcp_servers.craft-anything.env] # mine\nCRAFT_ANYTHING_MCP_RESTRICTED = \"1\"\n";
    let hermes = "mcp_servers:\n  craft-anything: # ours\n    command: /old/craft-anything-cli # moved\n    args:\n    - mcp\n    - --automation-read-root\n    - .\n    - --automation-write-root\n    - .\n    resources: no\n    env: # mine\n      CRAFT_ANYTHING_MCP_RESTRICTED: '1'\n    enabled: true\n  other:\n    command: other-server\n";
    let ids = ["claude_code", "grok_build", "hermes"];
    for eol in ["\n", "\r\n"] {
        let fx = fixture();
        let configs = ids.map(|id| clients(&fx.host).into_iter().find(|c| c.id == id).unwrap().config);
        for (config, text) in configs.iter().zip([claude, grok, hermes]) {
            std::fs::create_dir_all(config.parent().unwrap()).unwrap();
            std::fs::write(config, text.replace('\n', eol)).unwrap();
        }
        assert_eq!(apply(&plan(&fx.host, &req(&fx, &ids)).unwrap()).status, "configured");

        // Only the path changes, however each format writes it.
        for ((id, config), text) in ids.iter().zip(&configs).zip([claude, grok, hermes]) {
            let (new, text) = (read(config), text.replace('\n', eol));
            let (before, after) = text.split_once("/old/craft-anything-cli").unwrap();
            assert!(new.starts_with(before.trim_end_matches('"')) && new.ends_with(after.trim_start_matches('"')), "{id}: {new:?}");
            let client = clients(&fx.host).into_iter().find(|c| c.id == *id).unwrap();
            assert_eq!(config::read_entry(&client, &new).unwrap().unwrap()["command"], fx.cli.display().to_string(), "{id}");
        }

        // Their settings don't make the entry out of date, and one they turned off stays off.
        std::fs::write(&configs[0], read(&configs[0]).replace("\"args\"", "\"disabled\": true, \"args\"")).unwrap();
        assert!(plan(&fx.host, &req(&fx, &ids)).unwrap().actions.iter().all(|a| a.action == ActionKind::AlreadyCurrent));
        let asked =
            DoctorRequest { cli_path: Some(fx.cli.clone()), clients: ids.map(String::from).to_vec(), self_test: false, engines: false, ..Default::default() };
        let checks = doctor(&fx.host, &asked).checks;
        let status = |id: &str| checks.iter().find(|c| c.name == format!("registration:{id}")).unwrap().status;
        assert_eq!(ids.map(status), [CheckStatus::Warn, CheckStatus::Ok, CheckStatus::Ok]);

        // With its program gone too, turning it on again wouldn't be enough.
        std::fs::remove_file(&fx.cli).unwrap();
        let checks = doctor(&fx.host, &asked).checks;
        let fix = checks.iter().find(|c| c.name == "registration:claude_code").and_then(|c| c.remediation.as_deref()).unwrap();
        assert!(fix.contains("\"disabled\": true") && fix.contains("setup --client"), "{fix}");
    }
}

/// An entry on one line stays on one, and what isn't ours in it stays as it is written, also when
/// it is somewhere else in the file.
#[test]
fn setup_keeps_the_settings_in_a_one_line_yaml_entry() {
    let old = "keys: &keys {K: v}\nmcp_servers:\n  craft-anything: {env: {K: 'a, b', \"1\": no, command: x}, headers: *keys, command: /old/craft-anything-cli, args: [mcp]} # mine\n";
    let entry = serde_json::json!({"command": "/b/craft-anything-cli", "args": ["mcp"], "enabled": true});
    let hermes = clients(&Host::with_home("/h")).into_iter().find(|c| c.id == "hermes").unwrap();
    let want = old.replace("{env", "{enabled: true, env").replace("/old/craft-anything-cli", "\"/b/craft-anything-cli\"");
    assert_eq!(config::set_entry(&hermes, old, &entry).unwrap(), want);
}

#[test]
fn setup_keeps_a_crlf_config_crlf_and_a_second_run_changes_nothing() {
    let fx = fixture();
    let path = fx.host.home.join(".hermes/config.yaml");
    let crlf = HERMES.replace('\n', "\r\n");
    std::fs::write(&path, &crlf).unwrap();
    let r = req(&fx, &["hermes"]);
    assert_eq!(apply(&plan(&fx.host, &r).unwrap()).status, "configured");
    let after = read(&path);
    assert_eq!(after.matches('\n').count(), after.matches("\r\n").count(), "{after:?}");
    assert!(after.starts_with(&crlf), "the person's own lines are byte-identical: {after:?}");
    assert!(after.contains("craft-anything:\r\n"), "{after:?}");
    assert_eq!(plan(&fx.host, &r).unwrap().change_count(), 0);
    // A second run leaves the file byte for byte as it was.
    apply(&plan(&fx.host, &r).unwrap());
    assert_eq!(read(&path), after);
    // An LF file stays LF.
    std::fs::write(&path, HERMES).unwrap();
    assert_eq!(apply(&plan(&fx.host, &r).unwrap()).status, "configured");
    assert!(!read(&path).contains('\r'));
}

/// Repeated ids and aliases produce one write per client and an idempotent installation.
#[test]
fn repeated_client_ids_are_applied_once() {
    let fx = fixture();
    let request = req(&fx, &["claude_code", "claude-code", "codex", "claude_code"]);
    let plan = plan(&fx.host, &request).unwrap();
    assert_eq!(plan.actions.len(), 2);
    assert_eq!(plan.actions[0].client, "claude_code");
    assert_eq!(plan.actions[1].client, "codex");
    let report = apply(&plan);
    assert_eq!(report.status, "configured", "{report:?}");
    assert_eq!(report.results.len(), 2);
    assert!(report.results.iter().all(|r| r.outcome == Outcome::Configured));
    assert_eq!(apply(&crate::plan::plan(&fx.host, &request).unwrap()).status, "unchanged");
}

// Automation roots in the registration (rule 18).

#[test]
fn the_registration_names_the_home_folder_as_both_roots() {
    assert_eq!(mcp_args(Path::new("/home/someone")), ["mcp", "--automation-read-root", "/home/someone", "--automation-write-root", "/home/someone"]);
    assert_eq!(
        mcp_command("/b/craft-anything-cli".into(), Path::new("/home/someone")),
        ["/b/craft-anything-cli", "mcp", "--automation-read-root", "/home/someone", "--automation-write-root", "/home/someone"]
    );
}

/// The roots the person set stay as they are, and setup doesn't add the home folder to them.
#[test]
fn a_refresh_keeps_the_persons_roots_and_does_not_widen_them() {
    let existing = serde_json::json!({"command": "/old/craft-anything-cli", "args": [
        "mcp", "--automation-read-root", "/mine/a", "--automation-read-root", "/mine/b", "--automation-write-root", "/mine/w", "--restricted"
    ]});
    let kept = clients::command_keeping_args(&mcp_command("/new/cli".into(), Path::new("/home/someone")), &existing);
    assert_eq!(
        kept,
        ["/new/cli", "mcp", "--automation-read-root", "/mine/a", "--automation-read-root", "/mine/b", "--automation-write-root", "/mine/w", "--restricted"]
    );
}

#[test]
fn a_refresh_gives_a_rootless_entry_the_home_roots_and_keeps_its_other_arguments() {
    let existing = serde_json::json!({"command": "/old/craft-anything-cli", "args": ["mcp", "--all-tools"]});
    let kept = clients::command_keeping_args(&mcp_command("/new/cli".into(), Path::new("/home/someone")), &existing);
    assert_eq!(kept, ["/new/cli", "mcp", "--automation-read-root", "/home/someone", "--automation-write-root", "/home/someone", "--all-tools"]);
}

/// A command with arguments of its own is registered as it is, whatever the entry held.
#[test]
fn a_command_with_its_own_arguments_is_used_as_it_is() {
    let existing = serde_json::json!({"command": "/old/craft-anything-cli", "args": ["mcp", "--automation-read-root", "/mine"]});
    let command: Vec<String> = ["/new/cli", "mcp", "--restricted"].map(String::from).into();
    assert_eq!(clients::command_keeping_args(&command, &existing), command);
}

/// Doctor reads a registration from before roots were required as out of date, and setup fixes it;
/// one with the person's own roots reads as current.
#[test]
fn doctor_flags_a_rootless_registration_and_accepts_the_persons_roots() {
    let fx = fixture();
    let claude = clients(&fx.host).into_iter().find(|c| c.id == "claude_code").unwrap();
    let check = |fx: &Fx| {
        let rep = doctor(
            &fx.host,
            &DoctorRequest { cli_path: Some(fx.cli.clone()), clients: vec!["claude_code".into()], self_test: false, engines: false, ..Default::default() },
        );
        rep.checks.into_iter().find(|c| c.name == "registration:claude_code").unwrap().status
    };
    let rootless = clients::mcp_command(fx.cli.display().to_string(), Path::new("/x")).into_iter().take(2).collect::<Vec<_>>();
    let text = read(&claude.config);
    std::fs::write(&claude.config, config::set_entry(&claude, &text, &claude.desired_entry(&rootless)).unwrap()).unwrap();
    assert_eq!(check(&fx), CheckStatus::Warn, "a rootless entry is out of date");
    assert_eq!(apply(&plan(&fx.host, &req(&fx, &["claude_code"])).unwrap()).status, "configured");
    assert_eq!(check(&fx), CheckStatus::Ok);

    // The person's roots are folders that exist, since setup now refuses roots that don't.
    let mine_folder = fx.host.home.join("mine");
    std::fs::create_dir_all(&mine_folder).unwrap();
    let mine_folder = mine_folder.display().to_string();
    let mine = ["mcp".to_string(), "--automation-read-root".into(), mine_folder.clone(), "--automation-write-root".into(), mine_folder];
    let own: Vec<String> = [vec![fx.cli.display().to_string()], mine.to_vec()].concat();
    let text = read(&claude.config);
    std::fs::write(&claude.config, config::set_entry(&claude, &text, &claude.desired_entry(&own)).unwrap()).unwrap();
    assert_eq!(check(&fx), CheckStatus::Ok, "the person's roots are current, not widened to the home folder");
    assert!(plan(&fx.host, &req(&fx, &["claude_code"])).unwrap().actions.iter().all(|a| a.action == ActionKind::AlreadyCurrent));
}
