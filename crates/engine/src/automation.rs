//! Automation roots: the folders an agent entry point (`craft-anything-cli mcp`) may read and write.
//!
//! The entry point takes `--automation-read-root` (repeatable) and `--automation-write-root` (one),
//! and refuses to start without both. Every file path a tool call names is checked against them
//! (the MCP server does that, in its own boundary): a read needs a read root, a write needs the write
//! root, and the two are independent.
//!
//! Resolution: a relative path is resolved against the server process's working directory, then
//! walked one component at a time from the canonical drive or `/` root. Each component that exists
//! is canonicalized as it is pushed, so on Unix a symlink or junction is followed before any `..`
//! after it pops. Windows takes `..` off the path text before following any link, so there the
//! `..` components are folded textually first. Either way a `..` leaves a root exactly when the
//! OS would. A component that doesn't exist
//! yet (a write target) is pushed lexically, since nothing below it can exist. A dangling link counts
//! as existing and, failing to canonicalize, is refused. So `new/../escape/out.md` is judged by
//! where `escape` points, and a symlink that stays inside a root is allowed. The comparison is
//! between canonical paths, component by component, so `root2` is never inside `root`.
//! Tools don't expand `~`, so a path starting with `~/` is a relative name here, as it is there.
//!
//! Unresolvable paths are refused: the check fails closed.

use craft_anything_evidence::ToolError;
use std::path::{Component, Path, PathBuf};

/// What a path is checked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

impl Access {
    /// The word for it in messages and details: `read` or `write`.
    pub fn word(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
        }
    }
}

/// The validated, canonical roots of one server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomationRoots {
    read: Vec<PathBuf>,
    write: PathBuf,
}

impl AutomationRoots {
    /// Validate the roots from the command line: at least one existing read folder, and one existing
    /// write folder. Each is canonicalized, so a symlinked root is compared by where it points.
    pub fn new(read: &[PathBuf], write: &Path) -> Result<Self, ToolError> {
        if read.is_empty() {
            return Err(ToolError::invalid("At least one --automation-read-root is needed.")
                .with_remediation("Pass --automation-read-root <folder> (repeat it for more folders), and --automation-write-root <folder>."));
        }
        let mut canonical_read = Vec::new();
        for root in read {
            let canon = canonical_folder(root, "--automation-read-root")?;
            if !canonical_read.contains(&canon) {
                canonical_read.push(canon);
            }
        }
        let write = canonical_folder(write, "--automation-write-root")?;
        Ok(AutomationRoots { read: canonical_read, write })
    }

    /// The canonical read roots.
    pub fn read_roots(&self) -> &[PathBuf] {
        &self.read
    }

    /// The canonical write root.
    pub fn write_root(&self) -> &Path {
        &self.write
    }

    /// Whether `path` may be accessed in `access`: inside a read root for a read, inside the write
    /// root for a write. A path that can't be resolved is not allowed.
    pub fn contains(&self, access: Access, path: &Path) -> bool {
        let Some(resolved) = resolve(path) else { return false };
        match access {
            Access::Read => self.read.iter().any(|root| resolved.starts_with(root)),
            Access::Write => resolved.starts_with(&self.write),
        }
    }
}

/// A folder that must exist, canonicalized. `flag` names the option in the message.
fn canonical_folder(path: &Path, flag: &str) -> Result<PathBuf, ToolError> {
    if path.as_os_str().is_empty() {
        return Err(ToolError::invalid(format!("{flag} must not be empty.")));
    }
    match std::fs::canonicalize(path) {
        Ok(canon) if canon.is_dir() => Ok(canon),
        _ => Err(ToolError::invalid(format!("{flag} {} is not an existing folder.", path.display()))
            .with_remediation("Give a folder that exists; the server does not create it.")),
    }
}

/// `path` made absolute and resolved as the OS would resolve it: an iterative walk from the canonical
/// root, canonicalizing each component that exists before a later `..` can pop it, and pushing a
/// missing component lexically. `None` when a component can't be canonicalized (a dangling link, an
/// unreadable part), so the check fails closed.
fn resolve(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().ok()?.join(path) };
    // Windows removes `..` from the path text before it follows any link, so `root\link\..\..\x`
    // is opened beside `root`, not beside the link's target. Fold `..` textually there first; on
    // Unix the walk below follows the link before the `..` pops, as the OS does.
    let mut components: Vec<Component<'_>> = Vec::new();
    for part in absolute.components() {
        match part {
            Component::ParentDir if cfg!(windows) => {
                if matches!(components.last(), Some(Component::Normal(_))) {
                    components.pop();
                }
            }
            Component::CurDir if cfg!(windows) => {}
            part => components.push(part),
        }
    }
    let mut parts = components.into_iter().peekable();
    // The drive prefix and root are the anchor: canonicalize it once, before any walking.
    let mut anchor = PathBuf::new();
    while let Some(&part) = parts.peek() {
        if !matches!(part, Component::Prefix(_) | Component::RootDir) {
            break;
        }
        anchor.push(part.as_os_str());
        parts.next();
    }
    let mut resolved = std::fs::canonicalize(&anchor).ok()?;
    for part in parts {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                let next = resolved.join(name);
                match std::fs::symlink_metadata(&next) {
                    // It exists, a link included: follow it now, so a later `..` pops the target's
                    // parent, not the link's.
                    Ok(_) => resolved = std::fs::canonicalize(&next).ok()?,
                    // Missing, or below a file: nothing below it can exist, so the rest of the walk
                    // is lexical. (A project under a file is inside the root by location; making
                    // it is the engine's error to report, not a root refusal.)
                    Err(err) if matches!(err.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => resolved = next,
                    Err(_) => return None,
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder with a `root` and a sibling `root2` inside a fresh temp folder.
    fn layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let sibling = dir.path().join("root2");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        (dir, root, sibling)
    }

    #[test]
    fn inside_is_allowed_and_outside_is_refused() {
        let (_dir, root, sibling) = layout();
        std::fs::write(root.join("a.txt"), b"x").unwrap();
        std::fs::write(sibling.join("b.txt"), b"x").unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        assert!(roots.contains(Access::Read, &root.join("a.txt")));
        assert!(roots.contains(Access::Read, &root), "the root itself is allowed");
        assert!(!roots.contains(Access::Read, &sibling.join("b.txt")), "a sibling folder with the root's name as a prefix is outside");
    }

    #[test]
    fn dot_dot_that_leaves_the_root_is_refused() {
        let (_dir, root, sibling) = layout();
        std::fs::write(sibling.join("b.txt"), b"x").unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        assert!(roots.contains(Access::Read, &root.join("sub").join("..").join("a.txt")), "a `..` that stays inside is fine");
        assert!(!roots.contains(Access::Read, &root.join("..").join("root2").join("b.txt")));
        assert!(!roots.contains(Access::Read, &root.join("missing").join("..").join("..").join("root2").join("new.txt")));
    }

    #[test]
    fn a_missing_write_target_inside_is_allowed_and_outside_refused() {
        let (_dir, root, sibling) = layout();
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        assert!(roots.contains(Access::Write, &root.join("new").join("out.json")), "not yet created, inside");
        assert!(!roots.contains(Access::Write, &sibling.join("out.json")));
        assert!(!roots.contains(Access::Write, &root.join("..").join("out.json")));
    }

    #[test]
    fn read_and_write_roots_are_independent() {
        let (_dir, root, sibling) = layout();
        let read_only = root.clone();
        let write_only = sibling.clone();
        let roots = AutomationRoots::new(std::slice::from_ref(&read_only), &write_only).unwrap();
        assert!(roots.contains(Access::Read, &read_only.join("in.json")));
        assert!(!roots.contains(Access::Read, &write_only.join("out.json")), "the write root is not readable by default");
        assert!(roots.contains(Access::Write, &write_only.join("out.json")));
        assert!(!roots.contains(Access::Write, &read_only.join("in.json")), "a read root is not writable");
    }

    #[test]
    fn several_read_roots_each_count() {
        let (_dir, root, sibling) = layout();
        let roots = AutomationRoots::new(&[root.clone(), sibling.clone()], &root).unwrap();
        assert!(roots.contains(Access::Read, &sibling.join("x")));
        assert_eq!(roots.read_roots().len(), 2);
    }

    #[test]
    fn invalid_roots_are_refused_with_the_flag_named() {
        let (_dir, root, _sibling) = layout();
        let missing = root.join("nope");
        let err = AutomationRoots::new(&[], &root).unwrap_err();
        assert!(err.message.contains("--automation-read-root"), "{}", err.message);
        let err = AutomationRoots::new(std::slice::from_ref(&missing), &root).unwrap_err();
        assert!(err.message.contains("--automation-read-root") && err.message.contains("nope"), "{}", err.message);
        let file = root.join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        let err = AutomationRoots::new(std::slice::from_ref(&root), &file).unwrap_err();
        assert!(err.message.contains("--automation-write-root"), "{}", err.message);
        assert!(AutomationRoots::new(std::slice::from_ref(&root), Path::new("")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_inside_pointing_outside_is_refused_and_one_inside_is_allowed() {
        let (_dir, root, sibling) = layout();
        std::fs::write(sibling.join("secret.txt"), b"x").unwrap();
        std::os::unix::fs::symlink(sibling.join("secret.txt"), root.join("escape.txt")).unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("inner")).unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        assert!(!roots.contains(Access::Read, &root.join("escape.txt")), "a link to a file outside is outside");
        assert!(!roots.contains(Access::Write, &root.join("escape.txt")));
        assert!(roots.contains(Access::Read, &root.join("inner")), "a link that stays inside is inside");
    }

    #[cfg(unix)]
    #[test]
    fn a_dot_dot_after_a_missing_part_cannot_step_out_through_a_link() {
        let (_dir, root, sibling) = layout();
        std::os::unix::fs::symlink(&sibling, root.join("escape")).unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        assert!(
            !roots.contains(Access::Write, &root.join("new").join("..").join("escape").join("out.md")),
            "`..` after a missing folder returns to the root, then the link is followed out of it"
        );
        assert!(
            roots.contains(Access::Write, &root.join("missing").join("..").join("file.txt")),
            "a `..` that re-enters the root and names a path inside it stays allowed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_that_points_outside_is_refused() {
        let (_dir, root, sibling) = layout();
        std::os::unix::fs::symlink(sibling.join("not-yet.md"), root.join("dangling")).unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        assert!(
            !roots.contains(Access::Write, &root.join("dangling").join("out.md")),
            "a write through a link the OS would follow outside the root is refused"
        );
    }

    /// Windows folds `..` in the path text before following a junction, so
    /// `root\\link\\..\\..\\secret.txt` opens beside `root`, even though the link points two
    /// folders below it. The check must refuse it; following the link first would admit it.
    #[cfg(windows)]
    #[test]
    fn windows_dot_dot_is_folded_before_a_junction_is_followed() {
        let (_dir, root, sibling) = layout();
        std::fs::create_dir_all(root.join("a").join("b")).unwrap();
        std::fs::write(sibling.join("secret.txt"), b"x").unwrap();
        let made = std::process::Command::new("cmd").args(["/D", "/C", "mklink", "/J"]).arg(root.join("link")).arg(root.join("a").join("b")).output().unwrap();
        assert!(made.status.success(), "mklink /J: {}", String::from_utf8_lossy(&made.stderr));
        let roots = AutomationRoots::new(std::slice::from_ref(&root), &root).unwrap();
        let escape = root.join("link").join("..").join("..").join("root2").join("secret.txt");
        assert!(!roots.contains(Access::Read, &escape), "Windows opens this beside the root: {escape:?}");
        assert!(roots.contains(Access::Read, &root.join("link").join("..").join("inside.txt")), "one `..` stays inside");
    }

    #[cfg(unix)]
    #[test]
    fn a_root_given_through_a_symlink_is_compared_by_its_target() {
        let (_dir, root, sibling) = layout();
        let link = sibling.join("via-link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&link), &link).unwrap();
        assert!(roots.contains(Access::Read, &root.join("sub")));
    }
}
