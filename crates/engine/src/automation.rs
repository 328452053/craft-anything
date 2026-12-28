//! Automation roots: the folders an agent entry point (`craft-anything-cli mcp`) may read and write.
//!
//! The entry point takes `--automation-read-root` (repeatable) and `--automation-write-root` (one),
//! and refuses to start without both. Every file path a tool call names is checked against them
//! (the MCP server does that, in its own boundary): a read needs a read root, a write needs the write
//! root, and the two are independent.
//!
//! Resolution: a relative path is resolved against the server process's working directory. The
//! longest existing part of a path is canonicalized, so a `..` or a symlink or junction that leaves
//! a root is refused, while a symlink that stays inside one is allowed. A part that doesn't exist yet
//! (a write target) is normalized lexically after that part, which cannot contain a link. The
//! comparison is between canonical paths, component by component, so `root2` is never inside `root`.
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

/// `path` made absolute and resolved as the OS would resolve it, for a part that exists; the rest
/// normalized lexically. `None` when that can't be worked out.
fn resolve(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().ok()?.join(path) };
    let parts: Vec<Component<'_>> = absolute.components().collect();
    // The longest leading part that exists: the OS resolves it (links and `..` included).
    for keep in (1..=parts.len()).rev() {
        let prefix: PathBuf = parts[..keep].iter().collect();
        let Ok(canon) = std::fs::canonicalize(&prefix) else { continue };
        let mut resolved = canon;
        // What follows doesn't exist, so it holds no link: `..` just steps up, as it would once
        // the folder existed.
        for part in &parts[keep..] {
            match part {
                Component::Normal(name) => resolved.push(name),
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        return Some(resolved);
    }
    None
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
    fn a_root_given_through_a_symlink_is_compared_by_its_target() {
        let (_dir, root, sibling) = layout();
        let link = sibling.join("via-link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let roots = AutomationRoots::new(std::slice::from_ref(&link), &link).unwrap();
        assert!(roots.contains(Access::Read, &root.join("sub")));
    }
}
