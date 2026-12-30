//! Reads confined to one folder: a file kept beside an archive is read only when the folder itself,
//! every folder between it and the file, and the file are real (not symbolic links or Windows
//! junctions), and the read is bounded by the caller's cap.

use std::fs::{File, Metadata};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Why [`read_confined`] refused a file. Each variant says which part of the path was at fault.
#[derive(Debug)]
pub enum ConfinedRefusal {
    /// A part of the path isn't one plain name (empty, `.`, `..`, or holds a separator).
    UnsafeName(String),
    /// The folder, a folder between it and the file, or the file is a symbolic link or a Windows
    /// junction or other reparse point, so it could lead outside the folder.
    Link(PathBuf),
    /// Nothing is there at this part of the path.
    Missing(PathBuf),
    /// A part that must be a folder isn't one, or the file isn't a regular file.
    NotRegular(PathBuf),
    /// The file holds more than the cap (its size, or what a read found, is over `cap`).
    TooLarge { cap: u64 },
    /// Reading the path failed for another reason.
    Io(PathBuf, std::io::Error),
}

impl std::fmt::Display for ConfinedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfinedRefusal::UnsafeName(name) => write!(f, "{name:?} isn't a plain file or folder name"),
            ConfinedRefusal::Link(at) => write!(f, "{} is a link or junction, so it could lead outside its folder; it was not read", at.display()),
            ConfinedRefusal::Missing(at) => write!(f, "{} is missing", at.display()),
            ConfinedRefusal::NotRegular(at) => write!(f, "{} is not a regular file", at.display()),
            ConfinedRefusal::TooLarge { cap } => write!(f, "it is larger than the {cap} bytes that may be read"),
            ConfinedRefusal::Io(at, e) => write!(f, "{}: {e}", at.display()),
        }
    }
}

/// Read the file at `root` joined with `parts` (plain names, the last one the file's), holding at most
/// `cap` bytes. One byte past `cap` is read at most, so a file that grows after its size was checked
/// can't be read whole. Every part is checked by name before it is opened; see [`open_confined`] for
/// what the open itself guarantees on each platform.
pub fn read_confined(root: &Path, parts: &[&str], cap: u64) -> Result<Vec<u8>, ConfinedRefusal> {
    let (mut file, metadata) = open_confined(root, parts)?;
    let at = join(root, parts);
    if metadata.len() > cap {
        return Err(ConfinedRefusal::TooLarge { cap });
    }
    let mut bytes = Vec::new();
    file.by_ref().take(cap.saturating_add(1)).read_to_end(&mut bytes).map_err(|e| ConfinedRefusal::Io(at, e))?;
    if bytes.len() as u64 > cap {
        return Err(ConfinedRefusal::TooLarge { cap });
    }
    Ok(bytes)
}

fn join(root: &Path, parts: &[&str]) -> PathBuf {
    parts.iter().fold(root.to_path_buf(), |at, part| at.join(part))
}

/// Whether `parts` is one plain name per element, so nothing in it can climb out of the folder.
fn check_names(parts: &[&str]) -> Result<(), ConfinedRefusal> {
    for part in parts {
        let mut components = Path::new(part).components();
        let plain = matches!(components.next(), Some(std::path::Component::Normal(_))) && components.next().is_none();
        if !plain || part.contains(['/', '\\', ':', '\0']) {
            return Err(ConfinedRefusal::UnsafeName((*part).to_string()));
        }
    }
    Ok(())
}

/// Whether a metadata record is a symbolic link or, on Windows, any reparse point (a junction, a
/// mount point or a symlink the standard library doesn't name as one).
pub fn is_link(m: &Metadata) -> bool {
    m.file_type().is_symlink() || is_reparse(m)
}

#[cfg(windows)]
fn is_reparse(m: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    // FILE_ATTRIBUTE_REPARSE_POINT
    const REPARSE_POINT: u32 = 0x0000_0400;
    m.file_attributes() & REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_: &Metadata) -> bool {
    false
}

fn lstat(at: &Path) -> Result<Metadata, ConfinedRefusal> {
    std::fs::symlink_metadata(at).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { ConfinedRefusal::Missing(at.to_path_buf()) } else { ConfinedRefusal::Io(at.to_path_buf(), e) }
    })
}

/// Check every part of `root` + `parts` without following links, and return the file's own metadata.
/// Names the part that fails, so the refusal can say why.
fn check_parts(root: &Path, parts: &[&str]) -> Result<Metadata, ConfinedRefusal> {
    let Some((file, folders)) = parts.split_last() else { return Err(ConfinedRefusal::UnsafeName(String::new())) };
    check_names(parts)?;
    let root_meta = lstat(root)?;
    if is_link(&root_meta) {
        return Err(ConfinedRefusal::Link(root.to_path_buf()));
    }
    if !root_meta.is_dir() {
        return Err(ConfinedRefusal::NotRegular(root.to_path_buf()));
    }
    let mut at = root.to_path_buf();
    for folder in folders {
        at.push(folder);
        let m = lstat(&at)?;
        if is_link(&m) {
            return Err(ConfinedRefusal::Link(at));
        }
        if !m.is_dir() {
            return Err(ConfinedRefusal::NotRegular(at));
        }
    }
    at.push(file);
    let m = lstat(&at)?;
    if is_link(&m) {
        return Err(ConfinedRefusal::Link(at));
    }
    if !m.is_file() {
        return Err(ConfinedRefusal::NotRegular(at));
    }
    Ok(m)
}

/// Open the file at `root` + `parts` with every part checked. On Unix the folders are opened one
/// at a time relative to the folder above with `O_NOFOLLOW`, and the file the same way, so a part
/// swapped for a link after the check is refused by the kernel and nothing outside `root` is opened.
/// The folder handles are search-only where the platform has them (`O_PATH` on Linux, `O_SEARCH`
/// on macOS and the BSDs), so traversing to a known file needs execute permission on the folders,
/// not read permission to list them, as a direct open of the known path would.
/// On Windows the parts are checked by their attributes and the file is opened as a reparse point
/// itself (`FILE_FLAG_OPEN_REPARSE_POINT`), so a junction raced in is refused rather than followed;
/// std has no safe `openat`, so a folder swapped between that check and the open is caught only by
/// the reparse check on the opened handle. That is the residual on Windows.
fn open_confined(root: &Path, parts: &[&str]) -> Result<(File, Metadata), ConfinedRefusal> {
    let pre = check_parts(root, parts)?;
    open_checked(root, parts, &pre)
}

#[cfg(unix)]
fn open_checked(root: &Path, parts: &[&str], pre: &Metadata) -> Result<(File, Metadata), ConfinedRefusal> {
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;
    use std::os::unix::fs::MetadataExt as _;
    let Some((file, folders)) = parts.split_last() else { return Err(ConfinedRefusal::UnsafeName(String::new())) };
    let refused = |at: PathBuf, e: Errno| match e {
        Errno::ENOENT => ConfinedRefusal::Missing(at),
        Errno::ELOOP => ConfinedRefusal::Link(at),
        Errno::ENOTDIR => ConfinedRefusal::NotRegular(at),
        other => ConfinedRefusal::Io(at, std::io::Error::from(other)),
    };
    // Search-only folder handles where supported; a plain read handle elsewhere.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let access = OFlag::O_PATH;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    let access = OFlag::O_SEARCH;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "netbsd"
    )))]
    let access = OFlag::O_RDONLY;
    let dir_flags = access | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    // An `O_PATH` open of a link succeeds and names the link itself, where the other handles fail
    // with `ELOOP`, so each folder handle is checked to be a folder and not a link before use.
    let folder_handle = |fd: std::os::fd::OwnedFd, at: &Path| -> Result<File, ConfinedRefusal> {
        let dir = File::from(fd);
        let metadata = dir.metadata().map_err(|e| ConfinedRefusal::Io(at.to_path_buf(), e))?;
        if metadata.file_type().is_symlink() {
            return Err(ConfinedRefusal::Link(at.to_path_buf()));
        }
        if !metadata.is_dir() {
            return Err(ConfinedRefusal::NotRegular(at.to_path_buf()));
        }
        Ok(dir)
    };
    let mut at = root.to_path_buf();
    let mut dir = folder_handle(open(root, dir_flags, Mode::empty()).map_err(|e| refused(at.clone(), e))?, &at)?;
    for folder in folders {
        at.push(folder);
        let next = openat(&dir, *folder, dir_flags, Mode::empty()).map_err(|e| refused(at.clone(), e))?;
        dir = folder_handle(next, &at)?;
    }
    at.push(file);
    let file_flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let fd = openat(&dir, *file, file_flags, Mode::empty()).map_err(|e| refused(at.clone(), e))?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(|e| ConfinedRefusal::Io(at.clone(), e))?;
    if !metadata.is_file() {
        return Err(ConfinedRefusal::NotRegular(at));
    }
    // The same file the check saw. A different one means a part was swapped after the check, which is
    // what a link escape looks like, so it is refused as one.
    if metadata.dev() != pre.dev() || metadata.ino() != pre.ino() {
        return Err(ConfinedRefusal::Link(at));
    }
    Ok((file, metadata))
}

#[cfg(not(unix))]
fn open_checked(root: &Path, parts: &[&str], _pre: &Metadata) -> Result<(File, Metadata), ConfinedRefusal> {
    use std::os::windows::fs::OpenOptionsExt as _;
    // FILE_FLAG_OPEN_REPARSE_POINT: open a raced-in link itself, so the reparse check below refuses it.
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let at = join(root, parts);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(&at)
        .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { ConfinedRefusal::Missing(at.clone()) } else { ConfinedRefusal::Io(at.clone(), e) })?;
    let metadata = file.metadata().map_err(|e| ConfinedRefusal::Io(at.clone(), e))?;
    if is_link(&metadata) {
        return Err(ConfinedRefusal::Link(at));
    }
    if !metadata.is_file() {
        return Err(ConfinedRefusal::NotRegular(at));
    }
    Ok((file, metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_regular_companion_tree_reads_in_full() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("native").join("deep")).unwrap();
        std::fs::write(dir.path().join("native").join("deep").join("a.node"), b"native").unwrap();
        let read = read_confined(dir.path(), &["native", "deep", "a.node"], 64).unwrap();
        assert_eq!(read, b"native");
    }

    #[test]
    fn a_file_over_the_cap_is_refused_as_too_large_and_at_most_one_byte_past_it_is_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("big.bin"), vec![7u8; 100]).unwrap();
        assert!(matches!(read_confined(dir.path(), &["big.bin"], 10), Err(ConfinedRefusal::TooLarge { cap: 10 })));
        assert!(matches!(read_confined(dir.path(), &["big.bin"], 100), Ok(b) if b.len() == 100));
    }

    #[test]
    fn a_missing_part_and_a_folder_in_the_file_s_place_are_named() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        assert!(matches!(read_confined(dir.path(), &["nope"], 8), Err(ConfinedRefusal::Missing(_))));
        assert!(matches!(read_confined(dir.path(), &["sub"], 8), Err(ConfinedRefusal::NotRegular(_))));
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        assert!(matches!(read_confined(dir.path(), &["file", "under"], 8), Err(ConfinedRefusal::NotRegular(_) | ConfinedRefusal::Missing(_))));
    }

    #[test]
    fn names_that_could_climb_out_are_refused_before_anything_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [&["..", "x"][..], &["a", "..", "x"], &["a/b"], &["c:d"], &[""], &[]] {
            assert!(matches!(read_confined(dir.path(), bad, 8), Err(ConfinedRefusal::UnsafeName(_))), "{bad:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_known_file_is_read_through_folders_that_cannot_be_listed() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("app.asar.unpacked");
        let native = root.join("native");
        std::fs::create_dir_all(&native).unwrap();
        std::fs::write(native.join("lib.node"), b"native").unwrap();
        // Execute-only folders: the known path can be traversed, the folders cannot be listed.
        for folder in [&root, &native] {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o111)).unwrap();
        }
        let read = read_confined(&root, &["native", "lib.node"], 64);
        for folder in [&root, &native] {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(read.unwrap(), b"native");
    }

    #[cfg(unix)]
    #[test]
    fn a_companion_root_that_is_a_link_is_refused_and_nothing_outside_is_read() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"not yours").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("app.asar.unpacked");
        std::os::unix::fs::symlink(outside.path(), &root).unwrap();
        assert!(matches!(read_confined(&root, &["secret.txt"], 64), Err(ConfinedRefusal::Link(_))));
    }

    #[cfg(unix)]
    #[test]
    fn an_intermediate_folder_that_is_a_link_is_refused() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join("inner")).unwrap();
        std::fs::write(outside.path().join("inner").join("secret.txt"), b"not yours").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("app.asar.unpacked");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(outside.path().join("inner"), root.join("native")).unwrap();
        assert!(matches!(read_confined(&root, &["native", "secret.txt"], 64), Err(ConfinedRefusal::Link(at)) if at.ends_with("native")));
        std::os::unix::fs::symlink(outside.path(), root.join("up")).unwrap();
        assert!(matches!(read_confined(&root, &["up", "inner", "secret.txt"], 64), Err(ConfinedRefusal::Link(_))));
    }

    #[cfg(unix)]
    #[test]
    fn a_final_file_that_is_a_link_is_refused_even_when_it_points_at_a_regular_file() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"not yours").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("app.asar.unpacked");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), root.join("lib.node")).unwrap();
        assert!(matches!(read_confined(&root, &["lib.node"], 64), Err(ConfinedRefusal::Link(_))));
        let dangling = root.join("gone.node");
        std::os::unix::fs::symlink(outside.path().join("nothing"), &dangling).unwrap();
        assert!(matches!(read_confined(&root, &["gone.node"], 64), Err(ConfinedRefusal::Link(_))));
    }
}
