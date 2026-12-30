//! File safety: bounded regular-file reads and atomic writes (temp file, fsync, rename),
//! optionally private (0600 on Unix), and whether copies in a folder can clone.

use craft_anything_evidence::{ErrorCode, ToolError};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Open a regular file and return metadata from the opened handle. Symlinks to regular files
/// are allowed. On Unix, a path replaced by a FIFO cannot block the open before its type is checked.
pub fn open_regular_file(path: &Path) -> Result<(std::fs::File, std::fs::Metadata), ToolError> {
    let invalid = || ToolError::invalid(format!("{} is not a regular file", path.display()));
    let before = std::fs::metadata(path).map_err(|e| ToolError::io(path.display(), e))?;
    if !before.is_file() {
        return Err(invalid());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|e| ToolError::io(path.display(), e))?;
    let metadata = file.metadata().map_err(|e| ToolError::io(path.display(), e))?;
    if !metadata.is_file() {
        return Err(invalid());
    }
    Ok((file, metadata))
}

/// Open an owner-only regular file for an OS lock, without following a symlink or creating
/// its parent directory. A lock file's identity must remain in place while anyone may use it.
/// `create` is false when the existing file itself (such as an inbox request) owns the lock.
pub fn open_lock_file(path: &Path, create: bool) -> Result<std::fs::File, ToolError> {
    let invalid = || ToolError::invalid(format!("{} is not a regular lock file", path.display()));
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => return Err(invalid()),
        Ok(_) => {}
        Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(ToolError::io(path.display(), error)),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: inspect a raced-in link itself, not its destination.
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|error| ToolError::io(path.display(), error))?;
    let metadata = file.metadata().map_err(|error| ToolError::io(path.display(), error))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|error| ToolError::io(path.display(), error))?;
    }
    Ok(file)
}

/// An exclusive OS lock taken by [`lock_exclusive`]; released when dropped, or by the system when
/// the process ends, however it ends.
#[derive(Debug)]
pub struct HeldLock {
    _file: std::fs::File,
}

/// How long a waiter for [`lock_exclusive`] sleeps between tries.
const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// Take an exclusive OS lock on the lock file at `path` (created owner-only if missing, never
/// through a link; its folder must exist), held until the returned guard is dropped. Another
/// process or handle holding it is waited for at most `wait`, then this fails with a plain
/// `TimedOut` error naming the file; `cancel` is checked between tries. Use it to make a
/// read, change and replace of a file shared between processes one step.
pub fn lock_exclusive(path: &Path, wait: std::time::Duration, cancel: Option<&crate::cancel::CancelToken>) -> Result<HeldLock, ToolError> {
    let file = open_lock_file(path, true)?;
    let started = std::time::Instant::now();
    loop {
        if let Some(cancel) = cancel {
            cancel.check()?;
        }
        match file.try_lock() {
            Ok(()) => return Ok(HeldLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) if started.elapsed() < wait => std::thread::sleep(LOCK_POLL),
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(ToolError::new(ErrorCode::TimedOut, format!("{} stayed locked by another program for {} s.", path.display(), wait.as_secs_f32()))
                    .with_remediation("Another Craft Anything window, CLI or run is writing the same file. Try again in a moment; nothing was changed."));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(ToolError::io(path.display(), e)),
        }
    }
}

/// Chunk size for bounded file reads so growth stays predictable without a giant stack buffer.
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Build the `OverLimit` error returned when a capped read cannot reserve its buffer.
fn reserve_over_limit(path: &Path, requested: u64, max: u64) -> ToolError {
    ToolError::new(ErrorCode::OverLimit, format!("{} needs a {requested} byte buffer that could not be reserved (limit is {max})", path.display()))
        .with_remediation("Free memory or lower the size limit parameter.")
}

/// Build the `OverLimit` error returned when a stream yields more than `max` bytes.
fn read_over_limit(path: &Path, max: u64) -> ToolError {
    ToolError::new(ErrorCode::OverLimit, format!("{} contains more than {max} bytes; the read limit was reached", path.display()))
        .with_remediation("Raise the size limit parameter if you really want to read it.")
}

/// Read up to `max` bytes from `reader`, pre-reserving up to `size_hint.min(max)` and checking
/// buffer reservations before every growth step so allocation failure returns `OverLimit` instead
/// of aborting. Rejects streams that contain more than `max` bytes without overflowing `max`.
fn read_capped_with_hint<R: std::io::Read>(reader: &mut R, path: &Path, size_hint: u64, max: u64) -> Result<Vec<u8>, ToolError> {
    let initial_hint = size_hint.min(max);
    let initial = usize::try_from(initial_hint).map_err(|_| reserve_over_limit(path, initial_hint, max))?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(initial).map_err(|_| reserve_over_limit(path, initial_hint, max))?;

    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let remaining = max.saturating_sub(total);
        let to_read = if remaining == 0 { 1 } else { usize::try_from(remaining).unwrap_or(chunk.len()).min(chunk.len()) };
        let Some(buf) = chunk.get_mut(..to_read) else {
            return Err(ToolError::io(path.display(), std::io::Error::other("read chunk slice out of bounds")));
        };
        match reader.read(buf) {
            Ok(0) => return Ok(bytes),
            Ok(n) => {
                if remaining == 0 {
                    return Err(read_over_limit(path, max));
                }
                let next_total = total.checked_add(n as u64).ok_or_else(|| read_over_limit(path, max))?;
                if next_total > max {
                    return Err(read_over_limit(path, max));
                }
                let Some(slice) = chunk.get(..n) else {
                    return Err(ToolError::io(path.display(), std::io::Error::other("reader returned more bytes than requested")));
                };
                if bytes.capacity().saturating_sub(bytes.len()) < n {
                    let max_more = usize::try_from(remaining).unwrap_or(usize::MAX);
                    let grow = bytes.len().max(n).min(max_more);
                    bytes.try_reserve_exact(grow).or_else(|_| bytes.try_reserve_exact(n)).map_err(|_| reserve_over_limit(path, next_total, max))?;
                }
                bytes.extend_from_slice(slice);
                total = next_total;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(ToolError::io(path.display(), error)),
        }
    }
}

/// Read a whole regular file, enforcing `max` on the bytes read as well as the size metadata.
/// Reserves the buffer fallibly before reading and before growing, so an unsatisfiable buffer
/// returns `OverLimit` instead of aborting the process.
pub fn read_file_capped(path: &Path, max: u64) -> Result<Vec<u8>, ToolError> {
    let (mut file, metadata) = open_regular_file(path)?;
    read_open_file_capped(&mut file, path, &metadata, max)
}

/// Read an already opened regular file with the same cap, including when its caller holds an
/// OS lock and must not reopen a second handle to read it. The caller supplies handle metadata.
pub fn read_open_file_capped(file: &mut std::fs::File, path: &Path, metadata: &std::fs::Metadata, max: u64) -> Result<Vec<u8>, ToolError> {
    if !metadata.is_file() {
        return Err(ToolError::invalid(format!("{} is not a regular file", path.display())));
    }
    if metadata.len() > max {
        return Err(ToolError::new(ErrorCode::OverLimit, format!("{} is {} bytes; the limit is {max}", path.display(), metadata.len()))
            .with_remediation("Raise the size limit parameter if you really want to read it."));
    }
    read_capped_with_hint(file, path, metadata.len(), max)
}

/// Write `bytes` to `path` atomically, keeping the existing file's permissions when it exists.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    write_impl(path, bytes, false)
}

/// Write `bytes` to `path` atomically with owner-only permissions (0600 on Unix). Used for
/// configuration files that may hold paths or tokens, and for the key fallback file.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    write_impl(path, bytes, true)
}

/// Symbolic links followed by [`follow_links`] before it gives up, as many as Linux follows.
const MAX_LINKS: usize = 40;

/// The file a write to `path` should replace: `path` itself, or what it leads to when it is a
/// symbolic link (through a chain of them, and whether or not that file exists yet). The atomic
/// writes replace a link rather than follow it, so a writer of a config file that people keep as
/// a link (into a dotfiles folder, say) passes them this. Other callers must not: replacing or
/// refusing a link can be what keeps them from writing outside their own folder.
pub fn follow_links(path: &Path) -> Result<std::path::PathBuf, ToolError> {
    let mut at = path.to_path_buf();
    for _ in 0..=MAX_LINKS {
        match std::fs::symlink_metadata(&at) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let to = std::fs::read_link(&at).map_err(|e| ToolError::io(at.display(), e))?;
                // A relative target starts at the link's folder; an absolute one replaces it.
                at = match at.parent() {
                    Some(dir) => dir.join(to),
                    None => to,
                };
            }
            Ok(_) => return Ok(at),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(at),
            Err(e) => return Err(ToolError::io(at.display(), e)),
        }
    }
    Err(ToolError::io(path.display(), std::io::Error::other("too many levels of symbolic links")))
}

/// Restrict an existing, caller-selected private-data directory to its owner (0700 on Unix).
/// This changes the supplied directory, including an existing custom config directory, not its
/// ancestors. The caller must select a dedicated directory, not an unrelated shared folder.
/// Returns an error if permissions cannot be set; does not create the directory.
pub fn set_private_dir(dir: &Path) -> Result<(), ToolError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| ToolError::io(dir.display(), e))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn write_impl(path: &Path, bytes: &[u8], private: bool) -> Result<(), ToolError> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        Some(_) => std::path::PathBuf::from("."),
        None => return Err(ToolError::invalid(format!("{} has no parent folder", path.display()))),
    };
    std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
    let existing_perms = std::fs::metadata(path).ok().map(|m| m.permissions());
    // A new file's final permissions are the folder's default, noted from an empty probe file
    // before the temporary file exists: the temporary file itself is private from its first open,
    // so its own creation says nothing about the default, and chmodding it after a default-mode
    // creation would leave a window in which another process could open it and keep a readable
    // descriptor. The final permissions are applied only once the contents are complete.
    let final_perms = match (private, existing_perms) {
        (true, _) => None,
        (false, Some(perms)) => Some(perms),
        (false, None) => Some(default_permissions(&dir, path)?),
    };
    let (tmp, mut f) = create_temp(&dir, path, true, &COUNTER)?;
    let result = (|| {
        f.write_all(bytes).map_err(|e| ToolError::io(tmp.display(), e))?;
        f.sync_all().map_err(|e| ToolError::io(tmp.display(), e))?;
        match &final_perms {
            Some(perms) => std::fs::set_permissions(&tmp, perms.clone()).map_err(|e| ToolError::io(tmp.display(), e))?,
            None => set_private(&tmp)?,
        }
        drop(f);
        rename_retrying(&tmp, path).map_err(|e| ToolError::io(path.display(), e))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// The permissions a new file in `dir` gets by default, read from an empty probe file created
/// there and removed again. Nothing is ever written to the probe, so its default permissions
/// expose nothing; it exists only because the temporary files that carry contents are created
/// private (mode 0600 on Unix) from their first open and so cannot report the default.
fn default_permissions(dir: &Path, destination: &Path) -> Result<std::fs::Permissions, ToolError> {
    let (probe, file) = create_temp(dir, destination, false, &COUNTER)?;
    let permissions = file.metadata().map(|m| m.permissions()).map_err(|e| ToolError::io(probe.display(), e));
    drop(file);
    let removed = remove_retrying(&probe).map_err(|e| ToolError::io(probe.display(), e));
    permissions.and_then(|permissions| removed.map(|()| permissions))
}

/// Write `bytes` to a new file at `path` without ever replacing one that exists. Equivalent to
/// `AtomicFile::create`, a write, then `commit(false)`: the caller's earlier check of `path` can be
/// stale, so the no-replace rule is enforced at the moment the file appears.
pub fn write_new_atomic(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    let mut file = AtomicFile::create(path)?;
    std::io::Write::write_all(&mut file, bytes).map_err(|e| ToolError::io(path.display(), e))?;
    file.commit(false)
}

/// A file written in full under a temporary name in its destination's folder, then moved into
/// place by [`AtomicFile::commit`]. Dropping it without committing removes the temporary file, so a
/// failed or abandoned write leaves nothing behind and the destination is untouched.
#[derive(Debug)]
pub struct AtomicFile {
    dest: PathBuf,
    tmp: PathBuf,
    file: Option<std::fs::File>,
    /// The permissions a new file here gets by default, noted from an empty probe file before
    /// the temporary file is created private; restored at commit when there is no existing file
    /// whose permissions are kept.
    default_permissions: std::fs::Permissions,
    /// True until the temporary name has gone (renamed or removed); only then may Drop remove it.
    tmp_present: bool,
}

impl AtomicFile {
    /// Reserve a new temporary file beside `dest`, creating the folder if needed.
    pub fn create(dest: &Path) -> Result<AtomicFile, ToolError> {
        let dir = match dest.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            Some(_) => PathBuf::from("."),
            None => return Err(ToolError::invalid(format!("{} has no parent folder", dest.display()))),
        };
        std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
        // The contents are private while they are written, whatever the destination's permissions
        // will be: replacing a mode-0600 file must not expose the new contents in between. The
        // temporary file is therefore created private in its first open (mode 0600 on Unix);
        // creating it with default permissions and chmodding it afterwards, even while empty,
        // would let another process open it in between and keep a readable descriptor. The
        // default permissions a new file would get are noted from an empty probe file instead.
        let default_permissions = default_permissions(&dir, dest)?;
        let (tmp, file) = create_temp(&dir, dest, true, &COUNTER)?;
        Ok(AtomicFile { dest: dest.to_path_buf(), tmp, file: Some(file), default_permissions, tmp_present: true })
    }

    /// Flush the bytes to disk and put the file at its destination. With `replace` an existing file
    /// there is renamed over (keeping its permissions). Without it the file is hard-linked into place,
    /// which fails with "already exists" when the destination exists, a dangling symbolic link
    /// included; nothing is replaced in that case. The temporary name is removed either way.
    ///
    /// Known limitation, accepted deliberately: a filesystem without hard links (FAT and exFAT
    /// volumes are the common case) cannot take a no-replace commit at all, so such a save fails
    /// with the operating system's error and the workaround in [`hard_link_error`]. The portable
    /// atomic no-replace renames (`renameat2` with `RENAME_NOREPLACE`, `renamex_np` with
    /// `RENAME_EXCL`, `MoveFileEx` without the replace flag) have no safe wrapper in the APIs
    /// this crate allows itself (unsafe code is denied outside the one named Windows module,
    /// and no current dependency exposes one), and falling back to checking existence and then
    /// renaming would reopen the overwrite race the no-replace commit exists to close. A safe
    /// platform wrapper belongs in its own change, with its own review.
    pub fn commit(mut self, replace: bool) -> Result<(), ToolError> {
        let Some(file) = self.file.take() else {
            return Err(ToolError::internal("an atomic file was committed twice"));
        };
        let result = (|| {
            // Only now, with the contents complete, does the file take the permissions it will
            // have at its destination: the existing file's when replacing, else a new file's.
            let permissions = match std::fs::metadata(&self.dest) {
                Ok(existing) if replace => existing.permissions(),
                _ => self.default_permissions.clone(),
            };
            std::fs::set_permissions(&self.tmp, permissions).map_err(|e| ToolError::io(self.tmp.display(), e))?;
            file.sync_all().map_err(|e| ToolError::io(self.tmp.display(), e))?;
            drop(file);
            if replace {
                rename_retrying(&self.tmp, &self.dest).map_err(|e| ToolError::io(self.dest.display(), e))?;
                // The temporary name is gone after a rename, so it is not removed again below.
                self.tmp_present = false;
                return Ok(());
            }
            match std::fs::hard_link(&self.tmp, &self.dest) {
                Ok(()) => Ok(()),
                Err(e) => Err(hard_link_error(&self.dest, e)),
            }
        })();
        self.remove_temp();
        result
    }

    fn remove_temp(&mut self) {
        if self.tmp_present {
            self.tmp_present = false;
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// The error for a failed no-replace commit: the destination was already there, or the folder's
/// filesystem may not support hard links at all (see the limitation on [`AtomicFile::commit`]),
/// in which case the workaround is named rather than leaving the bare operating-system error.
fn hard_link_error(dest: &Path, error: std::io::Error) -> ToolError {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::AlreadyExists => ToolError::invalid(format!("{} already exists, and was not replaced.", dest.display()))
            .with_remediation("Choose another file name, or replace it with overwrite=true."),
        ErrorKind::Unsupported | ErrorKind::PermissionDenied | ErrorKind::InvalidInput => ToolError::io(dest.display(), error).with_remediation(
            "If this folder is on a filesystem without hard links (a FAT or exFAT volume, for example), \
             a save that must not replace an existing file cannot be committed there. Save in a folder \
             on a filesystem that supports hard links, or use overwrite=true if replacing a file that \
             appears there in the meantime is acceptable.",
        ),
        _ => ToolError::io(dest.display(), error),
    }
}

impl std::io::Write for AtomicFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.file.as_mut() {
            Some(file) => file.write(buf),
            None => Err(std::io::Error::other("the atomic file is already committed")),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        self.file = None;
        self.remove_temp();
    }
}

/// Reserve a short, new temporary file before entering the cleanup scope. A collision belongs to
/// another write, so it must never be truncated or removed by this call. With `private` the file
/// is owner-only from its first open (mode 0600 on Unix, before the umask is applied); every
/// temporary file that will carry contents is created that way, and only the empty probe in
/// [`default_permissions`] is not. Windows has no equivalent in the safe APIs this crate allows
/// itself (no security descriptor can be passed through `OpenOptions`), so there the file takes
/// the folder's access control list, which under the user's profile is already private to them.
fn create_temp(dir: &Path, destination: &Path, private: bool, counter: &AtomicU64) -> Result<(std::path::PathBuf, std::fs::File), ToolError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        if private {
            options.mode(0o600);
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    let destination_name = destination.file_name().and_then(|name| name.to_str());
    for _ in 0..64 {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let name = format!(".craft-anything.tmp-{}-{n}", std::process::id());
        // Conservatively exclude case-insensitive and Windows trailing-dot/space aliases.
        if destination_name.is_some_and(|destination| destination.trim_end_matches(['.', ' ']).eq_ignore_ascii_case(&name)) {
            continue;
        }
        let tmp = dir.join(name);
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(ToolError::io(tmp.display(), error)),
        }
    }
    let error = std::io::Error::new(std::io::ErrorKind::AlreadyExists, "could not reserve an unused temporary file");
    Err(ToolError::io(dir.display(), error))
}

/// The same brief retry as [`rename_retrying`], for removing the empty probe file.
fn remove_retrying(path: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

/// On Windows a file another program has open for a moment (an antivirus scan, the search
/// indexer) can't be replaced: try again briefly before giving up.
fn rename_retrying(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

#[cfg(unix)]
fn set_private(path: &Path) -> Result<(), ToolError> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| ToolError::io(path.display(), e))
}

#[cfg(not(unix))]
fn set_private(_path: &Path) -> Result<(), ToolError> {
    // Windows: files under the user's profile are already private to the user by default ACLs.
    Ok(())
}

/// Copy `from` to `to` only if `to` does not exist yet (the first backup is never overwritten).
/// Returns true when a copy was made, false when a backup already existed.
pub fn backup_once(from: &Path, to: &Path) -> Result<bool, ToolError> {
    if to.exists() {
        return Ok(false);
    }
    let bytes = std::fs::read(from).map_err(|e| ToolError::io(from.display(), e))?;
    // Private from the first open, like the atomic temporary files: a default-permission
    // creation chmodded afterwards would let another process keep a readable descriptor.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut f = match options.open(to) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(ToolError::io(to.display(), e)),
    };
    set_private(to)?;
    f.write_all(&bytes).map_err(|e| ToolError::io(to.display(), e))?;
    f.sync_all().map_err(|e| ToolError::io(to.display(), e))?;
    Ok(true)
}

/// Whether a copy made in `dir` can be a clone that shares its blocks with the original until one
/// of them is written to (APFS, Btrfs, XFS, ReFS), found by cloning a scratch file there, which is
/// removed. False where `dir` can't be written to.
pub fn clones_in(dir: &Path) -> bool {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let (from, to) = (dir.join(format!(".clone-probe-{}-{n}", std::process::id())), dir.join(format!(".clone-probe-{}-{n}-copy", std::process::id())));
    let cloned = std::fs::write(&from, b"probe").is_ok() && reflink_copy::reflink(&from, &to).is_ok();
    for p in [&from, &to] {
        if let Err(e) = std::fs::remove_file(p)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            log::debug!("couldn't remove {}: {e}", p.display());
        }
    }
    cloned
}

/// Copy `from` to `to` as a clone where the file system can make one, otherwise as a plain copy.
pub fn clone_or_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    reflink_copy::reflink_or_copy(from, to).map(|_| ())
}

/// Why [`create_new_within`] refused a path under its folder.
#[derive(Debug)]
pub enum Refused {
    /// A part of the path isn't one plain name (empty, `.`, `..`, a root, a drive or a separator).
    UnsafeName(String),
    /// A part of the path is a symbolic link or a junction.
    Link(PathBuf),
    /// A part of the path that must be a folder is something else.
    NotAFolder(PathBuf),
    /// The folder the file would go in is, in reality, outside the root.
    Outside(PathBuf),
    /// The file is already there (not a link); nothing is overwritten.
    Exists(PathBuf),
    /// Reading or creating a part of the path failed.
    Io(PathBuf, std::io::Error),
}

impl Refused {
    /// A short, stable name for the reason, for counts in a result.
    pub fn kind(&self) -> &'static str {
        match self {
            Refused::UnsafeName(_) => "unsafe_name",
            Refused::Link(_) => "link",
            Refused::NotAFolder(_) => "not_a_folder",
            Refused::Outside(_) => "outside",
            Refused::Exists(_) => "exists",
            Refused::Io(..) => "io",
        }
    }

    /// The same refusal with its path shown under `named`, the folder as the person gave it,
    /// instead of under `root`, its real path (`\\?\C:\…` on Windows).
    pub fn shown_under(self, root: &Path, named: &Path) -> Self {
        let show = |at: PathBuf| at.strip_prefix(root).map(|rest| named.join(rest)).unwrap_or(at);
        match self {
            Refused::UnsafeName(name) => Refused::UnsafeName(name),
            Refused::Link(at) => Refused::Link(show(at)),
            Refused::NotAFolder(at) => Refused::NotAFolder(show(at)),
            Refused::Outside(at) => Refused::Outside(show(at)),
            Refused::Exists(at) => Refused::Exists(show(at)),
            Refused::Io(at, e) => Refused::Io(show(at), e),
        }
    }
}

/// Why a new file couldn't be made at `path` although the system says something is there, from what
/// a second look (`seen`) found. A look that fails is a failure to read, not a file that's there.
fn in_the_way(path: PathBuf, seen: std::io::Result<std::fs::Metadata>) -> Refused {
    match seen {
        Ok(m) if m.file_type().is_symlink() => Refused::Link(path),
        Ok(_) => Refused::Exists(path),
        Err(e) => Refused::Io(path, e),
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::UnsafeName(name) => write!(f, "{name:?} isn't a plain file or folder name"),
            Refused::Link(at) => write!(f, "{} is a link, which could lead outside the folder", at.display()),
            Refused::NotAFolder(at) => write!(f, "{} is there and isn't a folder", at.display()),
            Refused::Outside(at) => write!(f, "{} is outside the folder", at.display()),
            Refused::Exists(at) => write!(f, "{} already exists", at.display()),
            Refused::Io(at, e) => write!(f, "{}: {e}", at.display()),
        }
    }
}

/// `root` made if needed and resolved to its real path, once, for [`create_new_within`]. A root that
/// is itself a link is followed here, as the person named it; nothing under it is.
pub fn real_folder(root: &Path) -> Result<PathBuf, ToolError> {
    std::fs::create_dir_all(root).map_err(|e| ToolError::io(root.display(), e))?;
    let real = std::fs::canonicalize(root).map_err(|e| ToolError::io(root.display(), e))?;
    if !real.is_dir() {
        return Err(ToolError::invalid(format!("{} isn't a folder", root.display())));
    }
    Ok(real)
}

/// Create the new file `parts` (plain names, the last one the file's) under `root`, which must be a
/// real path from [`real_folder`]. Missing folders are made one level at a time; a part that is a link
/// or junction, a folder whose real path leaves `root`, or a file already there is refused, and the
/// file is opened without following a link. What a hostile archive names can't write outside `root`;
/// another program racing to swap a checked folder for a link between the check and the open isn't
/// covered (safe Rust has no `openat`), though the real-path check after the folders are made narrows it.
pub fn create_new_within(root: &Path, parts: &[&str]) -> Result<(std::fs::File, PathBuf), Refused> {
    let path = resolve_new_within(root, parts)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: a raced-in link is opened (and refused as existing), not followed.
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    match options.open(&path) {
        Ok(f) => Ok((f, path)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let seen = std::fs::symlink_metadata(&path);
            Err(in_the_way(path, seen))
        }
        Err(e) => Err(Refused::Io(path, e)),
    }
}

/// Check the new file `parts` under `root` (a real path from [`real_folder`]) and make its folders:
/// every name is plain, no folder is a link or a file, and the folders' real path stays inside `root`.
/// Returns the path of the file, which doesn't exist yet. Shared by [`create_new_within`] and
/// [`create_new_within_staged`].
fn resolve_new_within(root: &Path, parts: &[&str]) -> Result<PathBuf, Refused> {
    let Some((file, folders)) = parts.split_last() else {
        return Err(Refused::UnsafeName(String::new()));
    };
    for part in parts {
        let mut components = Path::new(part).components();
        let plain = matches!(components.next(), Some(std::path::Component::Normal(_))) && components.next().is_none();
        // Only what this platform treats as a separator (or, on Windows, a drive or stream mark)
        // makes a name unsafe here: on Unix `a:b.bin` and `a\\b` are ordinary single names a
        // caller may choose, and refusing them would lose a name the platform allows. Names an
        // archive controls are held to the stricter cross-platform rule by their callers.
        #[cfg(windows)]
        let unsafe_chars = part.contains(['/', '\\', ':', '\0']);
        #[cfg(not(windows))]
        let unsafe_chars = part.contains(['/', '\0']);
        if !plain || unsafe_chars {
            return Err(Refused::UnsafeName((*part).to_string()));
        }
    }
    let mut at = root.to_path_buf();
    for folder in folders {
        at.push(folder);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => return Err(Refused::Link(at)),
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(Refused::NotAFolder(at)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::create_dir(&at) {
                Ok(()) => {}
                // Made by someone else meanwhile: look again rather than trust it.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match std::fs::symlink_metadata(&at) {
                    Ok(m) if m.file_type().is_symlink() => return Err(Refused::Link(at)),
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => return Err(Refused::NotAFolder(at)),
                    Err(e) => return Err(Refused::Io(at, e)),
                },
                Err(e) => return Err(Refused::Io(at, e)),
            },
            Err(e) => return Err(Refused::Io(at, e)),
        }
    }
    // A reparse point `is_symlink` doesn't name (or a link raced in) still can't take the file out.
    let real = std::fs::canonicalize(&at).map_err(|e| Refused::Io(at.clone(), e))?;
    if !real.starts_with(root) {
        return Err(Refused::Outside(at));
    }
    let path = at.join(file);
    match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => Err(Refused::Link(path)),
        Ok(_) => Err(Refused::Exists(path)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path),
        Err(e) => Err(Refused::Io(path, e)),
    }
}

/// Create the new file `parts` under `root` (a real path from [`real_folder`], as [`create_new_within`])
/// with the bytes `write` puts in it, and publish it atomically. `write` fills a private temporary file
/// in the file's own folder, which is synced, and the temporary is then hard-linked to the final name.
/// A hard link never replaces an existing name, so a file already there is refused and left as it was.
/// If `write`, the sync or the publish fails, the temporary is removed and the final name is never
/// created: no partial file is left. Returns the path written.
///
/// A file system without hard links (FAT, some network shares) publishes by an atomic no-replace
/// rename where the platform has one (Linux `renameat2` with `RENAME_NOREPLACE`); where it has
/// none, or the file system refuses that too, publication is refused rather than risk replacing a
/// file another program created meanwhile. Folders made for the file stay if the write fails.
pub fn create_new_within_staged(root: &Path, parts: &[&str], write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>) -> Result<PathBuf, Refused> {
    let path = resolve_new_within(root, parts)?;
    let folder = path.parent().unwrap_or(root).to_path_buf();
    let (tmp, mut file) = create_temp(&folder, &path, false, &COUNTER).map_err(|e| Refused::Io(path.clone(), std::io::Error::other(e.message.clone())))?;
    let staged = write(&mut file).and_then(|()| file.sync_all());
    drop(file);
    let published = match staged {
        Ok(()) => publish_new(&tmp, &path),
        Err(e) => Err(Refused::Io(path.clone(), e)),
    };
    // Removed on every path: after a link it is a second name for the file, after a failure it is litter.
    if let Err(e) = std::fs::remove_file(&tmp)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        log::debug!("couldn't remove {}: {e}", tmp.display());
    }
    published.map(|()| path)
}

/// Give the synced temporary `tmp` the final name `path`, which must not exist. Both routes are
/// atomic and non-overwriting: a hard link, or a no-replace rename. There is no check-then-rename
/// fallback, so a destination another program creates at any point is preserved and refused.
fn publish_new(tmp: &Path, path: &Path) -> Result<(), Refused> {
    match std::fs::hard_link(tmp, path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(in_the_way(path.to_path_buf(), std::fs::symlink_metadata(path))),
        Err(link_error) => match rename_noreplace(tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(in_the_way(path.to_path_buf(), std::fs::symlink_metadata(path))),
            // Neither atomic route is available here: refuse, naming the hard-link failure, and
            // leave any destination as it is.
            Err(_) => Err(Refused::Io(path.to_path_buf(), link_error)),
        },
    }
}

/// Rename `tmp` to `path` only if `path` does not exist, atomically. Linux has this as
/// `renameat2` with `RENAME_NOREPLACE`; other platforms have no safe equivalent here, so they
/// refuse and the caller reports the publication as failed instead of overwriting.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn rename_noreplace(tmp: &Path, path: &Path) -> std::io::Result<()> {
    use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
    renameat2(AT_FDCWD, tmp, AT_FDCWD, path, RenameFlags::RENAME_NOREPLACE).map_err(std::io::Error::from)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn rename_noreplace(_tmp: &Path, _path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// A file that appears after the caller looked (the race the no-replace write exists for) is kept,
    /// the write is refused, and no temporary file is left behind.
    #[test]
    fn a_no_replace_write_keeps_a_file_created_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("report.md");
        // The caller's existence check passed here; another writer creates the file before the commit.
        let mut file = AtomicFile::create(&dest).unwrap();
        std::io::Write::write_all(&mut file, b"ours").unwrap();
        std::fs::write(&dest, b"theirs").unwrap();
        let err = file.commit(false).unwrap_err();
        assert!(err.message.contains("already exists"), "{}", err.message);
        assert_eq!(std::fs::read(&dest).unwrap(), b"theirs");
        assert_eq!(names_in(dir.path()), vec!["report.md".to_string()], "the temporary file is removed");
    }

    #[cfg(unix)]
    #[test]
    fn a_no_replace_write_refuses_a_dangling_symlink_and_leaves_it_alone() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("link.md");
        std::os::unix::fs::symlink(dir.path().join("missing-target.md"), &dest).unwrap();
        assert!(write_new_atomic(&dest, b"x").is_err());
        assert!(std::fs::symlink_metadata(&dest).unwrap().file_type().is_symlink(), "the link itself is kept");
        assert_eq!(names_in(dir.path()), vec!["link.md".to_string()]);
    }

    #[test]
    fn a_no_replace_write_creates_a_new_file_and_leaves_no_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("fresh").join("out.html");
        write_new_atomic(&dest, b"<p>hi</p>").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"<p>hi</p>");
        assert_eq!(names_in(&dir.path().join("fresh")), vec!["out.html".to_string()]);
    }

    /// While an atomic file is being written its contents are private, even when it will replace
    /// a private file; at commit it takes the replaced file's permissions, and a new file takes
    /// the default permissions of its folder.
    #[cfg(unix)]
    #[test]
    fn an_atomic_file_is_private_while_written_and_takes_its_final_permissions_at_commit() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dest = dir.path().join("bundle.json");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut file = AtomicFile::create(&dest).unwrap();
        assert_eq!(mode(&file.tmp), 0o600, "the temporary file is private from its first open, before anything is written");
        assert_eq!(names_in(dir.path()).len(), 2, "only the destination and the temporary file are there; the empty probe is gone");
        std::io::Write::write_all(&mut file, b"secret").unwrap();
        assert_eq!(mode(&file.tmp), 0o600, "the contents are private while they are written");
        file.commit(true).unwrap();
        assert_eq!(mode(&dest), 0o600, "the replaced file's permissions are kept");
        assert_eq!(std::fs::read(&dest).unwrap(), b"secret");

        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, b"x").unwrap();
        let fresh = dir.path().join("fresh.txt");
        write_new_atomic(&fresh, b"hi").unwrap();
        assert_eq!(mode(&fresh), mode(&plain), "a new file gets the default permissions");
    }

    /// The plain atomic write carries its contents in a private temporary file too, so its final
    /// permissions come from the file it replaces or, for a new file, the folder's default noted
    /// from the empty probe; no probe or temporary file is left behind either way.
    #[cfg(unix)]
    #[test]
    fn a_plain_atomic_write_takes_its_final_permissions_at_the_rename() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, b"x").unwrap();
        let fresh = dir.path().join("fresh.txt");
        write_atomic(&fresh, b"hi").unwrap();
        assert_eq!(mode(&fresh), mode(&plain), "a new file gets the default permissions");

        std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&fresh, b"again").unwrap();
        assert_eq!(mode(&fresh), 0o640, "a replaced file keeps its permissions");
        assert_eq!(std::fs::read(&fresh).unwrap(), b"again");
        assert_eq!(names_in(dir.path()), vec!["fresh.txt".to_string(), "plain.txt".to_string()], "no probe or temporary file is left");
    }

    /// A no-replace commit that fails because the filesystem may have no hard links names the
    /// workaround; an existing destination and other failures keep their own explanations.
    #[test]
    fn a_failed_no_replace_commit_names_the_hard_link_workaround() {
        let dest = Path::new("report.md");
        let unsupported = hard_link_error(dest, std::io::Error::from(std::io::ErrorKind::Unsupported));
        let remediation = unsupported.remediation.expect("the workaround is named");
        assert!(remediation.contains("hard links"), "{remediation}");
        assert!(remediation.contains("overwrite=true"), "{remediation}");

        let exists = hard_link_error(dest, std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        assert!(exists.message.contains("already exists"), "{}", exists.message);

        let other = hard_link_error(dest, std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(other.remediation.is_none(), "an unrelated failure gets no hard-link advice");
    }

    #[test]
    fn an_abandoned_atomic_file_leaves_the_destination_and_the_folder_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("kept.txt");
        std::fs::write(&dest, b"before").unwrap();
        {
            let mut file = AtomicFile::create(&dest).unwrap();
            std::io::Write::write_all(&mut file, b"half a file").unwrap();
        }
        assert_eq!(std::fs::read(&dest).unwrap(), b"before");
        assert_eq!(names_in(dir.path()), vec!["kept.txt".to_string()]);
    }

    #[test]
    fn creates_nested_files_within_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        let (mut f, path) = create_new_within(&root, &["a", "b", "c.txt"]).unwrap();
        f.write_all(b"hi").unwrap();
        assert_eq!(path, root.join("a").join("b").join("c.txt"));
        assert_eq!(std::fs::read(&path).unwrap(), b"hi");
        assert!(matches!(create_new_within(&root, &["a", "b", "c.txt"]), Err(Refused::Exists(_))));
        assert!(matches!(create_new_within(&root, &["a", "b", "c.txt", "d"]), Err(Refused::NotAFolder(_))));
        for bad in [&[".."][..], &["a", "..", "x"], &["a/b"], &[""], &[]] {
            assert!(matches!(create_new_within(&root, bad), Err(Refused::UnsafeName(_))), "{bad:?}");
        }
        #[cfg(windows)]
        assert!(matches!(create_new_within(&root, &["a", "b\\c"]), Err(Refused::UnsafeName(_))));
        #[cfg(windows)]
        assert!(matches!(create_new_within(&root, &["a:b.bin"]), Err(Refused::UnsafeName(_))));
    }

    #[test]
    fn a_file_gone_on_the_second_look_is_an_io_refusal_not_a_file_that_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let refused = in_the_way(path.clone(), std::fs::symlink_metadata(&path));
        assert!(matches!(&refused, Refused::Io(at, e) if *at == path && e.kind() == std::io::ErrorKind::NotFound), "{refused:?}");
        assert_eq!(refused.kind(), "io");
        std::fs::write(&path, b"x").unwrap();
        assert!(matches!(in_the_way(path.clone(), std::fs::symlink_metadata(&path)), Refused::Exists(_)));
    }

    #[test]
    fn a_refusal_shows_the_folder_as_it_was_named() {
        let dir = tempfile::tempdir().unwrap();
        let named = dir.path().join("out");
        let root = real_folder(&named).unwrap();
        std::fs::write(named.join("a"), b"x").unwrap();
        let refused = create_new_within(&root, &["a", "b"]).unwrap_err().shown_under(&root, &named);
        assert!(matches!(&refused, Refused::NotAFolder(at) if *at == named.join("a")), "{refused:?}");
    }

    #[cfg(unix)]
    #[test]
    fn links_under_the_folder_are_refused_and_nothing_is_written_outside() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("planted")).unwrap();
        let refused = create_new_within(&root, &["planted", "x.txt"]).unwrap_err();
        assert!(matches!(refused, Refused::Link(_)), "{refused:?}");
        assert_eq!(refused.kind(), "link");
        // Deeper: the link is a middle part.
        assert!(matches!(create_new_within(&root, &["planted", "deep", "x.txt"]), Err(Refused::Link(_))));
        // The file itself, as a dangling link or a link to a file outside.
        std::os::unix::fs::symlink(outside.path().join("gone.txt"), root.join("dangling.txt")).unwrap();
        assert!(matches!(create_new_within(&root, &["dangling.txt"]), Err(Refused::Link(_))));
        std::fs::write(outside.path().join("real.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(outside.path().join("real.txt"), root.join("to-file.txt")).unwrap();
        assert!(matches!(create_new_within(&root, &["to-file.txt"]), Err(Refused::Link(_))));
        assert_eq!(std::fs::read(outside.path().join("real.txt")).unwrap(), b"keep");
        let left: Vec<_> = std::fs::read_dir(outside.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, [std::ffi::OsString::from("real.txt")]);
    }

    #[cfg(unix)]
    #[test]
    fn a_root_that_is_a_link_is_followed_once_and_contained() {
        let dir = tempfile::tempdir().unwrap();
        let real = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = dir.path().join("out");
        std::os::unix::fs::symlink(real.path(), &link).unwrap();
        std::os::unix::fs::symlink(outside.path(), real.path().join("sub")).unwrap();
        let root = real_folder(&link).unwrap();
        assert_eq!(root, std::fs::canonicalize(real.path()).unwrap());
        let (_, path) = create_new_within(&root, &["ok", "f"]).unwrap();
        assert!(path.starts_with(&root));
        assert!(matches!(create_new_within(&root, &["sub", "f"]), Err(Refused::Link(_))));
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }

    fn entries(dir: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_staged_write_publishes_the_exact_bytes_and_leaves_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        let path = create_new_within_staged(&root, &["sub", "f.bin"], |f| f.write_all(b"exact\0bytes")).unwrap();
        assert_eq!(path, root.join("sub").join("f.bin"));
        assert_eq!(std::fs::read(&path).unwrap(), b"exact\0bytes");
        assert_eq!(entries(&root.join("sub")), [std::ffi::OsString::from("f.bin")]);
    }

    #[test]
    fn a_write_that_fails_part_way_leaves_no_final_file_and_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        let failed = create_new_within_staged(&root, &["f.bin"], |f| {
            f.write_all(b"half of it")?;
            Err(std::io::Error::other("disk full (test)"))
        });
        assert!(matches!(&failed, Err(Refused::Io(at, _)) if at == &root.join("f.bin")), "{failed:?}");
        assert!(entries(&root).is_empty(), "{:?}", entries(&root));
    }

    #[test]
    fn a_pre_existing_destination_is_refused_and_left_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        std::fs::write(root.join("keep.txt"), b"original").unwrap();
        let mut called = false;
        let refused = create_new_within_staged(&root, &["keep.txt"], |f| {
            called = true;
            f.write_all(b"replacement")
        });
        assert!(matches!(refused, Err(Refused::Exists(_))), "{refused:?}");
        assert!(!called, "nothing is written when the name is taken");
        assert_eq!(std::fs::read(root.join("keep.txt")).unwrap(), b"original");
        assert_eq!(entries(&root), [std::ffi::OsString::from("keep.txt")]);
    }

    #[test]
    fn a_name_that_climbs_out_of_the_folder_is_refused_before_anything_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        let mut called = false;
        let refused = create_new_within_staged(&root, &["..", "x"], |_| {
            called = true;
            Ok(())
        });
        assert!(matches!(refused, Err(Refused::UnsafeName(_))), "{refused:?}");
        assert!(!called);
        assert!(entries(dir.path()).iter().all(|n| n == "out"));
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_write_keeps_a_name_with_a_colon_or_backslash_on_unix() {
        let dir = tempfile::tempdir().unwrap();
        let root = real_folder(&dir.path().join("out")).unwrap();
        for name in ["a:b.bin", "a\\b.bin"] {
            let path = create_new_within_staged(&root, &[name], |f| f.write_all(b"kept")).unwrap();
            assert_eq!(path, root.join(name));
            assert_eq!(std::fs::read(&path).unwrap(), b"kept");
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn a_no_replace_rename_preserves_a_destination_created_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("staged");
        let path = dir.path().join("final.bin");
        std::fs::write(&tmp, b"staged").unwrap();
        std::fs::write(&path, b"theirs").unwrap();
        let refused = rename_noreplace(&tmp, &path).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"theirs", "the existing destination is preserved");
        assert_eq!(std::fs::read(&tmp).unwrap(), b"staged");
        std::fs::remove_file(&path).unwrap();
        rename_noreplace(&tmp, &path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"staged");
        assert!(!tmp.exists());
    }

    #[test]
    fn lock_files_are_regular_private_and_do_not_create_parent_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("feed.lock");
        let first = open_lock_file(&path, true).unwrap();
        first.try_lock().unwrap();
        let second = open_lock_file(&path, false).unwrap();
        assert!(matches!(second.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        drop(first);
        second.try_lock().unwrap();
        assert!(path.is_file(), "dropping a lock leaves its identity in place");
        assert!(open_lock_file(&dir.path().join("absent/lock"), true).is_err());
        assert!(!dir.path().join("absent").exists());
        assert!(open_lock_file(dir.path(), true).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(second.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            let link = dir.path().join("linked.lock");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(open_lock_file(&link, true).is_err());
        }
    }

    #[test]
    fn an_exclusive_lock_waits_a_bounded_time_and_stops_when_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml.lock");
        let other = open_lock_file(&path, true).unwrap();
        other.try_lock().unwrap();
        let started = std::time::Instant::now();
        let e = lock_exclusive(&path, std::time::Duration::from_millis(50), None).unwrap_err();
        assert_eq!(e.code, ErrorCode::TimedOut, "{e:?}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let cancel = crate::cancel::CancelToken::default();
        cancel.cancel();
        assert_eq!(lock_exclusive(&path, std::time::Duration::from_secs(60), Some(&cancel)).unwrap_err().code, ErrorCode::Cancelled);
        drop(other);
        let held = lock_exclusive(&path, std::time::Duration::ZERO, None).unwrap();
        assert!(lock_exclusive(&path, std::time::Duration::ZERO, None).is_err(), "a second handle in one process is refused too");
        drop(held);
        lock_exclusive(&path, std::time::Duration::ZERO, None).unwrap();
    }

    #[test]
    fn a_clone_probe_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        clones_in(dir.path());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(!clones_in(&dir.path().join("missing")));
    }

    #[test]
    fn atomic_write_replaces_and_private_is_0600() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("a.txt");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        let q = dir.path().join("secret");
        write_atomic_private(&q, b"k").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&q).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // no temp files left behind
        assert_eq!(std::fs::read_dir(dir.path().join("sub")).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn temporary_file_creation_permissions_respect_private_flag() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let counter = AtomicU64::new(0);
        let destination = dir.path().join("settings.json");
        let (_, private) = create_temp(dir.path(), &destination, true, &counter).unwrap();
        // Observe the new file directly, before write_impl can call set_private.
        assert_eq!(private.metadata().unwrap().permissions().mode() & 0o077, 0);

        let regular = std::fs::File::create(dir.path().join("regular")).unwrap();
        let (_, non_private) = create_temp(dir.path(), &destination, false, &counter).unwrap();
        assert_eq!(non_private.metadata().unwrap().permissions().mode() & 0o777, regular.metadata().unwrap().permissions().mode() & 0o777);
    }

    #[test]
    fn temporary_candidates_exclude_destination_aliases() {
        let name = format!(".craft-anything.tmp-{}-0", std::process::id());
        for (component, next_counter) in [
            (name.clone(), 2),
            (name.to_ascii_uppercase(), 2),
            (format!("{name}. "), 2),
            (format!("{}. ", name.to_ascii_uppercase()), 2),
            ("settings.json".into(), 1),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let counter = AtomicU64::new(0);
            let destination = dir.path().join(".").join(component);
            let (temporary, file) = create_temp(dir.path(), &destination, false, &counter).unwrap();
            assert!(!destination.exists());
            assert_eq!(counter.load(Ordering::Relaxed), next_counter);
            assert_eq!(temporary, dir.path().join(format!(".craft-anything.tmp-{}-{}", std::process::id(), next_counter - 1)));
            assert_eq!(file.metadata().unwrap().len(), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn follow_links_finds_the_file_behind_a_chain_of_links() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let away = dir.path().join("away");
        std::fs::create_dir(&away).unwrap();
        let file = away.join("config");
        assert_eq!(follow_links(&file).unwrap(), file, "nothing there yet");
        let (first, second) = (dir.path().join("first"), away.join("second"));
        symlink("away/second", &first).unwrap();
        symlink("config", &second).unwrap();
        assert_eq!(follow_links(&first).unwrap(), file, "the last link has no file yet");
        std::fs::write(&file, "old").unwrap();
        write_atomic(&follow_links(&first).unwrap(), b"new").unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert_eq!(std::fs::read_link(&first).unwrap(), Path::new("away/second"));
        assert_eq!(std::fs::read_link(&second).unwrap(), Path::new("config"));
        let round = dir.path().join("round");
        symlink("round", &round).unwrap();
        assert!(follow_links(&round).is_err());
    }

    #[test]
    fn backup_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("a.bak");
        std::fs::write(&a, "first").unwrap();
        assert!(backup_once(&a, &b).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&b).unwrap().permissions().mode() & 0o777, 0o600, "the backup is private");
        }
        std::fs::write(&a, "second").unwrap();
        assert!(!backup_once(&a, &b).unwrap());
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "first");
    }

    /// Guards that an unsatisfiable buffer reservation returns `OverLimit` naming the file
    /// rather than aborting on allocation failure, and that `size_hint` is clamped to `max`.
    #[test]
    fn capped_read_returns_over_limit_naming_the_file_when_buffer_reservation_fails() {
        let path = Path::new("huge-target.bin");
        for (size_hint, max) in [(isize::MAX as u64, isize::MAX as u64), (usize::MAX as u64, usize::MAX as u64), (u64::MAX, u64::MAX)] {
            let mut reader = std::io::Cursor::new(b"small".as_slice());
            let error = read_capped_with_hint(&mut reader, path, size_hint, max).unwrap_err();
            assert_eq!(error.code, ErrorCode::OverLimit);
            assert!(error.message.contains("huge-target.bin"), "expected file name in error: {}", error.message);
        }
        // A huge hint above `max` must clamp to `max` instead of failing reservation.
        let mut clamped_reader = std::io::Cursor::new(b"small".as_slice());
        assert_eq!(read_capped_with_hint(&mut clamped_reader, path, u64::MAX, 5).unwrap(), b"small");
    }

    /// Guards empty files, normal files, exact-limit files, over-limit files, and non-regular paths.
    #[test]
    fn capped_read_handles_empty_exact_limit_over_limit_and_non_regular_paths() {
        let dir = tempfile::tempdir().unwrap();

        let empty = dir.path().join("empty.bin");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(read_file_capped(&empty, 0).unwrap(), b"");
        assert_eq!(read_file_capped(&empty, 16).unwrap(), b"");

        let exact = dir.path().join("exact.bin");
        let payload = b"hello world!";
        std::fs::write(&exact, payload).unwrap();
        assert_eq!(read_file_capped(&exact, payload.len() as u64).unwrap(), payload);
        assert_eq!(read_file_capped(&exact, payload.len() as u64 + 8).unwrap(), payload);

        let too_big = read_file_capped(&exact, payload.len() as u64 - 1).unwrap_err();
        assert_eq!(too_big.code, ErrorCode::OverLimit);
        assert!(too_big.message.contains("exact.bin"), "expected file name in error: {}", too_big.message);

        let dir_err = read_file_capped(dir.path(), 1024).unwrap_err();
        assert_eq!(dir_err.code, ErrorCode::BadInput);
    }

    /// Guards streaming growth beyond a zero metadata hint, exact cap acceptance, and +1 byte rejection.
    #[test]
    fn capped_read_streams_past_zero_size_hint_and_rejects_one_byte_past_cap() {
        let payload: Vec<u8> = (0..(READ_CHUNK_BYTES * 2 + 17)).map(|i| (i % 251) as u8).collect();
        let path = Path::new("growing.bin");

        let mut exact_reader = std::io::Cursor::new(payload.as_slice());
        let got = read_capped_with_hint(&mut exact_reader, path, 0, payload.len() as u64).unwrap();
        assert_eq!(got, payload);

        let mut over_reader = std::io::Cursor::new(payload.as_slice());
        let err = read_capped_with_hint(&mut over_reader, path, 0, (payload.len() - 1) as u64).unwrap_err();
        assert_eq!(err.code, ErrorCode::OverLimit);
        assert!(err.message.contains("growing.bin"), "expected file name in error: {}", err.message);

        let mut zero_cap_reader = std::io::Cursor::new(b"x".as_slice());
        let zero_err = read_capped_with_hint(&mut zero_cap_reader, path, 0, 0).unwrap_err();
        assert_eq!(zero_err.code, ErrorCode::OverLimit);
        assert!(zero_err.message.contains("growing.bin"), "expected file name in error: {}", zero_err.message);
    }

    /// Reader wrapper that yields one `Interrupted` error before delegating to the inner reader.
    struct InterruptedOnce<R> {
        inner: R,
        interrupted: bool,
    }

    impl<R: std::io::Read> std::io::Read for InterruptedOnce<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "simulated interrupt"));
            }
            self.inner.read(buf)
        }
    }

    /// Reader that always returns a non-`Interrupted` I/O error.
    struct FailingReader;

    impl std::io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("simulated disk read failure"))
        }
    }

    /// Guards that transient `Interrupted` reads are retried while other I/O errors fail cleanly.
    #[test]
    fn capped_read_retries_after_interrupted_read() {
        let mut reader = InterruptedOnce { inner: std::io::Cursor::new(b"resumed".as_slice()), interrupted: false };
        let got = read_capped_with_hint(&mut reader, Path::new("retry.bin"), 0, 64).unwrap();
        assert_eq!(got, b"resumed");

        let mut failing = FailingReader;
        let err = read_capped_with_hint(&mut failing, Path::new("broken.bin"), 0, 64).unwrap_err();
        assert_eq!(err.code, ErrorCode::FileError);
        assert!(err.message.contains("broken.bin"), "expected file name in error: {}", err.message);
    }
}
