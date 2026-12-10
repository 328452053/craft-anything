//! Keeping a program's windows behind the person's work while we picture it (Windows).
//!
//! A check starts a build to take its picture while the person works in other windows. Builds are
//! asked to open that window behind and without focus, but one made before that, or one that
//! doesn't, comes up on top, where a stray click lands in it. Starting a program without showing
//! it in front needs `STARTUPINFO`'s show mode, which std has only unstable
//! (`CommandExt::show_window`), and this workspace forbids `unsafe`. So a PowerShell helper does
//! it from outside, the way [`crate::keep_awake`] holds the computer awake: it lowers each window
//! of the program's process tree to the bottom without activating it, as soon as it shows.

use crate::process::Cancel;
use std::time::Duration;

/// How long the helper may take to be ready (PowerShell compiles its Windows calls first, about
/// a second, longer when antivirus scans it); the program waits for it, so a helper that hasn't
/// started by then is given up on.
#[cfg(windows)]
const READY_WITHIN: Duration = Duration::from_secs(15);

/// How starting the helper went. Elsewhere than Windows it's always `Unavailable`.
pub(crate) enum Started {
    /// Ready for the program's process id.
    #[cfg(windows)]
    Ready(Box<KeepBehind>),
    /// Not on Windows, or the helper couldn't start (logged): the program opens as it would have
    /// anyway, which never fails a run.
    Unavailable,
    /// The run was cancelled while the helper started, so the program shouldn't start at all.
    #[cfg(windows)]
    Cancelled,
}

/// The helper, ready for the program's process id. It ends by itself when that program or this
/// process ends; dropping it stops it at once.
#[cfg(windows)]
pub(crate) struct KeepBehind {
    helper: crate::process::RunningProcess,
    stdin: Option<std::process::ChildStdin>,
}

/// There's no helper elsewhere than Windows.
#[cfg(not(windows))]
#[derive(Debug)]
pub(crate) enum KeepBehind {}

/// Start the helper for a program that may run for `limit`, and wait until it's ready, at most
/// `limit` and until `cancel` says so.
pub(crate) fn start(limit: Duration, cancel: Option<&Cancel>) -> Started {
    start_for(std::process::id(), limit, cancel)
}

#[cfg(windows)]
impl KeepBehind {
    /// Keep process `pid`'s windows (and its descendants') behind from now on.
    pub(crate) fn watch(&self, pid: u32) {
        use std::io::Write as _;
        // Kept open after: the helper reads one line, and an early end of input would stop it.
        if let Some(mut stdin) = self.stdin.as_ref()
            && let Err(e) = writeln!(stdin, "{pid}").and_then(|()| stdin.flush())
        {
            log::warn!("couldn't hand process {pid} to the keep-behind helper: {e}");
        }
    }
}

#[cfg(windows)]
fn start_for(owner: u32, limit: Duration, cancel: Option<&Cancel>) -> Started {
    use crate::process::{Process, StdinMode};
    use base64::Engine as _;
    use std::sync::mpsc::RecvTimeoutError;
    const SCRIPT: &str = include_str!("behind_windows.ps1");
    let script = SCRIPT.replace("OWNER_PID", &owner.to_string());
    // -EncodedCommand takes the script as base64 of UTF-16LE, so nothing in it needs quoting.
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let windir = std::env::var_os("SystemRoot").map_or_else(|| std::path::PathBuf::from(r"C:\Windows"), std::path::PathBuf::from);
    let shell = windir.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let (ready, is_ready) = std::sync::mpsc::sync_channel(1);
    let helper = Process::new(shell)
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded])
        .stdin(StdinMode::Piped)
        .timeout(limit.saturating_add(Duration::from_secs(60)))
        .label("keep behind")
        .on_stdout_line(move |line| {
            if line.trim_start_matches('\u{feff}').trim() == "ready" {
                let _ = ready.try_send(());
            }
        })
        .spawn();
    let mut helper = match helper {
        Ok(h) => h,
        Err(e) => {
            log::warn!("couldn't start the helper that keeps a check's window behind: {}", e.message);
            return Started::Unavailable;
        }
    };
    // Waited in slices, so a Pause or a cancel during the wait isn't held up by it. The cancel is
    // asked once after every slice, whatever it brought, and its answer kept: a check that resets
    // as it's read says so once, and a cancel that comes with "ready" still stops the program.
    let deadline = std::time::Instant::now() + READY_WITHIN.min(limit);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let got = is_ready.recv_timeout(left.min(Duration::from_millis(50)));
        if cancel.is_some_and(|c| c()) {
            return Started::Cancelled;
        }
        match got {
            Ok(()) => break,
            Err(RecvTimeoutError::Timeout) if !left.is_zero() => continue,
            Err(_) => {}
        }
        let why = match helper.wait_timeout(Duration::ZERO) {
            Some(Ok(out)) => format!("it ended: {}", crate::process::output_excerpt(&out.stderr_text())),
            Some(Err(e)) => e.message.clone(),
            None => format!("not ready after {} s", READY_WITHIN.min(limit).as_secs()),
        };
        log::warn!("the helper that keeps a check's window behind didn't start, so the window may open on top: {why}");
        return Started::Unavailable;
    }
    let stdin = helper.take_stdin();
    Started::Ready(Box::new(KeepBehind { helper, stdin }))
}

#[cfg(not(windows))]
fn start_for(_owner: u32, _limit: Duration, _cancel: Option<&Cancel>) -> Started {
    Started::Unavailable
}

#[cfg(windows)]
impl std::fmt::Debug for KeepBehind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeepBehind").field("helper", &self.helper.pid()).finish()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::process::Process;

    /// The helper's Windows calls compile and it says it's ready; it ends by itself when the
    /// program it watches ends, and when its owner ends before handing it one. No window is
    /// opened: tests never start GUI programs.
    #[test]
    fn the_helper_starts_and_ends_with_the_program_it_watches() {
        let sleeper =
            || Process::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 60"]).timeout(Duration::from_secs(90));
        let mut program = sleeper().spawn().expect("the stand-in program starts");
        let Started::Ready(mut behind) = start(Duration::from_secs(60), None) else { panic!("the helper is ready") };
        behind.watch(program.pid());
        assert!(behind.helper.wait_timeout(Duration::from_secs(2)).is_none(), "watching while the program runs");
        assert!(program.kill_and_wait(Duration::from_secs(5)), "the stand-in program stops");
        assert!(behind.helper.wait_timeout(Duration::from_secs(10)).is_some(), "the helper ends with the program");

        let mut owner = sleeper().spawn().expect("the stand-in owner starts");
        let Started::Ready(mut orphan) = start_for(owner.pid(), Duration::from_secs(60), None) else { panic!("the helper is ready") };
        assert!(owner.kill_and_wait(Duration::from_secs(5)), "the stand-in owner stops");
        assert!(orphan.helper.wait_timeout(Duration::from_secs(10)).is_some(), "the helper ends with its owner");
    }
}
