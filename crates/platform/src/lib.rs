//! Native platform services for Craft Anything: owned processes, file safety and program lookup,
//! plus the placeholder fill ([`text`]) shared by the AI layer and the UI.
//!
//! Every external program Craft Anything runs goes through [`process`]: stdin is closed or fed from
//! bytes we own, every run has wall and idle deadlines, output is capped and drained on threads,
//! and the whole process group (Unix) or Job Object (Windows) is killed on timeout, cancel or drop.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

mod behind;
pub mod cancel;
pub mod capture;
pub mod confined;
pub mod display;
pub mod fs;
pub mod notify;
pub mod process;
pub mod retry;
pub mod serve;
pub mod standin_server;
pub mod sync;
pub mod text;
pub mod which;
#[cfg(windows)]
pub mod win_handles;
pub mod window;

pub use capture::{Capture, Event, EventKind, Sig, Spec as CaptureSpec};
pub use fs::{backup_once, follow_links, write_atomic, write_atomic_private};
pub use process::{Cancel, Ended, Launch, Launched, LineSink, Output, Process, RunningProcess, StdinMode, open_path};
pub use which::{cli_file_name, self_cli_path, which, which_all};

/// Whether this app runs in a Flatpak sandbox (it sets `FLATPAK_ID` and makes `/.flatpak-info`).
pub fn in_flatpak() -> bool {
    static IN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IN.get_or_init(|| std::env::var_os("FLATPAK_ID").is_some() || std::path::Path::new("/.flatpak-info").exists())
}

/// Owns the helper that keeps a build awake until the guard is released. Dropping it waits up to
/// five seconds for supervised cleanup and logs a warning if that deadline passes.
#[derive(Debug)]
pub struct KeepAwake(RunningProcess);

impl Drop for KeepAwake {
    fn drop(&mut self) {
        if !self.0.kill_and_wait(std::time::Duration::from_secs(5)) {
            log::warn!("keep-awake helper {} did not confirm stopping within five seconds", self.0.pid());
        }
    }
}

/// Keep the computer from sleeping while the returned guard lives:
/// a clone that runs for hours must not be cut off by sleep, which would also trip every time
/// limit at once on waking. The screen may still turn off. `None` where there's no helper.
// shortcut: Windows (a PowerShell helper, since this workspace forbids unsafe FFI) and macOS
// (caffeinate) only; add `systemd-inhibit` for Linux when it's needed.
pub fn keep_awake() -> Option<KeepAwake> {
    keep_awake_while(std::process::id(), std::time::Duration::from_secs(30))
}

/// The helper for [`keep_awake`], which also ends by itself once process `owner` is gone (checked
/// every `every` on Windows), so a process that exits without dropping the guard (the window
/// closed during a build, a crash, a kill) never leaves the computer held awake.
fn keep_awake_while(owner: u32, every: std::time::Duration) -> Option<KeepAwake> {
    // ES_CONTINUOUS | ES_SYSTEM_REQUIRED (0x80000001, in decimal: Windows PowerShell reads the hex
    // literal as a negative Int32), held by the helper's thread until it's stopped. Any failure
    // ends the helper, so it never runs without doing its job. The owner is opened once and its
    // handle kept, so Windows can't give its id to another process the helper would then serve.
    let windows = format!(
        "$ErrorActionPreference = 'Stop'; $k = Add-Type -Name P -Namespace CraftAnything -PassThru -MemberDefinition '[DllImport(\"kernel32.dll\")] public static extern uint SetThreadExecutionState(uint f);'; $o = Get-Process -Id {owner}; $null = $o.Handle; while (-not $o.HasExited) {{ if ($k::SetThreadExecutionState(2147483649) -eq 0) {{ exit 1 }}; Start-Sleep -Seconds {} }}",
        every.as_secs().max(1)
    );
    let p = if cfg!(windows) {
        Process::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", windows.as_str()])
    } else if cfg!(target_os = "macos") {
        // caffeinate's own -w ends it when that process exits.
        Process::new("caffeinate").args(["-i".to_string(), "-w".into(), owner.to_string()])
    } else {
        return None;
    };
    p.timeout(std::time::Duration::from_secs(7 * 24 * 3600)).label("keep awake").spawn().ok().map(KeepAwake)
}

/// Stops `child`'s process group, and deletes `leftover` (a `craft-*` folder of ours, such as a
/// private browser's profile), if this process ends without stopping it: a crash, a kill, a force
/// quit, or an exit right after the drop that only asked the supervisor to stop it (#810). On
/// Windows the Job Object holding the child goes on without this process, so the watcher stops the
/// child's process tree and every process started with `leftover` as its `--user-data-dir`: each of
/// a Chromium browser's processes is, so this also finds a browser the first process handed off to.
/// The watcher ends by itself once the group is gone; keep the returned process with the child, as
/// dropping it stops the watcher. `None` where there's no watcher.
pub fn end_with_this_process(child: &RunningProcess, leftover: Option<&std::path::Path>) -> Option<RunningProcess> {
    end_with_owner(std::process::id(), child.pid(), leftover, 2)
}

/// [`end_with_this_process`] for any owner, checking every `every_secs`. A group is led by the
/// child [`Process`] started, so its id is the child's.
fn end_with_owner(owner: u32, group: u32, leftover: Option<&std::path::Path>, every_secs: u32) -> Option<RunningProcess> {
    if cfg!(windows) {
        return end_with_owner_on_windows(owner, group, leftover, every_secs);
    }
    if !cfg!(unix) {
        return None;
    }
    // The group is checked each time too, so the watcher never outlives it long enough for its id
    // to name another group. Only a folder named craft-* is ever deleted. No `--` after the
    // signal: dash (Debian's and Ubuntu's sh) reads it as a process id and fails.
    const SCRIPT: &str = r#"o=$1 g=$2 d=$3 t=$4
while kill -0 "$o" 2>/dev/null; do
  kill -0 "-$g" 2>/dev/null || exit 0
  sleep "$t"
done
kill -TERM "-$g" 2>/dev/null
sleep 2
kill -KILL "-$g" 2>/dev/null
case "${d##*/}" in craft-*) rm -rf -- "$d" ;; esac"#;
    let leftover = leftover.map(|p| p.display().to_string()).unwrap_or_default();
    Process::new("/bin/sh")
        .args(["-c", SCRIPT, "sh", &owner.to_string(), &group.to_string(), &leftover, &every_secs.to_string()])
        .timeout(std::time::Duration::from_secs(7 * 24 * 3600))
        .label("end with owner")
        .spawn()
        .map_err(|e| log::warn!("couldn't start the watcher for process {group}: {e}"))
        .ok()
}

/// [`end_with_owner`] on Windows: a PowerShell watcher, like the keep-awake helper's, since setting
/// the Job Object to end with its last handle would need `unsafe`.
fn end_with_owner_on_windows(owner: u32, child: u32, leftover: Option<&std::path::Path>, every_secs: u32) -> Option<RunningProcess> {
    // The owner and the child are opened once and their handles kept, so Windows can't give their
    // ids to other processes while they're watched; an owner already gone counts as gone, as in the
    // Unix watcher's first check. Only a process started with the folder as its whole
    // --user-data-dir counts as using it: not one that only mentions its path, nor one on a longer
    // path that starts with it. A child that ended before the watcher started may have left its id
    // to another program, so with a folder only a child using it counts. The watcher ends once the
    // child is gone and nothing uses the folder. Only a folder named craft-* is ever deleted, tried
    // again for a while if a file in it is still open. Values come in the environment, so a path
    // needs no quoting.
    const SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$d = $env:CRAFT_WATCH_FOLDER
$u = '--user-data-dir="?' + [regex]::Escape($d) + '(?=$|["\s])'
function Users { if ($d) { Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match $u } } }
$o = Get-Process -Id $env:CRAFT_WATCH_OWNER -ErrorAction SilentlyContinue
if ($o) { $null = $o.Handle }
$c = Get-Process -Id $env:CRAFT_WATCH_CHILD -ErrorAction SilentlyContinue
if ($c) { $null = $c.Handle; if ($d -and -not (@(Users) | Where-Object { $_.ProcessId -eq $c.Id })) { $c = $null } }
while ($o -and -not $o.WaitForExit([int]$env:CRAFT_WATCH_EVERY * 1000)) {
  if ((-not $c -or $c.HasExited) -and @(Users).Count -eq 0) { exit 0 }
}
$ErrorActionPreference = 'Continue'
if ($c -and -not $c.HasExited) { taskkill.exe /PID $c.Id /T /F 2>$null | Out-Null }
for ($i = 0; $i -lt 10; $i++) {
  $n = @(Users); if ($n.Count -eq 0) { break }
  $n | ForEach-Object { taskkill.exe /PID $_.ProcessId /T /F 2>$null | Out-Null }
  Start-Sleep -Seconds 1
}
if ($d -and (Split-Path -Leaf $d) -like 'craft-*') {
  for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $d); $i++) {
    Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $d) { Start-Sleep -Seconds 1 }
  }
}"#;
    let leftover = leftover.map(|p| p.display().to_string()).unwrap_or_default();
    Process::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("CRAFT_WATCH_OWNER", owner.to_string())
        .env("CRAFT_WATCH_CHILD", child.to_string())
        .env("CRAFT_WATCH_FOLDER", leftover)
        .env("CRAFT_WATCH_EVERY", every_secs.max(1).to_string())
        .timeout(std::time::Duration::from_secs(7 * 24 * 3600))
        .label("end with owner")
        .spawn()
        .map_err(|e| log::warn!("couldn't start the watcher for process {child}: {e}"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    #[cfg(windows)]
    #[test]
    fn keep_awake_holds_until_dropped() {
        let mut guard = crate::keep_awake().expect("the helper starts");
        // A script error (the Windows call failing to load) would end it within moments.
        assert!(guard.0.wait_timeout(Duration::from_secs(4)).is_none(), "still holding the computer awake");
        let pid = guard.0.pid();
        drop(guard);
        let absent = Process::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .timeout(Duration::from_secs(5))
            .run()
            .map(|o| o.success && !o.stdout_text().contains(&pid.to_string()));
        assert_eq!(absent.ok(), Some(true), "dropping the guard stops the helper");
    }

    /// The window closed during a build: the app ends without dropping the guard, and its helper
    /// must not keep the computer awake for a week.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn the_helper_ends_when_its_owner_is_gone() {
        let owner = if cfg!(windows) {
            Process::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 60"])
        } else {
            Process::new("sleep").arg("60")
        };
        let mut owner = owner.timeout(Duration::from_secs(90)).spawn().expect("the stand-in owner starts");
        let mut guard = keep_awake_while(owner.pid(), Duration::from_secs(1)).expect("the helper starts");
        assert!(guard.0.wait_timeout(Duration::from_secs(3)).is_none(), "holding while its owner runs");
        assert!(owner.kill_and_wait(Duration::from_secs(5)), "the stand-in owner stops");
        assert!(guard.0.wait_timeout(Duration::from_secs(15)).is_some(), "the helper ends by itself once its owner is gone");
    }

    /// A program that runs `secs` seconds. On Windows its command line passes `folder` as its
    /// `--user-data-dir`, as each process of a Chromium browser does with its profile.
    #[cfg(any(unix, windows))]
    fn sleeper(secs: u32, folder: Option<&std::path::Path>) -> RunningProcess {
        sleeper_noting(secs, &folder.map(|f| format!("--user-data-dir={}", f.display())).unwrap_or_default())
    }

    /// [`sleeper`] with `note` at the end of its command line on Windows.
    #[cfg(any(unix, windows))]
    fn sleeper_noting(secs: u32, note: &str) -> RunningProcess {
        let p = if cfg!(windows) {
            Process::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &format!("Start-Sleep -Seconds {secs} # {note}")])
        } else {
            Process::new("sleep").arg(secs.to_string())
        };
        p.timeout(Duration::from_secs(u64::from(secs) + 30)).spawn().expect("the stand-in starts")
    }

    #[cfg(windows)]
    fn running(pid: u32) -> bool {
        let pid = pid.to_string();
        Process::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .timeout(Duration::from_secs(10))
            .run()
            .is_ok_and(|o| o.success && o.stdout_text().split_whitespace().any(|w| w == pid))
    }

    /// #810: the app was killed while its private browser ran; the browser's group stops and its
    /// profile is deleted.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_child_group_ends_with_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("craft-browser-test");
        std::fs::create_dir(&profile).unwrap();
        let mut owner = sleeper(60, None);
        let mut child = sleeper(60, Some(&profile));
        let mut watch = end_with_owner(owner.pid(), child.pid(), Some(&profile), 1).expect("the watcher starts");
        assert!(watch.wait_timeout(Duration::from_secs(2)).is_none(), "watching while the owner runs");
        assert!(child.wait_timeout(Duration::from_millis(10)).is_none(), "the child runs while its owner does");
        assert!(owner.kill_and_wait(Duration::from_secs(5)), "the stand-in owner stops");
        assert!(child.wait_timeout(Duration::from_secs(15)).is_some(), "the child's group is stopped");
        assert!(watch.wait_timeout(Duration::from_secs(15)).is_some(), "the watcher ends");
        assert!(!profile.exists(), "the profile is deleted");
    }

    /// The app can end before its watcher has started looking: the child is stopped all the same.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_child_ends_with_an_owner_already_gone() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("craft-browser-test");
        std::fs::create_dir(&profile).unwrap();
        let mut owner = sleeper(60, None);
        assert!(owner.kill_and_wait(Duration::from_secs(5)), "the stand-in owner stops");
        let mut child = sleeper(60, Some(&profile));
        let mut watch = end_with_owner(owner.pid(), child.pid(), Some(&profile), 1).expect("the watcher starts");
        assert!(child.wait_timeout(Duration::from_secs(15)).is_some(), "the child's group is stopped");
        assert!(watch.wait_timeout(Duration::from_secs(15)).is_some(), "the watcher ends");
        assert!(!profile.exists(), "the profile is deleted");
    }

    /// A child that ends while its owner runs ends the watcher too, and its folder is left to the
    /// owner's own cleanup; a folder not named craft-* is never deleted.
    #[cfg(any(unix, windows))]
    #[test]
    fn the_watcher_ends_with_the_child_and_keeps_other_folders() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = sleeper(1, Some(dir.path()));
        let mut watch = end_with_owner(std::process::id(), child.pid(), Some(dir.path()), 1).expect("the watcher starts");
        assert!(child.wait_timeout(Duration::from_secs(10)).is_some());
        assert!(watch.wait_timeout(Duration::from_secs(10)).is_some(), "the watcher ends with the child");
        assert!(dir.path().exists());

        let mut owner = sleeper(60, None);
        let mut child = sleeper(60, Some(dir.path()));
        let mut watch = end_with_owner(owner.pid(), child.pid(), Some(dir.path()), 1).expect("the watcher starts");
        assert!(owner.kill_and_wait(Duration::from_secs(5)));
        assert!(child.wait_timeout(Duration::from_secs(15)).is_some());
        assert!(watch.wait_timeout(Duration::from_secs(15)).is_some());
        assert!(dir.path().exists(), "only a craft-* folder is deleted");
    }

    /// On Windows only a process using the profile is stopped: not one that only mentions its path,
    /// nor a browser on a longer path that starts with it.
    #[cfg(windows)]
    #[test]
    fn processes_not_using_the_profile_run_on() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("craft-browser-test");
        std::fs::create_dir(&profile).unwrap();
        let mut owner = sleeper(60, None);
        let mut child = sleeper(60, Some(&profile));
        let mut mentions = sleeper_noting(60, &format!("open {}", profile.display()));
        let mut sibling = sleeper(60, Some(&dir.path().join("craft-browser-test-backup")));
        let mut watch = end_with_owner(owner.pid(), child.pid(), Some(&profile), 1).expect("the watcher starts");
        assert!(watch.wait_timeout(Duration::from_secs(2)).is_none(), "watching while the owner runs");
        assert!(owner.kill_and_wait(Duration::from_secs(5)), "the stand-in owner stops");
        assert!(child.wait_timeout(Duration::from_secs(15)).is_some(), "the browser using the profile is stopped");
        assert!(watch.wait_timeout(Duration::from_secs(15)).is_some(), "the watcher ends");
        assert!(mentions.wait_timeout(Duration::from_millis(10)).is_none(), "a process that only mentions the profile runs on");
        assert!(sibling.wait_timeout(Duration::from_millis(10)).is_none(), "a browser on a longer path runs on");
        assert!(!profile.exists(), "the profile is deleted");
    }

    /// On Windows a browser's first process can hand it to another and exit (`hands_off`): the
    /// watcher goes on while that one uses the profile, and stops it once the owner is gone.
    #[cfg(windows)]
    #[test]
    fn a_handed_off_browser_ends_with_its_owner() {
        // The "browser" is started with the profile as its --user-data-dir and writes its id to a file.
        const LAUNCHER: &str = "Start-Process powershell -WindowStyle Hidden -ArgumentList ('-NoProfile -NonInteractive -Command Set-Content -LiteralPath $env:CRAFT_TEST_PID -Value $PID; Start-Sleep -Seconds 60 # --user-data-dir=' + $env:CRAFT_TEST_PROFILE)";
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("craft-browser-test");
        std::fs::create_dir(&profile).unwrap();
        let pid_file = dir.path().join("browser-pid");
        let mut owner = sleeper(60, None);
        let launcher = Process::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", LAUNCHER])
            .env("CRAFT_TEST_PID", &pid_file)
            .env("CRAFT_TEST_PROFILE", &profile)
            .hands_off()
            .timeout(Duration::from_secs(90))
            .spawn()
            .expect("the launcher starts");
        let started = Instant::now();
        let browser = loop {
            if let Some(pid) = std::fs::read_to_string(&pid_file).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                break pid;
            }
            assert!(started.elapsed() < Duration::from_secs(20), "the stand-in browser starts");
            std::thread::sleep(Duration::from_millis(200));
        };
        while running(launcher.pid()) {
            assert!(started.elapsed() < Duration::from_secs(30), "the launcher hands off and exits");
            std::thread::sleep(Duration::from_millis(200));
        }
        let mut watch = end_with_owner(owner.pid(), launcher.pid(), Some(&profile), 1).expect("the watcher starts");
        assert!(watch.wait_timeout(Duration::from_secs(4)).is_none(), "watching while the handed-off browser runs");
        assert!(running(browser), "the browser runs while its owner does");
        assert!(owner.kill_and_wait(Duration::from_secs(5)), "the stand-in owner stops");
        assert!(watch.wait_timeout(Duration::from_secs(20)).is_some(), "the watcher ends");
        assert!(!running(browser), "the handed-off browser is stopped");
        assert!(!profile.exists(), "the profile is deleted");
        launcher.kill();
    }

    fn stand_in(name: &str) -> Process {
        // argv[0] is the test binary even in a sandbox without /proc/self/exe.
        let exe = std::env::args_os().next().expect("test binary path");
        Process::new(exe).args(["--ignored", "--exact", name, "--nocapture"]).env("CRAFT_KEEP_AWAKE_STAND_IN", "1").timeout(Duration::from_secs(15))
    }

    fn helper() -> (KeepAwake, u16) {
        let (tx, rx) = std::sync::mpsc::channel();
        let process = stand_in("tests::keep_awake_helper_stand_in")
            .on_stdout_line(move |line| {
                if let Some((_, port)) = line.split_once("AWAKE_PORT=")
                    && let Ok(port) = port.trim().parse::<u16>()
                {
                    let _ = tx.send(port);
                }
            })
            .spawn()
            .unwrap();
        let mut guard = KeepAwake(process);
        let port = rx.recv_timeout(Duration::from_secs(5)).expect("the helper is listening");
        assert!(guard.0.wait_timeout(Duration::from_millis(50)).is_none(), "the helper stays alive until released");
        (guard, port)
    }

    /// If a failed check left the helper alive, tell that exact helper to exit before asserting.
    fn stop_if_alive(port: u16) -> bool {
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else { return false };
        stream.write_all(b"stop").unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tail = Vec::new();
        let _ = stream.read_to_end(&mut tail);
        true
    }

    #[test]
    fn dropping_keep_awake_finishes_stopping_its_helper() {
        let (guard, port) = helper();
        assert!(TcpStream::connect(("127.0.0.1", port)).is_ok(), "the helper really started");
        drop(guard);
        assert!(!stop_if_alive(port), "the helper must be gone when dropping its guard returns");
    }

    #[test]
    fn a_cli_can_exit_immediately_after_releasing_keep_awake() {
        let output = stand_in("tests::keep_awake_cli_stand_in").run().unwrap();
        let stdout = output.stdout_text();
        let port: u16 = stdout.lines().find_map(|line| line.split_once("AWAKE_PORT=")).unwrap().1.trim().parse().unwrap();
        let alive = stop_if_alive(port);
        assert!(output.success, "{stdout}\n{}", output.stderr_text());
        assert!(!alive, "the CLI must finish cleanup before its supervisor threads disappear");
    }

    #[test]
    fn helper_handles_stop_arriving_after_connection_is_accepted() {
        let (mut guard, port) = helper();
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        stream.write_all(b"stop").unwrap();
        let exited = guard.0.wait_timeout(Duration::from_secs(2)).is_some();
        if !exited {
            stop_if_alive(port);
        }
        assert!(exited, "the helper must process a stop that arrives after accept");
    }

    #[test]
    fn releasing_a_finished_keep_awake_helper_does_not_wait_for_the_deadline() {
        let mut process = stand_in("tests::keep_awake_finished_stand_in").spawn().unwrap();
        assert!(process.wait_timeout(Duration::from_secs(5)).unwrap().as_ref().unwrap().success);
        let start = Instant::now();
        drop(KeepAwake(process));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    #[ignore = "stand-in helper invoked by keep-awake lifecycle tests"]
    fn keep_awake_helper_stand_in() {
        if std::env::var_os("CRAFT_KEEP_AWAKE_STAND_IN").is_none() {
            return;
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        println!("AWAKE_PORT={}", listener.local_addr().unwrap().port());
        std::io::stdout().flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
                    let mut byte = [0];
                    if stream.read(&mut byte).ok() == Some(1) {
                        return;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => panic!("helper listener failed: {e}"),
            }
        }
    }

    #[test]
    #[ignore = "stand-in CLI invoked by a_cli_can_exit_immediately_after_releasing_keep_awake"]
    fn keep_awake_cli_stand_in() {
        if std::env::var_os("CRAFT_KEEP_AWAKE_STAND_IN").is_none() {
            return;
        }
        let (guard, port) = helper();
        println!("AWAKE_PORT={port}");
        std::io::stdout().flush().unwrap();
        drop(guard);
        std::process::exit(0);
    }

    #[test]
    #[ignore = "stand-in completed helper invoked by keep-awake lifecycle tests"]
    fn keep_awake_finished_stand_in() {}
}
