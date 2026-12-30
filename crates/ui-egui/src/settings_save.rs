//! When the app's settings reach config.toml. A change counts as pending until a write that covers
//! it succeeds, and a failed write schedules its own retry, so a settings change is never dropped
//! because a save failed. This is plain state with no egui in it, so it can be tested directly.

use std::time::Instant;

/// The settings writes of the app: which changes are on disk, when the next write is due, and
/// the write in flight with the changes it covers.
#[derive(Debug, Default)]
pub struct SettingsSaves {
    /// How many changes have been made. A write covers the changes made before it started.
    changes: u64,
    /// The newest change count a successful write covered.
    written: u64,
    /// When the next write is due, if one is.
    due: Option<Instant>,
    /// The write in flight: its job id, and the change count it covers.
    in_flight: Option<(u64, u64)>,
}

impl SettingsSaves {
    /// A setting was changed.
    pub fn change(&mut self) {
        self.changes += 1;
    }

    /// Something is not on disk yet: a change no successful write covers, a write due, or one in
    /// flight. Shutdown writes the settings again while this is set.
    pub fn pending(&self) -> bool {
        self.changes > self.written || self.due.is_some() || self.in_flight.is_some()
    }

    /// When the next write is due.
    pub fn due(&self) -> Option<Instant> {
        self.due
    }

    /// Ask for a write at `at`. A later request doesn't move an earlier one.
    pub fn schedule(&mut self, at: Instant) {
        self.due = Some(self.due.map_or(at, |due| due.min(at)));
    }

    /// Start the due write: returns the change count it covers. Call [`SettingsSaves::started`]
    /// with the job that writes it.
    pub fn take_due(&mut self) -> u64 {
        self.due = None;
        self.changes
    }

    /// The write covering `covers` changes is running as job `job`.
    pub fn started(&mut self, job: u64, covers: u64) {
        self.in_flight = Some((job, covers));
    }

    /// Job `job` finished. A successful write covers the changes it started with, and nothing
    /// newer: a change made while it ran stays pending. A failed write leaves them pending and
    /// schedules a retry at `retry`. Returns false when `job` is not the write in flight.
    pub fn finished(&mut self, job: u64, ok: bool, retry: Instant) -> bool {
        let Some((id, covers)) = self.in_flight else { return false };
        if id != job {
            return false;
        }
        self.in_flight = None;
        if ok {
            self.written = self.written.max(covers);
        } else {
            self.schedule(retry);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A failed write leaves the change pending and a retry due, so shutdown and the retry both see it.
    #[test]
    fn a_failed_save_leaves_the_change_pending() {
        let now = Instant::now();
        let mut saves = SettingsSaves::default();
        saves.change();
        let covers = saves.take_due();
        saves.started(7, covers);
        assert!(saves.pending());
        assert!(saves.finished(7, false, now + Duration::from_secs(5)));
        assert!(saves.pending(), "shutdown recovery sees the unsaved change");
        assert_eq!(saves.due(), Some(now + Duration::from_secs(5)), "the retry is due");
    }

    /// A retry that is due sooner than the failure's own retry keeps the sooner time.
    #[test]
    fn a_retry_never_moves_a_sooner_due_time_later() {
        let now = Instant::now();
        let mut saves = SettingsSaves::default();
        saves.change();
        let covers = saves.take_due();
        saves.started(1, covers);
        saves.change();
        saves.schedule(now + Duration::from_millis(600));
        saves.finished(1, false, now + Duration::from_secs(5));
        assert_eq!(saves.due(), Some(now + Duration::from_millis(600)));
    }

    /// A success clears only the changes it covered: a change made while the write ran is still pending.
    #[test]
    fn a_newer_change_is_not_cleared_by_an_older_success() {
        let now = Instant::now();
        let mut saves = SettingsSaves::default();
        saves.change();
        let covers = saves.take_due();
        saves.started(3, covers);
        saves.change();
        assert!(saves.finished(3, true, now));
        assert!(saves.pending(), "the newer change still has to be written");

        // Its own write then clears it.
        saves.schedule(now);
        let covers = saves.take_due();
        saves.started(4, covers);
        assert!(saves.finished(4, true, now));
        assert!(!saves.pending());
    }

    /// Only the write in flight can finish: an answer for any other job changes nothing.
    #[test]
    fn a_stray_answer_changes_nothing() {
        let now = Instant::now();
        let mut saves = SettingsSaves::default();
        saves.change();
        let covers = saves.take_due();
        saves.started(9, covers);
        assert!(!saves.finished(8, true, now));
        assert!(saves.pending());
    }
}
