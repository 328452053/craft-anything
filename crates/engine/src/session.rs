//! The session: open targets, the evidence ledger, unknowns, annotations and caches.

use crate::project::Project;
use crate::settings::Settings;
use crate::target::{Target, TargetId};
use craft_anything_evidence::{ErrorCode, Evidence, ToolError, Unknown};
use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Per-target annotations made by people or agents (names, comments, bookmarks).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Annotations {
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    pub inline_comments: BTreeMap<u64, String>,
    pub bookmarks: BTreeMap<u64, String>,
}

impl Annotations {
    /// Overlay unsaved in-memory annotations onto stored annotations loaded from a project,
    /// preserving stored entries for untouched addresses while keeping unsaved edits.
    fn merge_unsaved(&mut self, unsaved: Annotations) {
        let Annotations { names, comments, inline_comments, bookmarks } = unsaved;
        self.names.extend(names);
        self.comments.extend(comments);
        self.inline_comments.extend(inline_comments);
        self.bookmarks.extend(bookmarks);
    }
}

/// Three-way merge of one target's annotations when sessions save to the same project.
///
/// `base` is what this session last read or wrote, `ours` what it holds now and `disk` what the
/// project holds at save time. Each entry (name, comment, inline comment, bookmark) is decided on
/// its own: a change made only here takes our value; a change made only on disk keeps the disk
/// value; a change made on both sides takes ours, so the edit this session made is not lost. Removing
/// an entry counts as a change. Entries nobody changed keep the disk value.
pub fn merge_annotations(base: &Annotations, ours: &Annotations, disk: &Annotations) -> Annotations {
    Annotations {
        names: merge_entries(&base.names, &ours.names, &disk.names),
        comments: merge_entries(&base.comments, &ours.comments, &disk.comments),
        inline_comments: merge_entries(&base.inline_comments, &ours.inline_comments, &disk.inline_comments),
        bookmarks: merge_entries(&base.bookmarks, &ours.bookmarks, &disk.bookmarks),
    }
}

fn merge_entries(base: &BTreeMap<u64, String>, ours: &BTreeMap<u64, String>, disk: &BTreeMap<u64, String>) -> BTreeMap<u64, String> {
    let addresses: std::collections::BTreeSet<u64> = base.keys().chain(ours.keys()).chain(disk.keys()).copied().collect();
    let mut merged = BTreeMap::new();
    for address in addresses {
        // Ours wins when we changed the entry; otherwise the disk value stands, whether or not it changed.
        let chosen = if ours.get(&address) != base.get(&address) { ours.get(&address) } else { disk.get(&address) };
        if let Some(value) = chosen {
            merged.insert(address, value.clone());
        }
    }
    merged
}

/// Whether an open target's saved annotations could be read when this session opened them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AnnotationStore {
    /// Read, or no saved file yet: edits are saved to the project.
    #[default]
    Ready,
    /// The saved file exists but can't be read. This session never writes it, so its bytes stay as they were.
    Unreadable(String),
}

/// Read one target's saved annotations: none when there is no file yet, and an unreadable file is
/// reported as such rather than read as empty.
fn read_saved(project: &Project, sha256: &str) -> (Annotations, AnnotationStore) {
    match project.load_annotations(sha256) {
        Ok(saved) => (saved, AnnotationStore::Ready),
        Err(error) if error.code == ErrorCode::NotFound => (Annotations::default(), AnnotationStore::Ready),
        Err(error) => (Annotations::default(), AnnotationStore::Unreadable(error.message)),
    }
}

/// The evidence an export writes, as [`Session::evidence_set`] plans it.
#[derive(Debug)]
pub struct EvidenceSet<'a> {
    /// Ids of the records the project stores, sorted and unique.
    pub stored_ids: Vec<String>,
    /// Loaded records whose ids the project doesn't store, newest first.
    pub session_only: Vec<&'a Evidence>,
}

impl EvidenceSet<'_> {
    /// How many records the export will write.
    pub fn record_count(&self) -> usize {
        self.stored_ids.len() + self.session_only.len()
    }
}

/// Where the user (or agent) is looking in a target.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Cursor {
    pub address: Option<u64>,
}

/// Type-keyed cache slots that analysis layers attach to a target (disassembly, module graphs…).
#[derive(Default)]
pub struct Extensions(HashMap<TypeId, Arc<dyn Any + Send + Sync>>);

impl Extensions {
    pub fn get<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.0.get(&TypeId::of::<T>()).and_then(|a| a.clone().downcast::<T>().ok())
    }

    pub fn insert<T: Any + Send + Sync>(&mut self, value: Arc<T>) {
        self.0.insert(TypeId::of::<T>(), value);
    }

    pub fn remove<T: Any + Send + Sync>(&mut self) -> Option<Arc<T>> {
        self.0.remove(&TypeId::of::<T>()).and_then(|a| a.downcast::<T>().ok())
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

impl std::fmt::Debug for Extensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Extensions({} slots)", self.0.len())
    }
}

/// One open target with its annotations and caches.
#[derive(Debug)]
pub struct OpenTarget {
    pub target: Target,
    pub annotations: Annotations,
    /// The project's saved annotations as this session last read or wrote them. Edits are the
    /// difference from this, and a save merges against it ([`merge_annotations`]).
    pub annotations_base: Annotations,
    pub annotation_store: AnnotationStore,
    pub cursor: Cursor,
    pub ext: Extensions,
}

/// How many project evidence records a session keeps in memory (newest first). Older ones stay on
/// disk and still resolve by id.
pub const MAX_LOADED_EVIDENCE: usize = 5_000;
/// Total bytes of project evidence a session loads into memory before leaving the rest on disk.
const MAX_LOADED_EVIDENCE_BYTES: u64 = 64 * 1024 * 1024;

/// All state a tool can touch.
#[derive(Debug, Default)]
pub struct Session {
    pub settings: Settings,
    pub project: Option<Project>,
    targets: BTreeMap<TargetId, OpenTarget>,
    active: Option<TargetId>,
    ledger: BTreeMap<String, Evidence>,
    /// Insertion order of the ledger, for "latest first" views.
    order: Vec<String>,
    unknowns: BTreeMap<String, Unknown>,
    /// Project records left on disk because the project holds more than [`MAX_LOADED_EVIDENCE`].
    /// They still resolve by id through [`Session::resolve_evidence`].
    unloaded_evidence: usize,
    /// Raw-file digests for the last refresh's verified, budgeted records. They refer to the
    /// corresponding ledger values, so replacing one locally invalidates its digest.
    project_evidence_digests: HashMap<String, String>,
    project_evidence_root: Option<std::path::PathBuf>,
    /// Session-wide caches not tied to a target (device lists, browser connections…).
    pub ext: Extensions,
    /// Where this session keeps config.toml and plugin caches, when not the usual folder
    /// ([`crate::settings::config_dir`]); see [`Session::isolated`].
    config_dir: Option<std::path::PathBuf>,
    /// Deep mode (`true`) or Clean room (`false`) for this process only, over
    /// `settings.deep_mode` and never saved: the CLI's `--deep` and `--clean-room`.
    pub deep_for_run: Option<bool>,
    /// Where Cargo builds, as the environment says, for finding a Rust build by its files; `None`
    /// reads this process's environment. Tests give one ([`crate::testing::session`]) so they
    /// don't depend on this computer's Cargo home or `CARGO_TARGET_DIR`.
    pub cargo_env: Option<crate::outputs::CargoEnv>,
}

impl Session {
    /// The root of the open project, if one is open.
    pub fn project_root(&self) -> Option<std::path::PathBuf> {
        self.project.as_ref().map(|p| p.root.clone())
    }

    pub fn new(settings: Settings) -> Self {
        Session { settings, ..Default::default() }
    }

    /// [`Session::cargo_env`], or this process's environment when none was given.
    pub fn cargo(&self) -> crate::outputs::CargoEnv {
        self.cargo_env.clone().unwrap_or_else(crate::outputs::CargoEnv::of_process)
    }

    /// A session that keeps everything under `dir` (config.toml, plugin caches, the engine store,
    /// new projects) instead of this computer's own folders: for tests, and anything that must not
    /// touch the person's setup.
    pub fn isolated(dir: &std::path::Path) -> Self {
        let mut settings = Settings::default();
        settings.engines.store_dir = Some(dir.join("engines"));
        settings.projects_dir = Some(dir.join("projects"));
        Session { settings, config_dir: Some(dir.to_path_buf()), ..Default::default() }
    }

    /// A session for one piece of work beside this one ([`crate::Engine::for_a_run`]): the same
    /// settings, plugins and asset providers, nothing open, and this session's mode, kept for the
    /// whole run.
    pub fn for_a_run(&self) -> Session {
        let mut run = Session { config_dir: self.config_dir.clone(), deep_for_run: Some(!self.clean_room()), ..Default::default() };
        run.follow(self);
        run
    }

    /// A session for one piece of work from the saved settings, for when the session it works
    /// beside is busy ([`crate::Engine::for_a_run`]); `config_dir` is where they were read from.
    pub fn for_a_run_from(settings: Settings, config_dir: Option<std::path::PathBuf>, deep_for_run: Option<bool>) -> Session {
        Session { settings, config_dir, deep_for_run, ..Default::default() }
    }

    /// Take on what the person changes in the app while this session works: settings and what
    /// they've allowed for this project. Asset keys are shared by the engines themselves
    /// ([`crate::Engine::load_asset_keys`]). Not the mode: a Clean room run that took on Deep mode
    /// would read inside the original for a build recorded as Clean room.
    pub fn follow(&mut self, app: &Session) {
        use craft_anything_engines::assets::AssetProviders;
        self.settings.clone_from(&app.settings);
        if let Some(plugins) = app.ext.get::<crate::plugins::Plugins>() {
            self.ext.insert(plugins);
        }
        if let Some(providers) = app.ext.get::<AssetProviders>() {
            self.ext.insert(providers);
        }
        if let (Some(mine), Some(theirs)) = (self.project.as_mut(), app.project.as_ref())
            && mine.root == theirs.root
        {
            mine.meta.allowed_tools.clone_from(&theirs.meta.allowed_tools);
        }
    }

    /// Keep a project started in a folder the person picked in the project list
    /// ([`Settings::remember_project`]), saving settings when that changed them.
    pub fn remember_project(&mut self, root: &std::path::Path) -> Result<(), craft_anything_evidence::ToolError> {
        let mut next = self.settings.clone();
        if next.remember_project(root) {
            next.save_to(&self.config_dir().join("config.toml"))?;
            self.settings = next;
        }
        Ok(())
    }

    /// The config folder this session was given, when it keeps its own setup apart from this
    /// computer's (see [`Session::isolated`]); `None` for the person's own session.
    pub fn own_config_dir(&self) -> Option<&std::path::Path> {
        self.config_dir.as_deref()
    }

    /// Where this session's config.toml and plugin caches live.
    pub fn config_dir(&self) -> std::path::PathBuf {
        self.config_dir.clone().unwrap_or_else(crate::settings::config_dir)
    }

    /// True in Clean room: nothing inside a target is read ([`crate::clean_room`]).
    pub fn clean_room(&self) -> bool {
        !self.deep_for_run.unwrap_or(self.settings.deep_mode)
    }

    // ---- targets ----

    /// Metadata for a local MCP child, with the active target last so restoring the list also
    /// restores selection. No file bytes or analysis caches cross the process boundary.
    pub fn shared_targets(&self) -> Vec<crate::target::TargetContext> {
        let active = self.active().ok().map(|target| &target.target.path);
        let mut targets: Vec<_> = self.targets().map(|target| crate::target::TargetContext::from_target(&target.target)).collect();
        targets.sort_by_key(|target| active == Some(&target.path));
        targets
    }

    /// Restore a bounded target handoff before serving MCP. Validate every target before
    /// changing the session; the last entry is the desktop's active target.
    pub fn restore_targets(&mut self, targets: &[crate::target::TargetContext]) -> Result<(), ToolError> {
        if targets.len() > 128 {
            return Err(ToolError::invalid("At most 128 targets can be shared with an agent."));
        }
        let opened: Result<Vec<_>, _> = targets.iter().map(|target| target.open(self.clean_room())).collect();
        for target in opened? {
            self.add_target(target);
        }
        Ok(())
    }

    /// Give an external agent a durable store shared with this session. Existing projects stay
    /// open; unsaved evidence, unknowns and investigation memory are copied before attaching a
    /// new project. Call on a worker: creating and refreshing projects does disk I/O.
    pub fn ensure_shared_project(&mut self) -> Result<std::path::PathBuf, ToolError> {
        if let Some(project) = &self.project {
            return Ok(project.root.clone());
        }
        let investigation = crate::tools::investigation_tools::load(self);
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|error| ToolError::internal(error.to_string()))?;
        let root = self.config_dir().join("investigations").join(format!("session-{}.cany", stamp.as_nanos()));
        let project = Project::create(&root, "Investigation", crate::project::Purpose::default())?;
        for evidence in self.ledger() {
            project.store_evidence(evidence)?;
        }
        for unknown in self.unknowns() {
            project.store_unknown(unknown)?;
        }
        self.project = Some(project);
        if let Err(error) = crate::tools::investigation_tools::save_new_project(self, investigation) {
            self.project = None;
            return Err(error);
        }
        Ok(root)
    }

    pub fn add_target(&mut self, target: Target) -> TargetId {
        let id = target.id.clone();
        let (annotations, annotation_store) = match self.project.as_ref().map(|p| read_saved(p, &target.sha256)) {
            Some((saved, store)) => {
                if let AnnotationStore::Unreadable(message) = &store {
                    log::warn!("couldn't load the saved annotations for {}: {message}", target.path.display());
                }
                (saved, store)
            }
            None => (Annotations::default(), AnnotationStore::Ready),
        };
        let annotations_base = annotations.clone();
        self.targets
            .insert(id.clone(), OpenTarget { target, annotations, annotations_base, annotation_store, cursor: Cursor::default(), ext: Extensions::default() });
        self.active = Some(id.clone());
        id
    }

    pub fn close_target(&mut self, id: &TargetId) -> Option<OpenTarget> {
        let removed = self.targets.remove(id);
        if self.active.as_ref() == Some(id) {
            self.active = self.targets.keys().next_back().cloned();
        }
        removed
    }

    /// Close one target, saving its annotations first when this session changed them. Only that
    /// target is written. A target whose saved annotations can't be read is closed without writing
    /// them; the bool says whether its annotations are saved (true when nothing needed saving).
    /// `Ok(None)` when no target has that id.
    pub fn close_target_saving(&mut self, id: &TargetId) -> Result<Option<(OpenTarget, bool)>, ToolError> {
        let Some(open) = self.targets.get(id) else { return Ok(None) };
        let unchanged = open.annotations == open.annotations_base;
        let saved = match open.annotation_store {
            AnnotationStore::Unreadable(_) => {
                if !unchanged {
                    log::warn!("closing {id} without saving its annotations: the saved file can't be read, so it was left as it is");
                }
                unchanged
            }
            // Without an open project there is nowhere to save to, so changed annotations are not saved.
            AnnotationStore::Ready if self.project.is_none() => unchanged,
            AnnotationStore::Ready => {
                self.save_target_annotations(id)?;
                true
            }
        };
        Ok(self.close_target(id).map(|closed| (closed, saved)))
    }

    pub fn targets(&self) -> impl Iterator<Item = &OpenTarget> {
        self.targets.values()
    }

    pub fn target(&self, id: &TargetId) -> Option<&OpenTarget> {
        self.targets.get(id)
    }

    pub fn target_mut(&mut self, id: &TargetId) -> Option<&mut OpenTarget> {
        self.targets.get_mut(id)
    }

    pub fn active_id(&self) -> Option<&TargetId> {
        self.active.as_ref()
    }

    pub fn set_active(&mut self, id: &TargetId) -> Result<(), ToolError> {
        if self.targets.contains_key(id) {
            self.active = Some(id.clone());
            Ok(())
        } else {
            Err(ToolError::new(ErrorCode::NotFound, format!("No open target {id}")))
        }
    }

    /// The active target, or a `not_found` error that tells the caller what to do.
    pub fn active(&self) -> Result<&OpenTarget, ToolError> {
        self.active.as_ref().and_then(|id| self.targets.get(id)).ok_or_else(ToolError::target_required)
    }

    pub fn active_mut(&mut self) -> Result<&mut OpenTarget, ToolError> {
        match self.active.clone() {
            Some(id) => self.targets.get_mut(&id).ok_or_else(ToolError::target_required),
            None => Err(ToolError::target_required()),
        }
    }

    /// Persist the active target's annotations to the project, if one is open and they changed.
    pub fn save_annotations(&mut self) -> Result<(), ToolError> {
        match self.active.clone() {
            Some(id) => self.save_target_annotations(&id),
            None => Ok(()),
        }
    }

    /// Persist one open target's annotations, and only if this session changed them since it last
    /// read or wrote them. The saved file is read again under the project's annotation lock and
    /// merged entry by entry ([`merge_annotations`]), so edits another session saved meanwhile
    /// survive. Refused, and the file left alone, when the saved file can't be read now or couldn't be
    /// read when the target opened. Without an open project nothing is saved.
    pub fn save_target_annotations(&mut self, id: &TargetId) -> Result<(), ToolError> {
        let Some(project) = self.project.as_ref() else { return Ok(()) };
        let open = self.targets.get_mut(id).ok_or_else(|| ToolError::new(ErrorCode::NotFound, format!("No open target {id}")))?;
        if open.annotations == open.annotations_base {
            return Ok(());
        }
        if let AnnotationStore::Unreadable(message) = &open.annotation_store {
            return Err(ToolError::new(
                ErrorCode::BadSettings,
                format!("The saved annotations for {} can't be read ({message}), so this edit wasn't saved and the file was left as it was.", open.target.name),
            )
            .with_remediation("Fix or remove the annotations file in the project's annotations folder, then open the target again."));
        }
        let _guard = crate::project::annotation_lock();
        let on_disk = match project.load_annotations(&open.target.sha256) {
            Ok(disk) => disk,
            Err(error) if error.code == ErrorCode::NotFound => Annotations::default(),
            Err(error) => {
                open.annotation_store = AnnotationStore::Unreadable(error.message.clone());
                return Err(ToolError::new(
                    ErrorCode::BadSettings,
                    format!("The saved annotations for {} became unreadable ({}), so they were not overwritten.", open.target.name, error.message),
                ));
            }
        };
        let merged = merge_annotations(&open.annotations_base, &open.annotations, &on_disk);
        project.save_annotations(&open.target.sha256, &merged)?;
        open.annotations = merged.clone();
        open.annotations_base = merged;
        Ok(())
    }

    // ---- evidence ----

    /// Record evidence in the ledger (and the project store, when a project is open).
    pub fn record(&mut self, mut ev: Evidence) -> Result<(), ToolError> {
        self.keep_mark(&mut ev);
        if let Some(project) = &self.project {
            // Of a large project not every record is loaded: then only the saved one has the mark.
            if !ev.carries_target_content && !self.ledger.contains_key(&ev.id) {
                ev.carries_target_content = project.load_evidence(&ev.id).is_ok_and(|saved| saved.carries_target_content);
            }
            project.store_evidence(&ev)?;
        }
        // Of a record that is on disk already, store_evidence only adds the mark of text from the
        // target. The new in-memory record may have different display fields and is not that disk snapshot.
        self.project_evidence_digests.remove(&ev.id);
        if !self.ledger.contains_key(&ev.id) {
            self.order.push(ev.id.clone());
        }
        self.ledger.insert(ev.id.clone(), ev);
        Ok(())
    }

    /// A copy saved before its tool said that it repeats text of the target doesn't take the mark away.
    fn keep_mark(&self, ev: &mut Evidence) {
        ev.carries_target_content |= self.ledger.get(&ev.id).is_some_and(|known| known.carries_target_content);
    }

    pub fn evidence(&self, id: &str) -> Option<&Evidence> {
        self.ledger.get(id).or(None)
    }

    /// Look up evidence in memory, then in the project store.
    pub fn resolve_evidence(&self, id: &str) -> Result<Evidence, ToolError> {
        if let Some(e) = self.ledger.get(id) {
            return Ok(e.clone());
        }
        if let Some(project) = &self.project
            && let Ok(e) = project.load_evidence(id)
        {
            return Ok(e);
        }
        Err(ToolError::invalid(format!("Unknown evidence id {id}")).with_details(serde_json::json!({"reason": "missing", "evidence_id": id})))
    }

    /// The evidence an export writes, planned without reading any record: the ids the project stores
    /// (listed fallibly, so a store that can't be read is an error and never a shorter list) and the
    /// loaded records the project doesn't hold, which are only in this session. Read each stored
    /// record with [`Session::read_stored_evidence`] when it is written.
    pub fn evidence_set(&self) -> Result<EvidenceSet<'_>, ToolError> {
        let stored_ids = match &self.project {
            Some(project) => project.evidence_ids_checked()?,
            None => Vec::new(),
        };
        let stored: std::collections::HashSet<&str> = stored_ids.iter().map(String::as_str).collect();
        let session_only = self.ledger().filter(|e| !stored.contains(e.id.as_str())).collect();
        Ok(EvidenceSet { stored_ids, session_only })
    }

    /// One stored record for an export. The project's file is read and checked now, even when the
    /// record is loaded: one that was readable when it was loaded but has since been changed or
    /// removed is an error, never silently replaced by the copy in memory. When that check passes,
    /// the loaded copy is the one exported, so its session-specific display fields and its mark of
    /// text from the target are kept; the stored copy's mark is kept too.
    pub fn read_stored_evidence(&self, id: &str) -> Result<Evidence, ToolError> {
        let Some(project) = &self.project else {
            return Err(ToolError::new(ErrorCode::NotFound, format!("Evidence {id} is not in a project.")));
        };
        let stored = project
            .load_evidence(id)
            .map_err(|e| ToolError::new(e.code, format!("Evidence {id} in the project can't be read ({}), so the complete set can't be made.", e.message)))?;
        Ok(match self.ledger.get(id) {
            Some(loaded) => Evidence { carries_target_content: loaded.carries_target_content || stored.carries_target_content, ..loaded.clone() },
            None => stored,
        })
    }

    /// The ids of the evidence records the project stores (the ones this session holds in memory
    /// or not). Without a project, none are stored: records in memory are session-only. A store
    /// folder that can't be read is an error, never a shorter list: a caller stating how much
    /// evidence is stored must not present an unreadable store as a smaller or empty one.
    pub fn stored_evidence_ids(&self) -> Result<Vec<String>, ToolError> {
        match &self.project {
            Some(project) => project.evidence_ids_checked(),
            None => Ok(Vec::new()),
        }
    }

    /// Evidence, newest first.
    pub fn ledger(&self) -> impl Iterator<Item = &Evidence> {
        self.order.iter().rev().filter_map(|id| self.ledger.get(id))
    }

    pub fn ledger_len(&self) -> usize {
        self.ledger.len()
    }

    /// Project records not loaded into the ledger because the project is larger than the in-memory cap.
    pub fn unloaded_evidence(&self) -> usize {
        self.unloaded_evidence
    }

    pub fn clear_ledger(&mut self) {
        self.ledger.clear();
        self.order.clear();
        self.unknowns.clear();
        self.unloaded_evidence = 0;
        self.project_evidence_digests.clear();
        self.project_evidence_root = None;
    }

    /// Detach any open project and clear its loaded ledger, open questions, open targets and cached
    /// investigation state so subsequent session work starts clean and old targets' annotations
    /// cannot be saved into a new project.
    pub fn close_project(&mut self) {
        self.project = None;
        self.clear_ledger();
        self.targets.clear();
        self.active = None;
        crate::tools::investigation_tools::cache(self, crate::tools::investigation_tools::Investigation::default());
    }

    /// Detach the open project when it is a build workspace's `investigation.cany` store,
    /// leaving standalone `.cany` projects untouched (#2341). Returns `true` if detached.
    pub fn detach_workspace_investigation(&mut self) -> bool {
        let Some(root) = self.project.as_ref().map(|p| p.root.clone()) else {
            return false;
        };
        if !crate::workspace::is_workspace_investigation(&root) {
            return false;
        }
        self.close_project();
        true
    }

    // ---- unknowns ----

    pub fn unknowns(&self) -> impl Iterator<Item = &Unknown> {
        self.unknowns.values()
    }

    pub fn unknown(&self, id: &str) -> Option<&Unknown> {
        self.unknowns.get(id)
    }

    pub fn put_unknown(&mut self, u: Unknown) -> Result<(), ToolError> {
        if let Some(project) = &self.project {
            project.store_unknown(&u)?;
        }
        self.unknowns.insert(u.id.clone(), u);
        Ok(())
    }

    pub fn unknown_mut(&mut self, id: &str) -> Option<&mut Unknown> {
        self.unknowns.get_mut(id)
    }

    /// Open a project: its evidence and unknowns become available.
    ///
    /// Opening a different project while one is already open replaces the session's ledger and
    /// open questions with the new project's and closes the previous project's open targets, so a
    /// report can't name them and an annotation can't be saved into the new project's store.
    /// Opening the first project loads each already-open target's stored annotations from that
    /// project and merges any unsaved edits made before the project opened, so a later save does
    /// not overwrite the project's stored annotations.
    /// Opening the same project again refreshes its stored records and keeps its targets in
    /// place. The newest stored records (by write time) are loaded into the ledger, up
    /// to [`MAX_LOADED_EVIDENCE`] records and a byte budget; the rest stay on disk and resolve by
    /// id. New or changed records pass their integrity check; tampered or unreadable ones are
    /// skipped. Unchanged records reuse the verified ledger value after checking a digest of the
    /// entire file, including display fields. Refresh still scans and reads the stored files.
    pub fn open_project(&mut self, project: Project) -> Result<(), ToolError> {
        // Read the new project's questions first: a failed read leaves the current project as it was.
        let unknowns = project.load_unknowns()?;
        let first_open = self.project.is_none();
        let switched = self.project.as_ref().is_some_and(|open| crate::workspace::normalized(&open.root) != crate::workspace::normalized(&project.root));
        if switched {
            self.clear_ledger();
            // The old project's targets aren't this one's: a report would name them, and
            // save_annotations would write their annotations into this project's store.
            self.targets.clear();
            self.active = None;
        } else if first_open {
            for open_target in self.targets.values_mut() {
                // The saved annotations become the base for merging on save; unsaved edits made before the
                // project opened stay in front of them. An unreadable file is never written from here.
                let (stored, store) = read_saved(&project, &open_target.target.sha256);
                if let AnnotationStore::Unreadable(message) = &store {
                    log::warn!("skipping stored annotations for {}: {message}", open_target.target.id);
                }
                let unsaved = std::mem::take(&mut open_target.annotations);
                let mut merged = stored.clone();
                merged.merge_unsaved(unsaved);
                open_target.annotations = merged;
                open_target.annotations_base = stored;
                open_target.annotation_store = store;
            }
        }
        let root = crate::workspace::normalized(&project.root);
        if self.project_evidence_root.as_ref() != Some(&root) {
            self.project_evidence_digests.clear();
        }
        // Recomputed below; an old count from a larger open must not survive this one.
        self.unloaded_evidence = 0;
        for u in unknowns {
            self.unknowns.insert(u.id.clone(), u);
        }
        let mut stored = project.evidence_files();
        // Newest first, so the budget keeps the most recent work.
        stored.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.id.cmp(&b.id)));
        let mut loaded = Vec::new();
        let mut loaded_count = 0usize;
        let mut digests = HashMap::new();
        let mut bytes = 0u64;
        for (i, f) in stored.iter().enumerate() {
            if loaded_count >= MAX_LOADED_EVIDENCE || bytes.saturating_add(f.bytes) > MAX_LOADED_EVIDENCE_BYTES {
                self.unloaded_evidence = stored.len().saturating_sub(i);
                break;
            }
            let previous = self.project_evidence_digests.get(&f.id).filter(|_| self.ledger.contains_key(&f.id)).map(String::as_str);
            match project.refresh_evidence(&f.id, previous) {
                Ok((evidence, digest)) => {
                    // Reusing an allocation does not make the record free: it consumes the same
                    // count and byte budgets as a fresh load, and only selected digests survive.
                    loaded_count += 1;
                    bytes = bytes.saturating_add(f.bytes);
                    digests.insert(f.id.clone(), digest);
                    if let Some(ev) = evidence {
                        loaded.push(ev);
                    }
                }
                Err(e) => log::warn!("skipping project evidence {}: {}", f.id, e.message),
            }
        }
        // Oldest first into the ledger so `ledger()` (newest first) matches write order.
        for mut ev in loaded.into_iter().rev() {
            self.keep_mark(&mut ev);
            if !self.ledger.contains_key(&ev.id) {
                self.order.push(ev.id.clone());
            }
            self.ledger.insert(ev.id.clone(), ev);
        }
        self.project_evidence_digests = digests;
        self.project_evidence_root = Some(root);
        self.project = Some(project);
        crate::tools::investigation_tools::refresh(self);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::{Project, Purpose};
    use craft_anything_evidence::{Environment, Evidence, EvidenceBuilder, Severity, Subject, Unknown};

    /// A record that differs by `tag`, and so gets its own id.
    fn evidence(tag: &str) -> Evidence {
        EvidenceBuilder::new("test", Subject::default(), Environment::builtin(true)).result(serde_json::json!({"tag": tag})).build().unwrap()
    }

    fn ledger_ids(session: &Session) -> Vec<String> {
        session.ledger().map(|e| e.id.clone()).collect()
    }

    /// An older copy of a record, from a bundle for instance, may not say that it repeats text of the target.
    #[test]
    fn a_record_keeps_the_mark_of_text_from_the_target() {
        let mut session = crate::testing::session();
        let old = evidence("a");
        session.record(Evidence { carries_target_content: true, ..old.clone() }).unwrap();
        session.record(old.clone()).unwrap();
        assert!(session.evidence(&old.id).unwrap().carries_target_content);

        // Nor of a record that is saved but not loaded, as in a project with too many of them.
        let project = Project::create(&crate::testing::temp_dir().join("large.cany"), "large", Purpose::Education).unwrap();
        project.store_evidence(&Evidence { carries_target_content: true, ..old.clone() }).unwrap();
        let mut session = crate::testing::session();
        session.open_project(project).unwrap();
        session.clear_ledger();
        session.record(old.clone()).unwrap();
        assert!(session.evidence(&old.id).unwrap().carries_target_content);

        // Nor does the one of a project that can only be read, when it is opened again.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = crate::testing::temp_dir();
            let project = Project::create(&dir.join("old.cany"), "old", Purpose::Education).unwrap();
            project.store_evidence(&old).unwrap();
            let folder = std::fs::read_dir(project.root.join("evidence")).unwrap().next().unwrap().unwrap().path();
            let allow = |mode| std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
            let mut session = crate::testing::session();
            session.open_project(project.clone()).unwrap();
            allow(0o555);
            if std::fs::write(folder.join("probe"), "").is_ok() {
                return; // Run as root: nothing is read-only.
            }
            let recorded = session.record(Evidence { carries_target_content: true, ..old.clone() });
            let opened = session.open_project(project.clone());
            allow(0o755);
            recorded.and(opened).unwrap();
            assert!(!project.load_evidence(&old.id).unwrap().carries_target_content, "the saved one couldn't be changed");
            assert!(session.evidence(&old.id).unwrap().carries_target_content);
        }
    }

    /// A session that opens a second project must not carry the first project's ledger or open
    /// questions into it; reopening the same project still refreshes it without clearing it.
    #[test]
    fn opening_another_project_starts_from_its_own_evidence() {
        let dir = crate::testing::temp_dir();
        let a = Project::create(&dir.join("a.cany"), "A", Purpose::Education).unwrap();
        let b = Project::create(&dir.join("b.cany"), "B", Purpose::Education).unwrap();
        let ev_a = evidence("a");
        let ev_b = evidence("b");
        let q_a = Unknown::new("A's question", "native", Severity::Medium);
        a.store_evidence(&ev_a).unwrap();
        b.store_evidence(&ev_b).unwrap();
        a.store_unknown(&q_a).unwrap();

        let mut session = crate::testing::session();
        session.open_project(a.clone()).unwrap();
        assert_eq!(ledger_ids(&session), vec![ev_a.id.clone()]);
        assert!(session.unknown(&q_a.id).is_some());
        session.unloaded_evidence = 9;

        session.open_project(b.clone()).unwrap();
        assert_eq!(ledger_ids(&session), vec![ev_b.id.clone()], "B starts from its own store");
        assert_eq!(session.unknowns().count(), 0, "A's open question is gone");
        assert_eq!(session.unloaded_evidence(), 0, "A's unloaded count is gone");

        // Reopening the same project keeps its ledger and doesn't add the record twice.
        session.open_project(b).unwrap();
        assert_eq!(ledger_ids(&session), vec![ev_b.id.clone()]);

        // A's records are still in its own store and come back when it is opened again.
        session.open_project(a).unwrap();
        assert_eq!(ledger_ids(&session), vec![ev_a.id.clone()]);
        assert!(session.unknown(&q_a.id).is_some());

        // A new, empty project starts empty rather than inheriting A's records.
        let empty = Project::create(&dir.join("empty.cany"), "Empty", Purpose::Education).unwrap();
        session.open_project(empty).unwrap();
        assert!(ledger_ids(&session).is_empty(), "a new project starts without evidence");
        assert_eq!(session.unknowns().count(), 0, "and without open questions");
    }

    /// #2341: detaching a build workspace's `investigation.cany` clears its loaded ledger,
    /// unknowns, open targets/selection and cached investigation state so a later shared
    /// investigation starts clean (and cannot receive the build target's annotations), while
    /// standalone `.cany` projects (even one named `investigation.cany` without a sibling
    /// `craft.json`) remain attached with their targets intact.
    #[test]
    fn detaching_a_workspace_investigation_clears_state_and_leaves_standalone_projects() {
        use crate::workspace::{TargetRef, Workspace};

        let dir = crate::testing::temp_dir();
        let ws = Workspace::create(&dir.join("projects"), "AppA", "Build app A", TargetRef::None).unwrap();
        let inv = Project::create(&ws.investigation_dir(), "AppA", Purpose::default()).unwrap();
        let ev_a = evidence("from-build-a");
        let q_a = Unknown::new("Build A question", "native", Severity::Medium);
        let target_a = Target::from_bytes(dir.join("build-a.bin"), "build-a.bin".into(), b"\x7fELF\x02\x01".to_vec());
        inv.store_evidence(&ev_a).unwrap();
        inv.store_unknown(&q_a).unwrap();

        let mut session = Session::isolated(&dir.join("cfg"));
        session.open_project(inv.clone()).unwrap();
        session.add_target(target_a.clone());
        session.active_mut().unwrap().annotations.comments.insert(0x1000, "from build A".into());
        session.save_annotations().unwrap();
        let stale_inv = crate::tools::investigation_tools::Investigation { handoff: Some("Build A handoff".into()), ..Default::default() };
        crate::tools::investigation_tools::cache(&mut session, stale_inv);

        assert!(session.detach_workspace_investigation(), "build workspace investigation is detached");
        assert!(session.project.is_none());
        assert!(ledger_ids(&session).is_empty());
        assert_eq!(session.unknowns().count(), 0);
        assert_eq!(session.targets().count(), 0, "build targets are closed on detach");
        assert!(session.active_id().is_none(), "active target selection is cleared on detach");
        assert!(session.shared_targets().is_empty(), "build targets are not handed to a new chat");
        assert!(crate::tools::investigation_tools::cached(&session).handoff.is_none(), "cached investigation state is cleared");

        // Creating a shared project afterwards must not copy build A's evidence, unknowns, handoff
        // or target annotations into the new `session-*.cany`.
        let shared = session.ensure_shared_project().unwrap();
        assert_ne!(shared, ws.investigation_dir());
        assert!(shared.starts_with(dir.join("cfg").join("investigations")));
        session.save_annotations().unwrap();
        let new_project = Project::open(&shared).unwrap();
        assert!(new_project.load_annotations(&target_a.sha256).is_err(), "build target's annotations must not be saved into the new session project");
        assert_eq!(
            inv.load_annotations(&target_a.sha256).unwrap().comments.get(&0x1000).map(String::as_str),
            Some("from build A"),
            "build A's own annotations stay intact"
        );
        let loaded = crate::tools::investigation_tools::load(&session);
        assert!(loaded.handoff.is_none(), "new shared investigation starts clean");
        assert!(ledger_ids(&session).is_empty());
        assert_eq!(session.unknowns().count(), 0);

        // Standalone `.cany` projects — including one beside `craft.json` with a different name
        // and one named `investigation.cany` without `craft.json` — stay open with their targets.
        for path in [dir.join("standalone.cany"), ws.root.join("other.cany"), dir.join("not-a-workspace").join("investigation.cany")] {
            let p = Project::create(&path, "Standalone", Purpose::Education).unwrap();
            session.open_project(p).unwrap();
            let tid = session.add_target(target_a.clone());
            assert!(!session.detach_workspace_investigation(), "standalone {} stays attached", path.display());
            assert_eq!(session.project.as_ref().map(|p| &p.root), Some(&path));
            assert_eq!(session.targets().count(), 1, "standalone {} keeps its target", path.display());
            assert_eq!(session.active_id(), Some(&tid), "standalone {} keeps its active target", path.display());
        }
    }

    /// A project switch must close the first project's open targets: a report for the new project
    /// would name them, and an annotation saved afterwards would go to the new project's store
    /// under the old target. Reopening the same project keeps its targets.
    #[test]
    fn opening_another_project_closes_its_targets_and_keeps_annotations_apart() {
        let dir = crate::testing::temp_dir();
        let a = Project::create(&dir.join("a.cany"), "A", Purpose::Education).unwrap();
        let b = Project::create(&dir.join("b.cany"), "B", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("tool.bin"), "tool.bin".into(), b"\x7fELF\x02\x01".to_vec());
        let mut session = crate::testing::session();

        session.open_project(a.clone()).unwrap();
        let id = session.add_target(target.clone());
        session.active_mut().unwrap().annotations.comments.insert(0x1000, "from A".into());
        session.save_annotations().unwrap();
        assert_eq!(a.load_annotations(&target.sha256).unwrap().comments.get(&0x1000).map(String::as_str), Some("from A"), "A keeps its own annotation");

        // Another project starts without the first project's target, and a save writes nothing to it.
        session.open_project(b.clone()).unwrap();
        assert_eq!(session.targets().count(), 0, "A's target is closed");
        assert!(session.active().is_err(), "and nothing is active");
        session.save_annotations().unwrap();
        assert!(b.load_annotations(&target.sha256).is_err(), "no annotation reached B's store");

        // Reopening the same project keeps a target opened for it, and its selection.
        session.open_project(b.clone()).unwrap();
        session.add_target(target.clone());
        session.open_project(b).unwrap();
        assert_eq!(session.targets().count(), 1, "reopening the same project keeps its target");
        assert_eq!(session.active().map(|t| t.target.id.clone()).ok(), Some(id.clone()), "and its selection");

        // Coming back to A doesn't reopen a target that was closed, and A's annotation is intact.
        session.open_project(a.clone()).unwrap();
        assert_eq!(session.targets().count(), 0, "returning to A doesn't reopen what was closed");
        assert_eq!(a.load_annotations(&target.sha256).unwrap().comments.get(&0x1000).map(String::as_str), Some("from A"));
    }

    /// A project that can't be read doesn't open, so the current project and its target stay as
    /// they were. A project whose unknowns folder is simply gone still opens, with none.
    #[test]
    fn an_unreadable_project_leaves_the_current_project_and_its_targets_alone() {
        let dir = crate::testing::temp_dir();
        let a = Project::create(&dir.join("a.cany"), "A", Purpose::Education).unwrap();
        let b = Project::create(&dir.join("b.cany"), "B", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("tool.bin"), "tool.bin".into(), b"\x7fELF\x02\x01".to_vec());
        let mut session = crate::testing::session();
        session.open_project(a.clone()).unwrap();
        let id = session.add_target(target);

        let Some(closed) = crate::tools::artifact_tools::walk_testing::close(&b.root.join("unknowns")) else { return };
        let refused = session.open_project(b);
        drop(closed);
        assert!(refused.is_err(), "an unreadable unknowns folder fails the open");
        assert_eq!(session.project.as_ref().map(|p| p.root.clone()), Some(a.root.clone()), "A is still open");
        assert_eq!(session.targets().count(), 1, "A's target is still open");
        assert_eq!(session.active_id(), Some(&id), "and still selected");

        // A project whose unknowns folder is missing still opens, with no questions.
        let c = Project::create(&dir.join("c.cany"), "C", Purpose::Education).unwrap();
        std::fs::remove_dir_all(c.root.join("unknowns")).unwrap();
        session.open_project(c).unwrap();
        assert_eq!(session.unknowns().count(), 0);
    }

    /// Guards that opening the first project loads stored annotations for targets already open
    /// before the project, so a later edit and save preserves existing project annotations.
    #[test]
    fn opening_the_first_project_loads_stored_annotations_for_open_targets() {
        let dir = crate::testing::temp_dir();
        let project = Project::create(&dir.join("p.cany"), "P", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("tool.bin"), "tool.bin".into(), b"\x7fELF\x02\x01".to_vec());

        let mut stored = Annotations::default();
        stored.names.insert(0x1000, "init_window".into());
        stored.comments.insert(0x1000, "stored comment".into());
        stored.inline_comments.insert(0x1004, "stored inline".into());
        stored.bookmarks.insert(0x1008, "stored bookmark".into());
        project.save_annotations(&target.sha256, &stored).unwrap();

        let mut session = crate::testing::session();
        session.add_target(target.clone());
        assert!(session.active().unwrap().annotations.names.is_empty(), "before opening a project, annotations start empty");

        session.open_project(project.clone()).unwrap();
        let loaded = &session.active().unwrap().annotations;
        assert_eq!(loaded.names.get(&0x1000).map(String::as_str), Some("init_window"));
        assert_eq!(loaded.comments.get(&0x1000).map(String::as_str), Some("stored comment"));
        assert_eq!(loaded.inline_comments.get(&0x1004).map(String::as_str), Some("stored inline"));
        assert_eq!(loaded.bookmarks.get(&0x1008).map(String::as_str), Some("stored bookmark"));

        session.active_mut().unwrap().annotations.comments.insert(0x2000, "added after open".into());
        session.save_annotations().unwrap();
        let persisted = project.load_annotations(&target.sha256).unwrap();
        assert_eq!(persisted.comments.get(&0x1000).map(String::as_str), Some("stored comment"));
        assert_eq!(persisted.comments.get(&0x2000).map(String::as_str), Some("added after open"));
        assert_eq!(persisted.names.get(&0x1000).map(String::as_str), Some("init_window"));
        assert_eq!(persisted.inline_comments.get(&0x1004).map(String::as_str), Some("stored inline"));
        assert_eq!(persisted.bookmarks.get(&0x1008).map(String::as_str), Some("stored bookmark"));
    }

    /// Guards that unsaved annotations made before opening the first project merge onto the
    /// project's stored annotations without losing either side, and that reopening the same
    /// project does not overwrite unsaved in-memory edits.
    #[test]
    fn opening_the_first_project_merges_unsaved_annotations_and_tolerates_corrupt_files() {
        let dir = crate::testing::temp_dir();
        let project = Project::create(&dir.join("merge.cany"), "Merge", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("a.bin"), "a.bin".into(), b"\x7fELF\x02\x01".to_vec());
        let corrupt_target = Target::from_bytes(dir.join("b.bin"), "b.bin".into(), b"\x7fELF\x02\x02".to_vec());

        let mut stored = Annotations::default();
        stored.names.insert(0x1000, "from_project".into());
        stored.names.insert(0x1004, "overridden_by_unsaved".into());
        stored.comments.insert(0x1000, "project comment".into());
        stored.comments.insert(0x1004, "old comment".into());
        stored.inline_comments.insert(0x1000, "project inline".into());
        stored.inline_comments.insert(0x1004, "old inline".into());
        stored.bookmarks.insert(0x1000, "project bookmark".into());
        stored.bookmarks.insert(0x1004, "old bookmark".into());
        project.save_annotations(&target.sha256, &stored).unwrap();

        // Corrupt the second target's annotation file on disk; open_project must still succeed.
        std::fs::write(project.root.join("annotations").join(format!("{}.json", corrupt_target.sha256)), b"{not json").unwrap();

        let mut session = crate::testing::session();
        let id_a = session.add_target(target.clone());
        let id_b = session.add_target(corrupt_target.clone());
        {
            let a = &mut session.target_mut(&id_a).unwrap().annotations;
            a.names.insert(0x1004, "fresh_local_name".into());
            a.names.insert(0x2000, "unsaved_name".into());
            a.comments.insert(0x1004, "fresh local comment".into());
            a.comments.insert(0x2000, "unsaved comment".into());
            a.inline_comments.insert(0x1004, "fresh local inline".into());
            a.inline_comments.insert(0x2000, "unsaved inline".into());
            a.bookmarks.insert(0x1004, "fresh local bookmark".into());
            a.bookmarks.insert(0x2000, "unsaved bookmark".into());
        }
        session.target_mut(&id_b).unwrap().annotations.comments.insert(0x3000, "kept on corrupt".into());

        session.open_project(project.clone()).unwrap();

        let merged = &session.target(&id_a).unwrap().annotations;
        assert_eq!(merged.names.get(&0x1000).map(String::as_str), Some("from_project"));
        assert_eq!(merged.names.get(&0x1004).map(String::as_str), Some("fresh_local_name"));
        assert_eq!(merged.names.get(&0x2000).map(String::as_str), Some("unsaved_name"));
        assert_eq!(merged.comments.get(&0x1000).map(String::as_str), Some("project comment"));
        assert_eq!(merged.comments.get(&0x1004).map(String::as_str), Some("fresh local comment"));
        assert_eq!(merged.comments.get(&0x2000).map(String::as_str), Some("unsaved comment"));
        assert_eq!(merged.inline_comments.get(&0x1000).map(String::as_str), Some("project inline"));
        assert_eq!(merged.inline_comments.get(&0x1004).map(String::as_str), Some("fresh local inline"));
        assert_eq!(merged.inline_comments.get(&0x2000).map(String::as_str), Some("unsaved inline"));
        assert_eq!(merged.bookmarks.get(&0x1000).map(String::as_str), Some("project bookmark"));
        assert_eq!(merged.bookmarks.get(&0x1004).map(String::as_str), Some("fresh local bookmark"));
        assert_eq!(merged.bookmarks.get(&0x2000).map(String::as_str), Some("unsaved bookmark"));
        assert_eq!(session.target(&id_b).unwrap().annotations.comments.get(&0x3000).map(String::as_str), Some("kept on corrupt"));

        // Reopening the same project must keep unsaved in-memory edits (including removals) instead of reloading from disk.
        session.target_mut(&id_a).unwrap().annotations.names.insert(0x1004, "edited_in_memory".into());
        session.target_mut(&id_a).unwrap().annotations.names.remove(&0x1000);
        session.open_project(project).unwrap();
        assert_eq!(session.target(&id_a).unwrap().annotations.names.get(&0x1004).map(String::as_str), Some("edited_in_memory"));
        assert!(!session.target(&id_a).unwrap().annotations.names.contains_key(&0x1000));
    }

    fn saved_path(project: &Project, target: &Target) -> std::path::PathBuf {
        project.root.join("annotations").join(format!("{}.json", target.sha256))
    }

    /// Open or close never rewrites an annotations file that can't be read: its bytes stay as they were,
    /// and an edit to such a target is refused with the file left alone.
    #[test]
    fn an_unreadable_annotation_file_is_never_written_by_open_or_close() {
        let dir = crate::testing::temp_dir();
        let project = Project::create(&dir.join("bad.cany"), "bad", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("bad.bin"), "bad.bin".into(), b"\x7fELF\x02\x01 bad".to_vec());
        let garbage = b"{ this is not annotations".to_vec();
        std::fs::write(saved_path(&project, &target), &garbage).unwrap();

        let mut session = crate::testing::session();
        session.open_project(project.clone()).unwrap();
        let id = session.add_target(target.clone());
        let (_closed, saved) = session.close_target_saving(&id).unwrap().unwrap();
        assert!(saved, "nothing was changed, so nothing needed saving");
        assert_eq!(std::fs::read(saved_path(&project, &target)).unwrap(), garbage);

        // An edit is refused, and the file is still the same bytes.
        let id = session.add_target(target.clone());
        session.active_mut().unwrap().annotations.comments.insert(0x1000, "edit".into());
        let refused = session.save_annotations().unwrap_err();
        assert!(refused.message.contains("can't be read"), "{}", refused.message);
        assert_eq!(std::fs::read(saved_path(&project, &target)).unwrap(), garbage);

        // Closing discards the unsaved edit and still leaves the file alone.
        let (_closed, saved) = session.close_target_saving(&id).unwrap().unwrap();
        assert!(!saved, "the edit could not be saved");
        assert_eq!(std::fs::read(saved_path(&project, &target)).unwrap(), garbage);
    }

    /// Opening a target and closing it without edits does not rewrite its saved annotations, even when
    /// the saved file is laid out differently from what this build writes.
    #[test]
    fn open_and_close_without_edits_leave_the_saved_file_alone() {
        let dir = crate::testing::temp_dir();
        let project = Project::create(&dir.join("quiet.cany"), "quiet", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("quiet.bin"), "quiet.bin".into(), b"\x7fELF\x02\x01 quiet".to_vec());
        let compact = br#"{"names":{"4096":"start"},"comments":{},"inline_comments":{},"bookmarks":{}}"#.to_vec();
        std::fs::write(saved_path(&project, &target), &compact).unwrap();

        let mut session = crate::testing::session();
        session.open_project(project.clone()).unwrap();
        let id = session.add_target(target.clone());
        assert_eq!(session.active().unwrap().annotations.names.get(&0x1000).map(String::as_str), Some("start"));
        session.save_annotations().unwrap();
        let (_closed, saved) = session.close_target_saving(&id).unwrap().unwrap();
        assert!(saved);
        assert_eq!(std::fs::read(saved_path(&project, &target)).unwrap(), compact, "no rewrite without an edit");
    }

    /// Two sessions on one project: independent edits to different entries both survive, and when both
    /// changed the same entry the one saved last wins.
    #[test]
    fn two_sessions_editing_different_entries_both_persist() {
        let dir = crate::testing::temp_dir();
        let project = Project::create(&dir.join("two.cany"), "two", Purpose::Education).unwrap();
        let target = Target::from_bytes(dir.join("two.bin"), "two.bin".into(), b"\x7fELF\x02\x01 two".to_vec());

        let mut first = crate::testing::session();
        first.open_project(project.clone()).unwrap();
        let first_id = first.add_target(target.clone());
        let mut second = crate::testing::session();
        second.open_project(project.clone()).unwrap();
        let second_id = second.add_target(target.clone());

        first.target_mut(&first_id).unwrap().annotations.names.insert(0x1000, "from first".into());
        first.save_annotations().unwrap();
        second.target_mut(&second_id).unwrap().annotations.comments.insert(0x2000, "from second".into());
        second.save_annotations().unwrap();

        let disk = project.load_annotations(&target.sha256).unwrap();
        assert_eq!(disk.names.get(&0x1000).map(String::as_str), Some("from first"), "the first session's edit survives");
        assert_eq!(disk.comments.get(&0x2000).map(String::as_str), Some("from second"), "the second session's edit survives");

        // The first session's next save picks up the second one's comment, without losing its own names.
        first.target_mut(&first_id).unwrap().annotations.names.insert(0x1001, "another from first".into());
        first.save_annotations().unwrap();
        assert_eq!(first.target(&first_id).unwrap().annotations.comments.get(&0x2000).map(String::as_str), Some("from second"));
        assert_eq!(first.target(&first_id).unwrap().annotations.names.get(&0x1000).map(String::as_str), Some("from first"));

        // Both change the same name: the session that saves last keeps its value.
        first.target_mut(&first_id).unwrap().annotations.names.insert(0x1000, "first again".into());
        first.save_annotations().unwrap();
        second.target_mut(&second_id).unwrap().annotations.names.insert(0x1000, "second wins".into());
        second.save_annotations().unwrap();
        assert_eq!(project.load_annotations(&target.sha256).unwrap().names.get(&0x1000).map(String::as_str), Some("second wins"));
    }

    /// Closing one target saves nothing else: the active target's unsaved edits stay unsaved.
    #[test]
    fn closing_a_non_active_target_does_not_save_the_active_one() {
        let dir = crate::testing::temp_dir();
        let project = Project::create(&dir.join("close.cany"), "close", Purpose::Education).unwrap();
        let a = Target::from_bytes(dir.join("a.bin"), "a.bin".into(), b"\x7fELF\x02\x01 a".to_vec());
        let b = Target::from_bytes(dir.join("b.bin"), "b.bin".into(), b"\x7fELF\x02\x01 b".to_vec());
        let mut session = crate::testing::session();
        session.open_project(project.clone()).unwrap();
        let id_a = session.add_target(a.clone());
        let id_b = session.add_target(b.clone());
        assert_eq!(session.active_id(), Some(&id_b));
        session.target_mut(&id_a).unwrap().annotations.comments.insert(0x1000, "unsaved on a".into());

        let (closed, saved) = session.close_target_saving(&id_b).unwrap().unwrap();
        assert_eq!(closed.target.id, id_b);
        assert!(saved);
        assert!(!saved_path(&project, &a).exists(), "the active target was not saved");
        assert!(session.target(&id_a).unwrap().annotations.comments.contains_key(&0x1000), "and it stays open with its edit");
    }

    /// Without an open project there is nowhere to save annotations to: closing an edited target
    /// says they were not saved, and closing an unchanged one says nothing needed saving.
    #[test]
    fn closing_without_a_project_reports_unsaved_edits() {
        let dir = crate::testing::temp_dir();
        let target = Target::from_bytes(dir.join("alone.bin"), "alone.bin".into(), b"\x7fELF\x02\x01 alone".to_vec());
        let mut session = crate::testing::session();
        let id = session.add_target(target.clone());
        let (_closed, saved) = session.close_target_saving(&id).unwrap().unwrap();
        assert!(saved, "nothing was changed, so nothing needed saving");

        let id = session.add_target(target);
        session.target_mut(&id).unwrap().annotations.comments.insert(0x1000, "edit".into());
        let (_closed, saved) = session.close_target_saving(&id).unwrap().unwrap();
        assert!(!saved, "changed annotations with no project are not saved");
    }
}
