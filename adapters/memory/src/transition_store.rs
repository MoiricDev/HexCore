#![forbid(unsafe_code)]

//! Append-only JSONL persistence adapter for the 7-primitive World Model slice.
//!
//! Serializes strictly the 7 primitives of [`Transition`] to `.hexcore/transitions.jsonl`
//! using [`hexcore_kernel::json`] (zero extra dependencies). The content-addressed
//! `fingerprint` is never persisted on disk (I1/I2); it is recomputed on read and
//! replayed idempotently into [`WorldSliceState`].
//!
//! Time complexity:
//! - `append`: `O(K log K + B)` where `K = |pre|` and `B` is serialized line length.
//! - `scan`: `O(N * B_avg)` over `N` JSONL lines.
//! - `replay_into` / `load_state`: `O(N * (B_avg + K_avg log N))`.
//!
//! Space complexity: `O(N * B_avg)` for scanned records.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::world_model_slice::{BeliefDelta, Transition, WorldSliceState};

/// Default workspace-relative JSONL path for persisted transitions.
pub const DEFAULT_TRANSITIONS_REL_PATH: &str = ".hexcore/transitions.jsonl";

/// Errors returned by [`FsJsonlTransitionStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionStoreError {
    Io(String),
    CorruptRecord { line: usize, detail: String },
}

impl fmt::Display for TransitionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "transition store I/O error: {msg}"),
            Self::CorruptRecord { line, detail } => {
                write!(f, "corrupt transition record at line {line}: {detail}")
            }
        }
    }
}

impl std::error::Error for TransitionStoreError {}

/// Append-only JSONL store for 7-primitive [`Transition`] records.
#[derive(Debug, Clone)]
pub struct FsJsonlTransitionStore {
    path: PathBuf,
}

impl FsJsonlTransitionStore {
    /// Creates a store targeting an explicit JSONL file path (`O(1)`).
    #[must_use]
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    /// Creates a store targeting `<workspace_root>/.hexcore/transitions.jsonl` (`O(1)`).
    #[must_use]
    pub fn for_workspace(workspace_root: impl AsRef<Path>) -> Self {
        Self {
            path: workspace_root.as_ref().join(DEFAULT_TRANSITIONS_REL_PATH),
        }
    }

    /// Returns the backing JSONL file path (`O(1)`).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a single [`Transition`] as one JSONL line and flushes/syncs (`O(K log K + B)`).
    ///
    /// Canonicalizes `pre` before writing and never writes a `fingerprint` field (I1/I2).
    pub fn append(&self, transition: &Transition) -> Result<(), TransitionStoreError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| TransitionStoreError::Io(e.to_string()))?;
        }
        let line = encode_transition_jsonl(transition);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| TransitionStoreError::Io(e.to_string()))?;
        writeln!(file, "{line}").map_err(|e| TransitionStoreError::Io(e.to_string()))?;
        file.flush()
            .map_err(|e| TransitionStoreError::Io(e.to_string()))?;
        file.sync_data()
            .map_err(|e| TransitionStoreError::Io(e.to_string()))?;
        Ok(())
    }

    /// Scans all transitions from disk in append order (`O(N * B_avg)`).
    ///
    /// Returns an empty vector if the backing file does not exist yet.
    pub fn scan(&self) -> Result<Vec<Transition>, TransitionStoreError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path).map_err(|e| TransitionStoreError::Io(e.to_string()))?;
        let reader = BufReader::new(file);
        let mut transitions = Vec::new();
        for (idx, line_res) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let raw = line_res.map_err(|e| TransitionStoreError::Io(e.to_string()))?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            transitions.push(decode_transition_jsonl(trimmed, line_no)?);
        }
        Ok(transitions)
    }

    /// Replays all persisted transitions idempotently into `state`, recomputing each
    /// transition's FNV-1a fingerprint on read (`O(N * (B_avg + K_avg log N))`).
    ///
    /// Returns the number of newly inserted unique transitions.
    pub fn replay_into(&self, state: &mut WorldSliceState) -> Result<usize, TransitionStoreError> {
        let mut inserted = 0usize;
        for transition in self.scan()? {
            if state.ingest_replay(transition) {
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    /// Loads a fresh [`WorldSliceState`] by idempotently replaying the backing JSONL log
    /// (`O(N * (B_avg + K_avg log N))`).
    pub fn load_state(&self) -> Result<WorldSliceState, TransitionStoreError> {
        let mut state = WorldSliceState::new();
        let _ = self.replay_into(&mut state)?;
        Ok(state)
    }
}

/// Encodes a [`Transition`] into a single-line JSONL object containing strictly the 7 primitives
/// (`O(K log K + B)`).
#[must_use]
pub fn encode_transition_jsonl(transition: &Transition) -> String {
    let mut pre = transition.pre.clone();
    pre.sort();
    pre.dedup();

    let mut out = String::with_capacity(192);
    out.push_str("{\"pre\":");
    push_str_array(&mut out, &pre);
    out.push_str(",\"class\":");
    push_json_escaped(&mut out, &transition.class);
    out.push_str(",\"trace\":");
    push_json_escaped(&mut out, &transition.trace);
    out.push_str(",\"exited_ok\":");
    out.push_str(if transition.exited_ok {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"cost_turns\":");
    out.push_str(&transition.cost_turns.to_string());
    out.push_str(",\"observed_at\":");
    out.push_str(&transition.observed_at.to_string());
    out.push_str(",\"delta\":{\"added\":");
    push_str_array(&mut out, &transition.delta.added);
    out.push_str(",\"retired\":");
    push_str_array(&mut out, &transition.delta.retired);
    out.push_str("}}");
    out
}

/// Decodes a single JSONL line into a canonical [`Transition`] (`O(B + K log K)`).
pub fn decode_transition_jsonl(raw: &str, line: usize) -> Result<Transition, TransitionStoreError> {
    let root = Json::parse(raw)
        .map_err(|detail| TransitionStoreError::CorruptRecord { line, detail })?;

    let pre = req_str_array(&root, "pre", line)?;
    let class = req_str(&root, "class", line)?;
    let trace = req_str(&root, "trace", line)?;
    let exited_ok = root
        .field("exited_ok")
        .and_then(Json::as_bool)
        .ok_or_else(|| TransitionStoreError::CorruptRecord {
            line,
            detail: String::from("missing or non-boolean `exited_ok`"),
        })?;
    let cost_turns_u64 =
        root.field("cost_turns")
            .and_then(Json::as_u64)
            .ok_or_else(|| TransitionStoreError::CorruptRecord {
                line,
                detail: String::from("missing or non-integer `cost_turns`"),
            })?;
    let cost_turns =
        u32::try_from(cost_turns_u64).map_err(|_| TransitionStoreError::CorruptRecord {
            line,
            detail: String::from("`cost_turns` exceeds u32::MAX"),
        })?;
    let observed_at =
        root.field("observed_at")
            .and_then(Json::as_u64)
            .ok_or_else(|| TransitionStoreError::CorruptRecord {
                line,
                detail: String::from("missing or non-integer `observed_at`"),
            })?;
    let delta_obj = root
        .field("delta")
        .ok_or_else(|| TransitionStoreError::CorruptRecord {
            line,
            detail: String::from("missing `delta` object"),
        })?;
    let added = req_str_array(delta_obj, "added", line)?;
    let retired = req_str_array(delta_obj, "retired", line)?;

    Ok(Transition::new(
        pre,
        class,
        trace,
        exited_ok,
        cost_turns,
        observed_at,
        BeliefDelta { added, retired },
    ))
}

fn push_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_escaped(out, item);
    }
    out.push(']');
}

fn req_str(obj: &Json, key: &str, line: usize) -> Result<String, TransitionStoreError> {
    obj.field(key)
        .and_then(Json::as_str)
        .map(String::from)
        .ok_or_else(|| TransitionStoreError::CorruptRecord {
            line,
            detail: format!("missing or non-string `{key}`"),
        })
}

fn req_str_array(obj: &Json, key: &str, line: usize) -> Result<Vec<String>, TransitionStoreError> {
    let items = obj
        .field(key)
        .and_then(Json::as_array)
        .ok_or_else(|| TransitionStoreError::CorruptRecord {
            line,
            detail: format!("missing or non-array `{key}`"),
        })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item
            .as_str()
            .ok_or_else(|| TransitionStoreError::CorruptRecord {
                line,
                detail: format!("non-string element inside `{key}`"),
            })?;
        out.push(String::from(s));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::world_model_slice::{
        ActionCompleted, Confidence, WorldSliceEffect, handle, simulate,
    };

    fn temp_workspace(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hexcore-transition-store-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    #[test]
    fn append_reload_idempotent_dedup_and_no_stored_fingerprint() {
        let dir = temp_workspace("roundtrip");
        let store = FsJsonlTransitionStore::for_workspace(&dir);
        assert!(store.path().ends_with(DEFAULT_TRANSITIONS_REL_PATH));

        // Empty store scans cleanly before file exists.
        assert!(store.scan().expect("scan missing").is_empty());

        let mut live = WorldSliceState::new();
        let ev1 = ActionCompleted {
            pre: vec![
                String::from("aletheia:b"),
                String::from("aletheia:a"),
                String::from("aletheia:b"),
            ],
            class: String::from("cargo_verify"),
            trace: String::from("trc_001"),
            exited_ok: true,
            cost_turns: 1,
            observed_at: 1_797_547_988,
            delta: BeliefDelta {
                added: vec![String::from("aletheia:verified:check")],
                retired: Vec::new(),
            },
        };
        let ev2 = ActionCompleted {
            pre: vec![String::from("aletheia:a"), String::from("aletheia:b")],
            class: String::from("cargo_verify"),
            trace: String::from("trc_002"),
            exited_ok: false,
            cost_turns: 2,
            observed_at: 1_797_547_999,
            delta: BeliefDelta {
                added: Vec::new(),
                retired: vec![String::from("aletheia:verified:check")],
            },
        };

        let effects1 = handle(&mut live, ev1);
        let effects2 = handle(&mut live, ev2);
        let WorldSliceEffect::Persist(tr1) = &effects1[0];
        let WorldSliceEffect::Persist(tr2) = &effects2[0];

        // Append tr1 twice (simulating duplicate log entry) + tr2 once.
        store.append(tr1).expect("append tr1");
        store.append(tr1).expect("append duplicate tr1");
        store.append(tr2).expect("append tr2");

        // Verify zero `fingerprint` field on disk (I1/I2).
        let raw_file = fs::read_to_string(store.path()).expect("read jsonl");
        assert!(!raw_file.contains("fingerprint"));
        assert_eq!(raw_file.lines().count(), 3);

        // Scan returns 3 raw lines; replay deduplicates to 2 unique transitions via computed FNV-1a.
        let scanned = store.scan().expect("scan");
        assert_eq!(scanned.len(), 3);
        assert_eq!(scanned[0].fingerprint(), tr1.fingerprint());
        assert_eq!(scanned[1].fingerprint(), tr1.fingerprint());
        assert_eq!(scanned[2].fingerprint(), tr2.fingerprint());

        let reloaded = store.load_state().expect("load_state");
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.get(tr1.fingerprint()), Some(tr1));
        assert_eq!(reloaded.get(tr2.fingerprint()), Some(tr2));

        // Replaying again into the same state is a 0-insert idempotent no-op.
        let mut reloaded_again = reloaded.clone();
        assert_eq!(store.replay_into(&mut reloaded_again).expect("replay"), 0);
        assert_eq!(reloaded_again, reloaded);

        // Prediction over reloaded state matches live state identically.
        let pre = vec![String::from("aletheia:b"), String::from("aletheia:a")];
        let pred = simulate(&reloaded, &pre, "cargo_verify", 2, 4);
        assert_eq!(pred.confidence, Confidence::Strong);
        assert_eq!(pred.support, 2);
        assert_eq!(pred.ok, 1);
        assert_eq!(pred.justification.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_jsonl_line_reports_line_number() {
        let dir = temp_workspace("corrupt");
        let store = FsJsonlTransitionStore::for_workspace(&dir);
        fs::create_dir_all(store.path().parent().expect("parent")).expect("mkdir");
        fs::write(
            store.path(),
            "{\"pre\":[],\"class\":\"ok\",\"trace\":\"t\",\"exited_ok\":true,\"cost_turns\":1,\"observed_at\":1,\"delta\":{\"added\":[],\"retired\":[]}}\n{\"bad\":true}\n",
        )
        .expect("write");

        let err = store.scan().expect_err("must reject corrupt line 2");
        assert!(matches!(
            err,
            TransitionStoreError::CorruptRecord { line: 2, .. }
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
