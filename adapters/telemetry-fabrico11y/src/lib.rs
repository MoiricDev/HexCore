#![forbid(unsafe_code)]

//! FabricO11y telemetry adapter (`TelemetryPort`) with an in-memory offline sink
//! and a direct `UnixStream` binary-framed [`DirectSpindleSink`] (`4`-byte BE `u32`
//! length prefix + `StoredObservation` v2 JSON `<= 65,536 B`, zero child spawns).
//!
//! Time complexity: `O(1)` caller enqueue via `SyncSender::try_send`.
//! Space complexity: `O(C * B_max)` bounded by channel capacity `C = 1,024`.

pub mod encode;
pub mod facets;
pub mod spindle;
pub mod spsc_ring;
pub mod transport;

use std::env;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub use hexcore_ports::json::push_json_escaped;
use hexcore_ports::telemetry::{
    CustodyReceipt, SessionObservation, TelemetryPort, TelemetrySinkError, ToolObservation,
    TurnObservation,
};

pub use encode::{
    MAX_JSON_LOG_FIELDS, MAX_JSON_LOG_KEY_BYTES, encode_stored_observation_v2,
    encode_turn_log_with_stage_timings_json,
};
pub use facets::{InferenceTurnFacets, encode_fabric_facets_v1, sanitize_facets_model_slug};
pub use hexcore_kernel::telemetry::{HEXCORE_FAST_PATH_BUDGET_US, HexCoreStageTimingsUs};
pub use spindle::{DEFAULT_PIPELINE_CAPACITY, DirectSpindleSink};
pub use spsc_ring::{CacheAlignedAtomicU64, SpscTelemetryFact, SpscTelemetryRing};
pub use transport::{
    MAX_SPINDLE_FRAME_BYTES, MAX_SPINDLE_REPLY_BYTES, SpindleFrameTransport,
    validate_spindle_socket_path,
};

/// Backwards-compatible alias for [`DirectSpindleSink`] (`0` `fabric-adapter` child spawns).
pub type FabricSpindlePipeline = DirectSpindleSink;

/// Resolves the Spindle Unix socket path without hardcoded host paths (`O(D)`).
#[must_use]
pub fn resolve_spindle_socket(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(s) = explicit
        && !s.trim().is_empty()
    {
        return Some(PathBuf::from(s.trim()));
    }
    if let Ok(s) = env::var("SPINDLE_SOCKET")
        && !s.trim().is_empty()
    {
        let p = PathBuf::from(s.trim());
        if validate_spindle_socket_path(&p).is_ok() {
            return Some(p);
        }
    }
    if let Ok(runtime) = env::var("XDG_RUNTIME_DIR")
        && !runtime.trim().is_empty()
    {
        let candidate = PathBuf::from(runtime).join("spindle").join("spindle.sock");
        if candidate.exists() && validate_spindle_socket_path(&candidate).is_ok() {
            return Some(candidate);
        }
    }
    None
}

/// Deterministic offline [`TelemetryPort`] storing turn, tool, and session observations in memory.
#[derive(Debug, Default)]
pub struct InMemoryTelemetrySink {
    turns: Mutex<Vec<TurnObservation>>,
    tools: Mutex<Vec<ToolObservation>>,
    sessions: Mutex<Vec<SessionObservation>>,
    seq: AtomicU64,
}

impl InMemoryTelemetrySink {
    /// Creates an empty in-memory sink (`O(1)`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns cloned recorded turn observations (`O(N)`).
    #[must_use]
    pub fn turns(&self) -> Vec<TurnObservation> {
        self.turns.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns cloned recorded tool observations (`O(N)`).
    #[must_use]
    pub fn tools(&self) -> Vec<ToolObservation> {
        self.tools.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns cloned recorded session observations (`O(N)`).
    #[must_use]
    pub fn sessions(&self) -> Vec<SessionObservation> {
        self.sessions.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn next_receipt(&self) -> CustodyReceipt {
        let sequence_id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        CustodyReceipt {
            accepted: true,
            sequence_id,
            queue_wait_ns: 0,
            dropped_backpressure: false,
            error: None,
        }
    }
}

impl TelemetryPort for InMemoryTelemetrySink {
    /// Records one turn observation (`O(1)` amortized).
    fn record_turn(&self, obs: &TurnObservation) -> CustodyReceipt {
        if let Ok(mut g) = self.turns.lock() {
            g.push(obs.clone());
        }
        self.next_receipt()
    }

    /// Records one tool observation (`O(1)` amortized).
    fn record_tool(&self, obs: &ToolObservation) -> CustodyReceipt {
        if let Ok(mut g) = self.tools.lock() {
            g.push(obs.clone());
        }
        self.next_receipt()
    }

    /// Records one session observation (`O(1)` amortized).
    fn record_session(&self, obs: &SessionObservation) -> CustodyReceipt {
        if let Ok(mut g) = self.sessions.lock() {
            g.push(obs.clone());
        }
        self.next_receipt()
    }

    /// Returns total recorded observations (`O(1)`).
    fn flush(&self) -> Result<u64, TelemetrySinkError> {
        Ok(self.seq.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn rejects_ephemeral_spindle_socket_paths() {
        for bad in [
            "/tmp/spindle.sock",
            "/dev/shm/spindle.sock",
            "/run/shm/spindle.sock",
            "/var/../tmp/spindle.sock",
            "spindle.sock",
            "",
        ] {
            assert!(validate_spindle_socket_path(Path::new(bad)).is_err());
        }
        assert!(validate_spindle_socket_path(Path::new("/run/spindle/spindle.sock")).is_ok());
    }

    #[test]
    fn stored_observation_v2_envelope_enforces_size_and_sequence() {
        assert!(encode_stored_observation_v2("hexcore", "g1", 0, 1, "hexcore", "{}").is_err());
        let ok = encode_stored_observation_v2(
            "hexcore",
            "g1",
            1,
            42,
            "hexcore",
            r#"{"kind":"log","level":"info","message":"hi"}"#,
        )
        .expect("valid v2");
        assert!(!ok.ends_with('\n'));
        assert!(ok.contains("\"version\":2"));
        assert!(ok.contains("\"registry\":\"fabrico11y/2\""));
    }
}
