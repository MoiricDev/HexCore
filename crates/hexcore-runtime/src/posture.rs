//! Session-scoped [`EditPosture`], [`EngineeringPhase`], and `allow_net` capability guards (`HX-SPEC-07`).

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use hexcore_ports::containment::EditPosture;

use crate::knowledge_tools::process_allow_net;

/// Process-wide fallback [`EditPosture`] (defaults to [`EditPosture::AskEdits`]).
static PROCESS_EDIT_POSTURE: AtomicU8 = AtomicU8::new(EditPosture::AskEdits.to_u8());

type ScopedPostureTuple = (Arc<AtomicU8>, Arc<AtomicU8>, Arc<AtomicBool>);

std::thread_local! {
    static SCOPED_SESSION_POSTURE: RefCell<Option<ScopedPostureTuple>> =
        const { RefCell::new(None) };
}

/// RAII guard binding thread-local [`EditPosture`], [`EngineeringPhase`], and `session_net_approved`
/// handles during [`crate::PersistentSession`] turn execution (`HX-SPEC-07`).
pub(crate) struct ScopedSessionPostureGuard {
    prev: Option<ScopedPostureTuple>,
}

impl ScopedSessionPostureGuard {
    pub(crate) fn enter(
        posture: Arc<AtomicU8>,
        phase: Arc<AtomicU8>,
        allow_net: Arc<AtomicBool>,
    ) -> Self {
        let prev = SCOPED_SESSION_POSTURE
            .with(|slot| slot.borrow_mut().replace((posture, phase, allow_net)));
        Self { prev }
    }
}

impl Drop for ScopedSessionPostureGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        SCOPED_SESSION_POSTURE.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

/// Sets the process-wide fallback [`EditPosture`] (`O(1)`).
pub fn set_process_edit_posture(posture: EditPosture) {
    PROCESS_EDIT_POSTURE.store(posture.to_u8(), Ordering::Release);
}

/// Reads the active session's [`EditPosture`] if scoped, falling back to the process default (`O(1)`).
#[must_use]
pub fn process_edit_posture() -> EditPosture {
    if let Some(code) = SCOPED_SESSION_POSTURE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|(p, _, _)| p.load(Ordering::Acquire))
    }) {
        return EditPosture::from_u8(code);
    }
    EditPosture::from_u8(PROCESS_EDIT_POSTURE.load(Ordering::Acquire))
}

/// Two-phase Engineer Mode filesystem capability lock enforcing Frozen-Proof Spec -> Impl separation (`O(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineeringPhase {
    #[default]
    Open,
    SpecLock,
    Synthesize,
}

impl EngineeringPhase {
    /// Parses `open`, `spec-lock`, or `synthesize` (`O(|raw|)`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "spec-lock" | "speclock" | "spec" => Ok(Self::SpecLock),
            "synthesize" | "impl" | "implementation" => Ok(Self::Synthesize),
            other => Err(format!(
                "invalid engineering phase `{other}`; expected `open`, `spec-lock`, or `synthesize`"
            )),
        }
    }

    /// Canonical lowercase identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::SpecLock => "spec-lock",
            Self::Synthesize => "synthesize",
        }
    }

    /// Compact `u8` encoding for lock-free atomic storage (`O(1)`).
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::SpecLock => 1,
            Self::Synthesize => 2,
        }
    }

    /// Decodes a `u8` into [`EngineeringPhase`], defaulting to [`Self::Open`] (`O(1)`).
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::SpecLock,
            2 => Self::Synthesize,
            _ => Self::Open,
        }
    }
}

/// Process-wide [`EngineeringPhase`] (defaults to [`EngineeringPhase::Open`]).
static PROCESS_ENGINEERING_PHASE: AtomicU8 = AtomicU8::new(EngineeringPhase::Open.to_u8());

/// Sets the process-wide [`EngineeringPhase`] (`O(1)`).
pub fn set_process_engineering_phase(phase: EngineeringPhase) {
    PROCESS_ENGINEERING_PHASE.store(phase.to_u8(), Ordering::Release);
}

/// Reads the active session's `session_net_approved` handle if scoped, falling back to [`process_allow_net`] (`O(1)`).
#[must_use]
pub fn scoped_or_process_allow_net() -> bool {
    if let Some(allowed) = SCOPED_SESSION_POSTURE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|(_, _, net)| net.load(Ordering::Acquire))
    }) {
        return allowed || process_allow_net();
    }
    process_allow_net()
}

/// Reads the active session's [`EngineeringPhase`] if scoped, falling back to the process default (`O(1)`).
#[must_use]
pub fn process_engineering_phase() -> EngineeringPhase {
    if let Some(code) = SCOPED_SESSION_POSTURE.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|(_, ph, _)| ph.load(Ordering::Acquire))
    }) {
        return EngineeringPhase::from_u8(code);
    }
    EngineeringPhase::from_u8(PROCESS_ENGINEERING_PHASE.load(Ordering::Acquire))
}

/// Returns `true` when `rel_path` belongs to a verification spec, formal proof, or test oracle (`O(|rel_path|)`).
#[must_use]
pub fn is_verification_spec_path(rel_path: &str) -> bool {
    let clean = rel_path.trim().trim_start_matches("./");
    clean.starts_with("tests/")
        || clean.contains("/tests/")
        || clean.starts_with("formal/verus/")
        || clean.contains("/formal/verus/")
        || clean.ends_with("_oracle.rs")
        || clean.ends_with("_verus.rs")
}
