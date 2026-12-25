//! Pure `#![no_std]` composite routing profiles and hardware placement overlays.

use crate::lineage::SystemProfileId;

/// Orthogonal hardware placement overlay decoupled from [`SystemProfileId`] routing policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComputeTopology {
    /// Single 6 GiB GPU hosting all local models sequentially (~3.78 GiB allocated).
    #[default]
    SingleNode6G,
    /// Split 6 GiB (`fedora-blade`) + 4 GiB (`g15-01`) over WireGuard `wg0`.
    SplitLoom6G4G,
    /// No local GPU inference; remote cloud models only.
    CloudOnly,
}

impl ComputeTopology {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleNode6G => "single_node_6g",
            Self::SplitLoom6G4G => "split_loom_6g_4g",
            Self::CloudOnly => "cloud_only",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "single_node_6g" | "single" => Some(Self::SingleNode6G),
            "split_loom_6g_4g" | "split" => Some(Self::SplitLoom6G4G),
            "cloud_only" | "cloud" => Some(Self::CloudOnly),
            _ => None,
        }
    }
}

/// Static capability descriptor binding a routing profile to its egress and gating contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositeProfileSpec {
    pub profile: SystemProfileId,
    pub allows_cloud_egress: bool,
    pub uses_typed_decision_gate: bool,
    pub uses_local_retrieval_funnel: bool,
    pub uses_architect_escalation: bool,
}

/// Resolves the canonical capability specification for `profile` (`O(1)`).
#[must_use]
pub const fn profile_spec(profile: SystemProfileId) -> CompositeProfileSpec {
    match profile {
        SystemProfileId::Sovereign => CompositeProfileSpec {
            profile,
            allows_cloud_egress: false,
            uses_typed_decision_gate: false,
            uses_local_retrieval_funnel: true,
            uses_architect_escalation: false,
        },
        SystemProfileId::Runner => CompositeProfileSpec {
            profile,
            allows_cloud_egress: true,
            uses_typed_decision_gate: false,
            uses_local_retrieval_funnel: true,
            uses_architect_escalation: false,
        },
        SystemProfileId::Tandem => CompositeProfileSpec {
            profile,
            allows_cloud_egress: true,
            uses_typed_decision_gate: true,
            uses_local_retrieval_funnel: true,
            uses_architect_escalation: true,
        },
        SystemProfileId::Arbiter => CompositeProfileSpec {
            profile,
            allows_cloud_egress: true,
            uses_typed_decision_gate: true,
            uses_local_retrieval_funnel: true,
            uses_architect_escalation: true,
        },
    }
}

/// Returns `true` when `(profile, topology)` can execute without violating egress boundaries (`O(1)`).
#[must_use]
pub const fn is_topology_compatible(profile: SystemProfileId, topology: ComputeTopology) -> bool {
    !matches!(
        (profile, topology),
        (SystemProfileId::Sovereign, ComputeTopology::CloudOnly)
    )
}
