//! Pure `#![no_std]` physical custody boundaries and hardware placement overlays.

/// Orthogonal hardware placement overlay decoupled from physical egress custody.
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

/// Physical data-custody and network-egress boundary enforced by the substrate (`O(1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CustodyMode {
    /// Strict zero-egress local custody: dispatches exclusively to local endpoints.
    LocalOnly,
    /// Remote or hybrid egress permitted alongside local retrieval and sandboxing.
    #[default]
    EgressPermitted,
}

impl CustodyMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local-only",
            Self::EgressPermitted => "egress-permitted",
        }
    }

    #[must_use]
    pub const fn allows_egress(self) -> bool {
        matches!(self, Self::EgressPermitted)
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local-only" | "local_only" | "local" => Some(Self::LocalOnly),
            "egress-permitted" | "egress_permitted" | "egress" => Some(Self::EgressPermitted),
            _ => None,
        }
    }
}

/// Returns `true` when `(custody, topology)` satisfies physical egress boundaries (`O(1)`).
#[must_use]
pub const fn is_topology_compatible(custody: CustodyMode, topology: ComputeTopology) -> bool {
    !matches!(
        (custody, topology),
        (CustodyMode::LocalOnly, ComputeTopology::CloudOnly)
    )
}
