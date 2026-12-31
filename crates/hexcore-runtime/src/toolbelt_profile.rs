//! Session-lifetime optional Zone-1 capability mounts (`ToolbeltProfile`).

use std::collections::BTreeSet;

use hexcore_ports::model::ToolSpec;

use crate::cloud_tools::cloud_tool_specs;
use crate::github_tools::github_tool_specs;
use crate::probes::profile_probe_tool_spec;
use crate::visual_tool::emit_visual_tool_spec;
use crate::workspace_tools::{plane_tool_specs, workspace_tool_specs};

/// Session-lifetime optional capability mounts for Zone-1 tool declarations (`HX-SPEC-09`).
///
/// Mounted once at [`crate::PersistentSession::open`] so Zone-1 tool schemas remain
/// byte-immutable across mid-session `/mode` transitions (preserving KV prefix caches).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ToolbeltProfile {
    pub disable_core_tools: bool,
    pub enable_forge: bool,
    pub enable_cloud: bool,
    pub enable_planes: bool,
    pub enable_profiling: bool,
    pub enable_visual: bool,
    pub enable_realms: bool,
    pub enable_ops: bool,
}

impl ToolbeltProfile {
    /// Zero-tool profile omitting all core and optional tools for pure completion calls.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            disable_core_tools: true,
            enable_forge: false,
            enable_cloud: false,
            enable_planes: false,
            enable_profiling: false,
            enable_visual: false,
            enable_realms: false,
            enable_ops: false,
        }
    }

    /// Coding pack: 13 canonical core tools plus `emit_visual` and `realms_query` (15 tools).
    #[must_use]
    pub const fn coding() -> Self {
        Self {
            disable_core_tools: false,
            enable_forge: false,
            enable_cloud: false,
            enable_planes: false,
            enable_profiling: false,
            enable_visual: true,
            enable_realms: true,
            enable_ops: false,
        }
    }

    /// Ops pack: core tools plus planes, cloud, allowlisted systemd/journald, and visual (24 tools).
    #[must_use]
    pub const fn ops() -> Self {
        Self {
            disable_core_tools: false,
            enable_forge: false,
            enable_cloud: true,
            enable_planes: true,
            enable_profiling: false,
            enable_visual: true,
            enable_realms: true,
            enable_ops: true,
        }
    }

    /// Full 30-tool single-brain capability profile, governed at Tier 0 by `EditPosture`.
    #[must_use]
    pub const fn full() -> Self {
        Self {
            disable_core_tools: false,
            enable_forge: true,
            enable_cloud: true,
            enable_planes: true,
            enable_profiling: true,
            enable_visual: true,
            enable_realms: true,
            enable_ops: true,
        }
    }
}

/// Builds the session-lifetime Zone-1 tool specification vector from the 13 canonical defaults
/// plus any explicitly opted-in capability packs in [`ToolbeltProfile`] (`O(T_tools)`).
#[must_use]
pub fn workspace_tool_specs_with_profile(
    allow_write: bool,
    profile: ToolbeltProfile,
) -> Vec<ToolSpec> {
    if profile.disable_core_tools {
        return Vec::new();
    }
    let mut specs = workspace_tool_specs(allow_write);
    if profile.enable_forge {
        specs.extend(github_tool_specs());
    }
    if profile.enable_cloud {
        specs.extend(cloud_tool_specs());
    }
    if profile.enable_planes {
        specs.extend(plane_tool_specs());
    } else if profile.enable_realms {
        specs.push(crate::ops_tools::realms_query_tool_spec());
    }
    if profile.enable_ops {
        specs.extend(crate::ops_tools::ops_tool_specs());
    }
    if profile.enable_profiling {
        specs.push(profile_probe_tool_spec());
    }
    if profile.enable_visual {
        specs.push(emit_visual_tool_spec());
    }
    let mut seen = BTreeSet::new();
    specs.retain(|t| seen.insert(t.name.clone()));
    specs
}
