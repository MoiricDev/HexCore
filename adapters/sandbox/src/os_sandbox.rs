//! Safe [`LinuxOsSandbox`] port wrapper and dedicated Unix process-group isolation helper.

use std::path::PathBuf;
use std::process::Command;

use hexcore_kernel::lease::ActiveLeaseProof;
use hexcore_ports::containment::{
    ConfinedCommand, ConfinedOutput, ConfinedShellSpec, ConfinementAttestation, OsSandboxPort,
    RuntimeGatedProof, SandboxConfinedProof, SandboxError,
};

use crate::{DEFAULT_MAX_OUTPUT_BYTES, imp};

/// Places `cmd` in a dedicated leader process group (`setpgid(0, 0)`) on Unix hosts so
/// [`crate::reap_process_tree`] can atomically signal `-pgid` along with any descendant tree (`O(1)`).
pub fn configure_isolated_process_group(cmd: &mut Command) -> &mut Command {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    cmd
}

/// Concrete [`OsSandboxPort`] backend backed by `bubblewrap` (`--unshare-all --seccomp`), Landlock, and pipes.
#[derive(Debug, Clone)]
pub struct LinuxOsSandbox {
    bwrap_path: PathBuf,
    max_output_bytes: usize,
}

impl LinuxOsSandbox {
    /// Creates a sandbox backend with explicit `bwrap` binary path and per-stream pipe cap.
    #[must_use]
    pub fn with_bwrap_path(bwrap_path: impl Into<PathBuf>, max_output_bytes: usize) -> Self {
        Self {
            bwrap_path: bwrap_path.into(),
            max_output_bytes: max_output_bytes.max(1),
        }
    }
}

impl Default for LinuxOsSandbox {
    fn default() -> Self {
        Self::with_bwrap_path(imp::resolve_default_bwrap(), DEFAULT_MAX_OUTPUT_BYTES)
    }
}

impl OsSandboxPort for LinuxOsSandbox {
    fn verify_confinement(&self) -> Result<ConfinementAttestation, SandboxError> {
        imp::verify_bwrap_and_kernel(&self.bwrap_path)
    }

    fn spawn_confined(
        &mut self,
        cmd: ConfinedCommand,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
        _confined: &SandboxConfinedProof,
    ) -> Result<ConfinedOutput, SandboxError> {
        imp::spawn_bwrap_confined(&self.bwrap_path, self.max_output_bytes, &cmd)
    }

    fn spawn_confined_shell(
        &mut self,
        spec: ConfinedShellSpec,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
        _confined: &SandboxConfinedProof,
    ) -> Result<ConfinedOutput, SandboxError> {
        imp::spawn_bwrap_shell_confined(&self.bwrap_path, self.max_output_bytes, &spec)
    }
}
