#![forbid(unsafe_code)]

//! Cryptographic [`ExecutionReceipt`] and digest-bound [`OracleWarrantProof`] minting for `shell_exec`.

use hexcore_kernel::council::Sha256Hasher;
use hexcore_kernel::epistemic::{
    EpistemicError, OracleReceiptDigest, OracleWarrantProof, is_signal_termination,
    mint_oracle_warrant,
};

/// Cryptographic execution receipt emitted by `shell_exec` and `cargo_verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub cmd: String,
    pub exit_code: i32,
    pub stdout_sha256: String,
    pub duration_ms: u64,
    pub trace_id: u64,
    pub confined: bool,
    pub writable: bool,
    pub cwd_rel: String,
}

impl ExecutionReceipt {
    #[must_use]
    pub fn warranted_fact_object(&self) -> String {
        format!(
            "cmd={} exit_code={} stdout_sha256={} duration_ms={} trace_id={} confined={}",
            self.cmd,
            self.exit_code,
            self.stdout_sha256,
            self.duration_ms,
            self.trace_id,
            self.confined
        )
    }

    #[must_use]
    pub fn command_spec_digest(&self) -> [u8; 32] {
        if self.cmd.trim().is_empty() {
            return [0u8; 32];
        }
        let mut hasher = Sha256Hasher::new();
        hasher.update(b"hexcore.exec_spec.v1\0");
        hasher.update(self.cmd.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.cwd_rel.as_bytes());
        hasher.finalize()
    }

    #[must_use]
    pub fn decode_stdout_sha256(&self) -> Option<[u8; 32]> {
        let bytes = self.stdout_sha256.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        let mut non_zero = false;
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[idx * 2])?;
            let lo = hex_nibble(bytes[idx * 2 + 1])?;
            let val = (hi << 4) | lo;
            if val != 0 {
                non_zero = true;
            }
            *slot = val;
        }
        non_zero.then_some(out)
    }

    pub fn oracle_receipt_digest(&self) -> Result<OracleReceiptDigest, EpistemicError> {
        let stdout_sha256 = self
            .decode_stdout_sha256()
            .ok_or(EpistemicError::UnboundReceiptDigest)?;
        let digest = OracleReceiptDigest::new(stdout_sha256, self.command_spec_digest());
        if digest.is_bound() {
            Ok(digest)
        } else {
            Err(EpistemicError::UnboundReceiptDigest)
        }
    }

    pub fn mint_oracle_warrant(
        &self,
        negative_exit_code: i32,
    ) -> Result<OracleWarrantProof, EpistemicError> {
        if !self.confined {
            return Err(EpistemicError::UnconfinedOracle);
        }
        if is_signal_termination(self.exit_code) {
            return Err(EpistemicError::SignalTerminated(self.exit_code));
        }
        if self.exit_code != 0 {
            return Err(EpistemicError::PositiveCheckFailed(self.exit_code));
        }
        if negative_exit_code == 0 {
            return Err(EpistemicError::VacuousFalsifiabilityCheck);
        }
        if is_signal_termination(negative_exit_code) {
            return Err(EpistemicError::SignalTerminated(negative_exit_code));
        }
        let digest = self.oracle_receipt_digest()?;
        mint_oracle_warrant(self.exit_code, negative_exit_code, self.confined, digest)
    }
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
