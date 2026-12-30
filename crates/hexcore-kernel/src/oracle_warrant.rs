//! Unforgeable digest-bound [`OracleWarrantProof`] and Contract C [`ExecutionEvidence`].

use crate::epistemic::EpistemicError;

/// Returns `true` when `exit_code` represents POSIX signal termination (`exit_code >= 128`)
/// or negative raw signal / wait failure (`exit_code < 0`) (`O(1)`).
#[must_use]
pub const fn is_signal_termination(exit_code: i32) -> bool {
    exit_code < 0 || exit_code >= 128
}

const fn is_zero_digest(digest: &[u8; 32]) -> bool {
    let mut i = 0usize;
    while i < 32 {
        if digest[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Cryptographic attestation inputs binding an [`OracleWarrantProof`] to a concrete
/// oracle execution (`stdout_sha256` + `command_spec_digest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OracleReceiptDigest {
    pub stdout_sha256: [u8; 32],
    pub command_spec_digest: [u8; 32],
}

impl OracleReceiptDigest {
    #[must_use]
    pub const fn new(stdout_sha256: [u8; 32], command_spec_digest: [u8; 32]) -> Self {
        Self {
            stdout_sha256,
            command_spec_digest,
        }
    }

    #[must_use]
    pub const fn zero() -> Self {
        Self {
            stdout_sha256: [0u8; 32],
            command_spec_digest: [0u8; 32],
        }
    }

    #[must_use]
    pub fn from_command_spec(stdout_sha256: [u8; 32], command_spec: &str) -> Self {
        let command_spec_digest = if command_spec.trim().is_empty() {
            [0u8; 32]
        } else {
            crate::council::sha256_digest(command_spec.as_bytes())
        };
        Self {
            stdout_sha256,
            command_spec_digest,
        }
    }

    #[must_use]
    pub const fn is_bound(&self) -> bool {
        !is_zero_digest(&self.stdout_sha256) && !is_zero_digest(&self.command_spec_digest)
    }
}

/// Domain-separated FIPS 180-4 SHA-256 digest binding `stdout_sha256` and `command_spec_digest` (`O(1)`).
#[must_use]
pub fn compute_oracle_warrant_digest(receipt: OracleReceiptDigest) -> [u8; 32] {
    let mut hasher = crate::council::Sha256Hasher::new();
    hasher.update(b"hexcore.oracle_warrant.v1\0");
    hasher.update(&receipt.stdout_sha256);
    hasher.update(&receipt.command_spec_digest);
    hasher.finalize()
}

/// Unforgeable digest-bound proof token required to promote a claim or obligation to `Verified`.
#[derive(Debug, PartialEq, Eq)]
pub struct OracleWarrantProof {
    stdout_sha256: [u8; 32],
    command_spec_digest: [u8; 32],
    attested_digest: [u8; 32],
    _private: (),
}

impl OracleWarrantProof {
    #[must_use]
    pub const fn stdout_sha256(&self) -> [u8; 32] {
        self.stdout_sha256
    }

    #[must_use]
    pub const fn command_spec_digest(&self) -> [u8; 32] {
        self.command_spec_digest
    }

    #[must_use]
    pub const fn attested_digest(&self) -> [u8; 32] {
        self.attested_digest
    }

    #[must_use]
    pub const fn receipt_digest(&self) -> OracleReceiptDigest {
        OracleReceiptDigest {
            stdout_sha256: self.stdout_sha256,
            command_spec_digest: self.command_spec_digest,
        }
    }
}

/// Mints [`OracleWarrantProof`] iff an oracle passes confined (`exit_code == 0`), its negative
/// probe exits non-zero non-signal (`1..=127`), and `receipt` is cryptographically bound (`O(1)`).
pub fn mint_oracle_warrant(
    exit_code: i32,
    negative_exit_code: i32,
    sandbox_confined: bool,
    receipt: OracleReceiptDigest,
) -> Result<OracleWarrantProof, EpistemicError> {
    if !sandbox_confined {
        return Err(EpistemicError::UnconfinedOracle);
    }
    if is_signal_termination(exit_code) {
        return Err(EpistemicError::SignalTerminated(exit_code));
    }
    if exit_code != 0 {
        return Err(EpistemicError::PositiveCheckFailed(exit_code));
    }
    if negative_exit_code == 0 {
        return Err(EpistemicError::VacuousFalsifiabilityCheck);
    }
    if is_signal_termination(negative_exit_code) {
        return Err(EpistemicError::SignalTerminated(negative_exit_code));
    }
    if !receipt.is_bound() {
        return Err(EpistemicError::UnboundReceiptDigest);
    }
    let attested_digest = compute_oracle_warrant_digest(receipt);
    Ok(OracleWarrantProof {
        stdout_sha256: receipt.stdout_sha256,
        command_spec_digest: receipt.command_spec_digest,
        attested_digest,
        _private: (),
    })
}

/// Contract C oracle execution evidence required to persist `EpistemicStatus::Verified` records.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionEvidence {
    pub warrant: OracleWarrantProof,
    pub receipt: OracleReceiptDigest,
    pub exit_code: i32,
    pub negative_exit_code: i32,
}

impl ExecutionEvidence {
    pub fn mint(
        exit_code: i32,
        negative_exit_code: i32,
        sandbox_confined: bool,
        receipt: OracleReceiptDigest,
    ) -> Result<Self, EpistemicError> {
        let warrant =
            mint_oracle_warrant(exit_code, negative_exit_code, sandbox_confined, receipt)?;
        Ok(Self {
            warrant,
            receipt,
            exit_code,
            negative_exit_code,
        })
    }

    pub fn validate(&self) -> Result<[u8; 32], EpistemicError> {
        if is_signal_termination(self.exit_code) {
            return Err(EpistemicError::SignalTerminated(self.exit_code));
        }
        if self.exit_code != 0 {
            return Err(EpistemicError::PositiveCheckFailed(self.exit_code));
        }
        if self.negative_exit_code == 0 {
            return Err(EpistemicError::VacuousFalsifiabilityCheck);
        }
        if is_signal_termination(self.negative_exit_code) {
            return Err(EpistemicError::SignalTerminated(self.negative_exit_code));
        }
        if !self.receipt.is_bound() || self.warrant.receipt_digest() != self.receipt {
            return Err(EpistemicError::UnboundReceiptDigest);
        }
        Ok(self.warrant.attested_digest())
    }
}
