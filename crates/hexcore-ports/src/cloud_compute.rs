//! Driven port for cloud Spot compute admission, budgeting, and lease auditing.
//!
//! Compiles strictly `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]` and
//! depends solely on `hexcore-kernel`.
//!
//! Time complexity: `O(1)` for `AdmittedLease::from_verified` and `ComputeProfile::worst_case_uusd`.
//! Space complexity: `O(1)` per receipt.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use hexcore_kernel::cloud_policy::{BudgetSnapshot, OffloadDecision};

/// Authoritative cloud compute machine profile reported by the offload ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputeProfile {
    pub machine_type: String,
    pub vcpus: u32,
    pub ram_gib: u32,
    pub rate_uusd_per_sec: u64,
    pub default_mins: u32,
    pub max_mins: u32,
}

impl ComputeProfile {
    /// Computes worst-case micro-USD cost for `mins` wall-clock minutes (`O(1)`).
    #[must_use]
    pub const fn worst_case_uusd(&self, mins: u32) -> u64 {
        (mins as u64)
            .saturating_mul(60)
            .saturating_mul(self.rate_uusd_per_sec)
    }
}

/// Declarative specification of a candidate cloud offload job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudJobSpec {
    pub job_id: String,
    pub profile: String,
    pub mins: u32,
    pub drv_path: Option<String>,
}

/// Summary of active and suspect unreaped leases in the local offload ledger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseAudit {
    pub active_leases: u32,
    pub suspect_unreaped_count: u32,
    pub details: Vec<String>,
}

/// Opaque admission receipt minted only after [`OffloadDecision::Allow`] is verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedLease {
    lease_id: String,
    job_id: String,
    profile: String,
    worst_case_uusd: u64,
}

impl AdmittedLease {
    /// Mints an [`AdmittedLease`] receipt only when `decision` is [`OffloadDecision::Allow`] (`O(1)`).
    pub fn from_verified(
        lease_id: String,
        job_id: String,
        profile: String,
        worst_case_uusd: u64,
        decision: OffloadDecision,
    ) -> Result<Self, CloudComputeError> {
        if decision != OffloadDecision::Allow {
            return Err(CloudComputeError::AdmissionRejected(decision));
        }
        if lease_id.trim().is_empty() {
            return Err(CloudComputeError::InvalidSpec(String::from(
                "verified lease_id must be non-empty",
            )));
        }
        Ok(Self {
            lease_id,
            job_id,
            profile,
            worst_case_uusd,
        })
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    #[must_use]
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    #[must_use]
    pub const fn worst_case_uusd(&self) -> u64 {
        self.worst_case_uusd
    }
}

/// Typed failure modes for [`CloudComputePort`] implementations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudComputeError {
    Io(String),
    Parse(String),
    InvalidSpec(String),
    UnknownProfile(String),
    AdmissionRejected(OffloadDecision),
    CommandFailed { code: Option<i32>, stderr: String },
}

impl fmt::Display for CloudComputeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "cloud-compute I/O error: {msg}"),
            Self::Parse(msg) => write!(f, "cloud-compute parse error: {msg}"),
            Self::InvalidSpec(msg) => write!(f, "invalid cloud job spec: {msg}"),
            Self::UnknownProfile(name) => write!(f, "unknown compute profile: {name}"),
            Self::AdmissionRejected(dec) => {
                write!(f, "cloud offload admission rejected: {}", dec.as_str())
            }
            Self::CommandFailed { code, stderr } => {
                write!(f, "cloud-compute command failed (exit={code:?}): {stderr}")
            }
        }
    }
}

impl core::error::Error for CloudComputeError {}

/// Driven port for querying compute profiles, budget state, lease hygiene, and admission.
pub trait CloudComputePort: Send + Sync {
    fn profiles(&self) -> Result<Vec<ComputeProfile>, CloudComputeError>;
    fn budget_snapshot(&self) -> Result<BudgetSnapshot, CloudComputeError>;
    fn audit_leases(&self) -> Result<LeaseAudit, CloudComputeError>;
    fn plan_and_admit(&self, spec: &CloudJobSpec) -> Result<AdmittedLease, CloudComputeError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::cloud_policy::{DenyReason, EscalationReason};

    #[test]
    fn admitted_lease_rejects_non_allow_verdict() {
        let err = AdmittedLease::from_verified(
            String::from("lease-1"),
            String::from("job-1"),
            String::from("c3d-standard-16-lssd"),
            403_200,
            OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded),
        )
        .unwrap_err();
        assert_eq!(
            err,
            CloudComputeError::AdmissionRejected(OffloadDecision::EscalateToHuman(
                EscalationReason::DailyCapExceeded
            ))
        );

        let deny = AdmittedLease::from_verified(
            String::from("lease-2"),
            String::from("job-2"),
            String::from("c3d-standard-16-lssd"),
            403_200,
            OffloadDecision::Deny(DenyReason::UnreapedOrphans { count: 1 }),
        )
        .unwrap_err();
        assert_eq!(
            deny,
            CloudComputeError::AdmissionRejected(OffloadDecision::Deny(
                DenyReason::UnreapedOrphans { count: 1 }
            ))
        );
    }

    #[test]
    fn admitted_lease_mints_on_allow() {
        let lease = AdmittedLease::from_verified(
            String::from("lease-ok"),
            String::from("job-ok"),
            String::from("c3d-standard-16-lssd"),
            403_200,
            OffloadDecision::Allow,
        )
        .expect("allow verdict should mint AdmittedLease");
        assert_eq!(lease.lease_id(), "lease-ok");
        assert_eq!(lease.job_id(), "job-ok");
        assert_eq!(lease.profile(), "c3d-standard-16-lssd");
        assert_eq!(lease.worst_case_uusd(), 403_200);
    }
}
