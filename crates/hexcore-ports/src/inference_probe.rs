#![forbid(unsafe_code)]

//! Pure `#![no_std]` contract seam for probing unverified inference endpoints and edge capabilities.
//!
//! Time complexity: `O(1)` type representation (`O(|keys|)` for observed schema key lists).
//! Space complexity: `O(|keys| + |detail|)`.
//! Driving complexity lower: `Omega(|observed_keys|)` to retain distinct discovered schema keys.

use alloc::{string::String, vec::Vec};

use crate::model::ModelPortError;

/// Explicit `UNVERIFIED_CONTRACT` probe identifiers awaiting live endpoint confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnverifiedContractId {
    /// `POST <base_url>/responses` compatibility and schema shape (`FW-RESPONSES-01`).
    FwResponses01,
    /// `GET <base_url>/models/<id>` deployment/runtime metadata shape (`FW-DEPLOYMENT-02`).
    FwDeployment02,
    /// `Alt-Svc: h3` advertisement and `Content-Encoding: gzip` POST acceptance (`UC-FW-05`).
    UcFw05,
}

/// Observed HTTP/3 `Alt-Svc` edge advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltSvcCapability {
    AdvertisedH3(String),
    NotAdvertised,
}

/// Observed server disposition when sent a `Content-Encoding: gzip` request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzipAcceptDisposition {
    Accepted,
    RejectedUnsupportedMediaType,
    OtherStatus(u16),
}

/// Audited result of a single bounded read-only contract probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFinding {
    pub contract_id: UnverifiedContractId,
    pub status: u16,
    pub verified: bool,
    pub alt_svc: AltSvcCapability,
    pub gzip: Option<GzipAcceptDisposition>,
    pub observed_keys: Vec<String>,
    pub detail: String,
}

/// Driven port probing unverified inference/edge contracts without leaking vendor wire schemas.
pub trait InferenceProbePort {
    /// Executes one bounded, read-only probe for `id`.
    fn probe_contract(&mut self, id: UnverifiedContractId) -> Result<ProbeFinding, ModelPortError>;
}
