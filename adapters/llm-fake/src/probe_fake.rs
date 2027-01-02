//! Deterministic offline fake implementing [`InferenceProbePort`].
//!
//! Time complexity: `O(log K)` lookup over the bounded `K <= 3` scripted contract table.
//! Space complexity: `O(K)` storing at most one scripted [`ProbeFinding`] per contract ID.
//! Driving Complexity Lower: indexing a fixed 3-slot array `[Option<ProbeFinding>; 3]` eliminates
//! tree node allocations if scripted contract lookup ever enters a hot loop.

use std::collections::BTreeMap;

use hexcore_ports::inference_probe::{InferenceProbePort, ProbeFinding, UnverifiedContractId};
use hexcore_ports::model::ModelPortError;

/// Scripted offline fake returning deterministic [`ProbeFinding`] results with zero network I/O.
#[derive(Debug, Default, Clone)]
pub struct FakeInferenceProbeAdapter {
    findings: BTreeMap<u8, ProbeFinding>,
}

impl FakeInferenceProbeAdapter {
    /// Creates an empty fake probe adapter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a scripted finding for `id`.
    pub fn insert(&mut self, id: UnverifiedContractId, finding: ProbeFinding) {
        self.findings.insert(contract_key(id), finding);
    }
}

const fn contract_key(id: UnverifiedContractId) -> u8 {
    match id {
        UnverifiedContractId::FwResponses01 => 1,
        UnverifiedContractId::FwDeployment02 => 2,
        UnverifiedContractId::UcFw05 => 3,
    }
}

pub(crate) fn fill_deterministic_embeddings(inputs: &[&str], dims: usize, out_slab: &mut [f32]) {
    for (row, text) in inputs.iter().enumerate() {
        let base = row.saturating_mul(dims);
        if base.saturating_add(dims) > out_slab.len() {
            break;
        }
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in text.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for col in 0..dims {
            h ^= h >> 12;
            h ^= h << 25;
            h ^= h >> 27;
            let mixed = h.wrapping_mul(0x2545_f491_4f6c_dd1d);
            let unit = ((mixed & 0xFFFF) as f32) / 32_768.0 - 1.0;
            out_slab[base + col] = unit;
        }
    }
}

impl InferenceProbePort for FakeInferenceProbeAdapter {
    fn probe_contract(&mut self, id: UnverifiedContractId) -> Result<ProbeFinding, ModelPortError> {
        self.findings
            .get(&contract_key(id))
            .cloned()
            .ok_or(ModelPortError::UnsupportedCapability(
                "unscripted_probe_contract",
            ))
    }
}
