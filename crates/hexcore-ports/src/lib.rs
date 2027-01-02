#![no_std]
#![forbid(unsafe_code)]

//! Hexagonal driving and driven ports and Tripartite Capability Seams.
//!
//! `hexcore-ports` compiles strictly `#![no_std]` + `alloc` with
//! `#![forbid(unsafe_code)]` and depends solely on `hexcore-kernel`.

extern crate alloc;
#[cfg(test)]
extern crate std;
pub use hexcore_kernel::json;
pub mod blackboard;
pub mod cloud_compute;
pub mod compaction;
pub mod composite;
pub mod containment;
pub mod dialect;
pub mod egress_policy;
pub mod escalation;
pub mod github_forge;
pub mod inference_probe;
pub mod intervention;
pub mod knowledge;
pub mod ledger_store;
pub mod model;
pub mod provider;
pub mod seam;
pub mod surface;
pub mod telemetry;
pub mod topology;
pub mod verification;
pub mod world_model;
