//! 3-valued slot-warrant verifier for tool argument grounding.
//!
//! Assesses tool call arguments against declared slot specs and grounded facts,
//! classifying each slot as `Warranted`, `UnwarrantedOptional`, or `IndeterminatePremise`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::aletheia::{SpanInclusionProof, verify_span_inclusion};
use crate::council::sha256_digest;

/// Byte-exact document slice paired with a cryptographic [`SpanInclusionProof`]
/// anchoring a tool-slot argument value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanGroundingEvidence<'a> {
    pub doc_bytes: &'a [u8],
    pub proof: SpanInclusionProof,
}

impl SpanGroundingEvidence<'_> {
    /// Verifies `value` against `doc_bytes` and `proof` via [`verify_span_inclusion`]
    /// using a freshly computed SHA-256 digest of `doc_bytes` (`O(|doc_bytes| + |value|)`).
    #[must_use]
    pub fn verifies_quote(&self, value: &str) -> bool {
        let computed = sha256_digest(self.doc_bytes);
        verify_span_inclusion(self.doc_bytes, value, &self.proof, computed)
    }

    /// Verifies `value` against `doc_bytes`, `proof`, and caller-provided `computed_sha256`
    /// via [`verify_span_inclusion`] (`O(|value|)`).
    #[must_use]
    pub fn verifies_quote_with_digest(&self, value: &str, computed_sha256: [u8; 32]) -> bool {
        verify_span_inclusion(self.doc_bytes, value, &self.proof, computed_sha256)
    }
}

/// Grounding container enforcing byte-verified [`SpanInclusionProof`] on every
/// [`SlotRequirement::Required`] slot while optionally allowing string-set grounding
/// for [`SlotRequirement::Optional`] and unknown slots.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedSpanGrounding<'a> {
    pub spans: &'a [SpanGroundingEvidence<'a>],
    pub optional_facts: Option<&'a BTreeSet<String>>,
}

impl<'a> VerifiedSpanGrounding<'a> {
    /// Constructs a [`VerifiedSpanGrounding`] view (`O(1)`).
    #[must_use]
    pub const fn new(
        spans: &'a [SpanGroundingEvidence<'a>],
        optional_facts: Option<&'a BTreeSet<String>>,
    ) -> Self {
        Self {
            spans,
            optional_facts,
        }
    }
}

/// Abstraction for slot grounding evidence supplied to [`assess_slot_warrants`].
pub trait SlotGrounding {
    /// Returns `true` iff `value` satisfies grounding requirements for a `Required` slot.
    fn is_required_grounded(&self, value: &str) -> bool;

    /// Returns `true` iff `value` satisfies grounding requirements for an `Optional` / unknown slot.
    fn is_optional_grounded(&self, value: &str) -> bool;

    /// Returns `true` when `Required` bindings strictly enforce byte-verified [`SpanInclusionProof`].
    fn enforces_span_proofs(&self) -> bool {
        false
    }
}

impl SlotGrounding for BTreeSet<String> {
    fn is_required_grounded(&self, value: &str) -> bool {
        self.contains(value)
    }

    fn is_optional_grounded(&self, value: &str) -> bool {
        self.contains(value)
    }
}

impl SlotGrounding for VerifiedSpanGrounding<'_> {
    fn is_required_grounded(&self, value: &str) -> bool {
        self.spans.iter().any(|ev| ev.verifies_quote(value))
    }

    fn is_optional_grounded(&self, value: &str) -> bool {
        self.spans.iter().any(|ev| ev.verifies_quote(value))
            || self
                .optional_facts
                .is_some_and(|facts| facts.contains(value))
    }

    fn enforces_span_proofs(&self) -> bool {
        true
    }
}

impl SlotGrounding for [SpanGroundingEvidence<'_>] {
    fn is_required_grounded(&self, value: &str) -> bool {
        self.iter().any(|ev| ev.verifies_quote(value))
    }

    fn is_optional_grounded(&self, value: &str) -> bool {
        self.iter().any(|ev| ev.verifies_quote(value))
    }

    fn enforces_span_proofs(&self) -> bool {
        true
    }
}

impl<const N: usize> SlotGrounding for [SpanGroundingEvidence<'_>; N] {
    fn is_required_grounded(&self, value: &str) -> bool {
        self.as_slice().is_required_grounded(value)
    }

    fn is_optional_grounded(&self, value: &str) -> bool {
        self.as_slice().is_optional_grounded(value)
    }

    fn enforces_span_proofs(&self) -> bool {
        true
    }
}

impl SlotGrounding for Vec<SpanGroundingEvidence<'_>> {
    fn is_required_grounded(&self, value: &str) -> bool {
        self.as_slice().is_required_grounded(value)
    }

    fn is_optional_grounded(&self, value: &str) -> bool {
        self.as_slice().is_optional_grounded(value)
    }

    fn enforces_span_proofs(&self) -> bool {
        true
    }
}

/// Whether a declared tool slot is required or optional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotRequirement {
    Required,
    Optional,
}

/// Specification of a single tool parameter slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSlotSpec<'a> {
    pub name: &'a str,
    pub requirement: SlotRequirement,
}

/// Concrete argument binding supplied for a tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolArgBinding<'a> {
    pub name: &'a str,
    pub value: &'a str,
}

/// 3-valued warrant classification for a slot or overall tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotWarrantClass {
    Warranted,
    UnwarrantedOptional,
    IndeterminatePremise,
}

/// Per-slot assessment outcome with diagnostic reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotAssessment {
    pub slot_name: String,
    pub class: SlotWarrantClass,
    pub reason: String,
}

/// Aggregated 3-valued warrant report across all declared and supplied slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotWarrantReport {
    pub overall: SlotWarrantClass,
    pub assessments: Vec<SlotAssessment>,
    pub stripped_optional_slots: Vec<String>,
    pub indeterminate_slots: Vec<String>,
}

/// Assesses tool slot warrants against `grounded_facts` (`BTreeSet<String>`,
/// `[SpanGroundingEvidence]`, or [`VerifiedSpanGrounding`]).
///
/// When invoked with [`VerifiedSpanGrounding`] or [`SpanGroundingEvidence`] slices, every
/// [`SlotRequirement::Required`] binding must pass byte-exact [`verify_span_inclusion`] from
/// [`crate::aletheia`] rather than an unverified string set alone.
pub fn assess_slot_warrants<G: SlotGrounding + ?Sized>(
    specs: &[ToolSlotSpec<'_>],
    args: &[ToolArgBinding<'_>],
    grounded_facts: &G,
) -> SlotWarrantReport {
    let mut arg_map: BTreeMap<&str, &str> = BTreeMap::new();
    for arg in args {
        arg_map.insert(arg.name, arg.value);
    }

    let mut spec_names: BTreeSet<&str> = BTreeSet::new();
    let mut assessments = Vec::with_capacity(specs.len() + args.len());
    let mut stripped_optional_slots = Vec::new();
    let mut indeterminate_slots = Vec::new();
    let mut overall = SlotWarrantClass::Warranted;

    let mut push = |name: &str, class: SlotWarrantClass, reason: &str| {
        assessments.push(SlotAssessment {
            slot_name: name.to_string(),
            class,
            reason: reason.to_string(),
        });
    };

    for spec in specs {
        spec_names.insert(spec.name);
        match (spec.requirement, arg_map.get(spec.name)) {
            (SlotRequirement::Required, None) => {
                overall = SlotWarrantClass::IndeterminatePremise;
                indeterminate_slots.push(spec.name.to_string());
                push(
                    spec.name,
                    SlotWarrantClass::IndeterminatePremise,
                    "required slot is missing",
                );
            }
            (SlotRequirement::Required, Some(val))
                if val.trim().is_empty() || !grounded_facts.is_required_grounded(val) =>
            {
                overall = SlotWarrantClass::IndeterminatePremise;
                indeterminate_slots.push(spec.name.to_string());
                let reason = if val.trim().is_empty() || !grounded_facts.enforces_span_proofs() {
                    "required slot is empty or ungrounded"
                } else {
                    "required slot lacks byte-verified SpanInclusionProof"
                };
                push(spec.name, SlotWarrantClass::IndeterminatePremise, reason);
            }
            (SlotRequirement::Required, Some(_)) => {
                push(
                    spec.name,
                    SlotWarrantClass::Warranted,
                    "required slot is grounded",
                );
            }
            (SlotRequirement::Optional, None) => {
                push(
                    spec.name,
                    SlotWarrantClass::Warranted,
                    "optional slot omitted",
                );
            }
            (SlotRequirement::Optional, Some(val))
                if val.trim().is_empty() || !grounded_facts.is_optional_grounded(val) =>
            {
                if overall == SlotWarrantClass::Warranted {
                    overall = SlotWarrantClass::UnwarrantedOptional;
                }
                stripped_optional_slots.push(spec.name.to_string());
                push(
                    spec.name,
                    SlotWarrantClass::UnwarrantedOptional,
                    "optional slot is empty or ungrounded",
                );
            }
            (SlotRequirement::Optional, Some(_)) => {
                push(
                    spec.name,
                    SlotWarrantClass::Warranted,
                    "optional slot is grounded",
                );
            }
        }
    }

    for (name, val) in arg_map {
        if spec_names.contains(name) {
            continue;
        }
        if val.trim().is_empty() || !grounded_facts.is_optional_grounded(val) {
            if overall == SlotWarrantClass::Warranted {
                overall = SlotWarrantClass::UnwarrantedOptional;
            }
            stripped_optional_slots.push(name.to_string());
            push(
                name,
                SlotWarrantClass::UnwarrantedOptional,
                "unknown arg is empty or ungrounded",
            );
        } else {
            push(name, SlotWarrantClass::Warranted, "unknown arg is grounded");
        }
    }

    SlotWarrantReport {
        overall,
        assessments,
        stripped_optional_slots,
        indeterminate_slots,
    }
}

/// Convenience wrapper enforcing byte-verified [`SpanInclusionProof`] on all
/// [`SlotRequirement::Required`] bindings while permitting `grounded_facts` for
/// optional/unknown slots.
#[must_use]
pub fn assess_slot_warrants_with_spans(
    specs: &[ToolSlotSpec<'_>],
    args: &[ToolArgBinding<'_>],
    grounded_facts: &BTreeSet<String>,
    span_evidence: &[SpanGroundingEvidence<'_>],
) -> SlotWarrantReport {
    assess_slot_warrants(
        specs,
        args,
        &VerifiedSpanGrounding::new(span_evidence, Some(grounded_facts)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn required_missing_or_ungrounded_is_indeterminate() {
        let specs = [
            ToolSlotSpec {
                name: "path",
                requirement: SlotRequirement::Required,
            },
            ToolSlotSpec {
                name: "line",
                requirement: SlotRequirement::Optional,
            },
        ];
        let args = [ToolArgBinding {
            name: "line",
            value: "99",
        }];
        let facts = BTreeSet::from(["src/lib.rs".to_string()]);
        let report = assess_slot_warrants(&specs, &args, &facts);
        assert_eq!(report.overall, SlotWarrantClass::IndeterminatePremise);
        assert_eq!(report.indeterminate_slots, vec!["path".to_string()]);
        assert_eq!(report.stripped_optional_slots, vec!["line".to_string()]);
    }

    #[test]
    fn ungrounded_optional_and_unknown_args_are_stripped() {
        let specs = [
            ToolSlotSpec {
                name: "path",
                requirement: SlotRequirement::Required,
            },
            ToolSlotSpec {
                name: "filter",
                requirement: SlotRequirement::Optional,
            },
        ];
        let args = [
            ToolArgBinding {
                name: "path",
                value: "src/lib.rs",
            },
            ToolArgBinding {
                name: "filter",
                value: "hallucinated",
            },
            ToolArgBinding {
                name: "extra",
                value: "guess",
            },
        ];
        let facts = BTreeSet::from(["src/lib.rs".to_string()]);
        let report = assess_slot_warrants(&specs, &args, &facts);
        assert_eq!(report.overall, SlotWarrantClass::UnwarrantedOptional);
        assert!(report.indeterminate_slots.is_empty());
        assert_eq!(
            report.stripped_optional_slots,
            vec!["filter".to_string(), "extra".to_string()]
        );
    }

    #[test]
    fn all_grounded_is_warranted() {
        let specs = [ToolSlotSpec {
            name: "path",
            requirement: SlotRequirement::Required,
        }];
        let args = [ToolArgBinding {
            name: "path",
            value: "src/lib.rs",
        }];
        let facts = BTreeSet::from(["src/lib.rs".to_string()]);
        let report = assess_slot_warrants(&specs, &args, &facts);
        assert_eq!(report.overall, SlotWarrantClass::Warranted);
        assert!(report.indeterminate_slots.is_empty());
        assert!(report.stripped_optional_slots.is_empty());
    }
}
