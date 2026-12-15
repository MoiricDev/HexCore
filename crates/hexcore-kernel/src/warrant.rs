//! 3-valued slot-warrant verifier for tool argument grounding.
//!
//! Assesses tool call arguments against declared slot specs and grounded facts,
//! classifying each slot as `Warranted`, `UnwarrantedOptional`, or `IndeterminatePremise`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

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

/// Assesses tool slot warrants against `grounded_facts`.
/// Complexity: `O(P * (log P + log |F|))` time (`P = specs + args`, `|F| = facts`); `O(P)` aux space.
pub fn assess_slot_warrants(
    specs: &[ToolSlotSpec<'_>],
    args: &[ToolArgBinding<'_>],
    grounded_facts: &BTreeSet<String>,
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
                if val.trim().is_empty() || !grounded_facts.contains(*val) =>
            {
                overall = SlotWarrantClass::IndeterminatePremise;
                indeterminate_slots.push(spec.name.to_string());
                push(
                    spec.name,
                    SlotWarrantClass::IndeterminatePremise,
                    "required slot is empty or ungrounded",
                );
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
                if val.trim().is_empty() || !grounded_facts.contains(*val) =>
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
        if val.trim().is_empty() || !grounded_facts.contains(val) {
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
