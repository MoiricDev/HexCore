#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 8 `hexcore_runtime::transducer::enforce_tool_slot_warrants`.

use std::collections::BTreeSet;

use hexcore_kernel::json::Json;
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_runtime::transducer::{ToolSlotEnforcement, enforce_tool_slot_warrants};

fn slot<'a>(name: &'a str, requirement: SlotRequirement) -> ToolSlotSpec<'a> {
    ToolSlotSpec { name, requirement }
}

fn grounded_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| String::from(*s)).collect()
}

#[test]
fn transducer_strips_ungrounded_optional_when_strip_enabled() {
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let facts = grounded_set(&["src/lib.rs"]);
    let raw_args = r#"{"path":"src/lib.rs","filter":"guessed_pattern"}"#;

    let outcome =
        enforce_tool_slot_warrants(&specs, raw_args, &facts, true).expect("enforce succeeds");
    match outcome {
        ToolSlotEnforcement::Proceed {
            sanitized_args_json,
            stripped_slots,
        } => {
            assert_eq!(stripped_slots, vec![String::from("filter")]);
            let parsed = Json::parse(&sanitized_args_json).expect("valid sanitized JSON");
            assert_eq!(
                parsed.field("path").and_then(Json::as_str),
                Some("src/lib.rs")
            );
            assert_eq!(parsed.field("filter"), None);
        }
        other => panic!("expected Proceed, got {other:?}"),
    }
}

#[test]
fn transducer_emits_counterexample_when_strip_disabled() {
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let facts = grounded_set(&["src/lib.rs"]);
    let raw_args = r#"{"path":"src/lib.rs","filter":"guessed_pattern"}"#;

    let outcome =
        enforce_tool_slot_warrants(&specs, raw_args, &facts, false).expect("enforce succeeds");
    match outcome {
        ToolSlotEnforcement::Counterexample {
            message,
            unwarranted_slots,
        } => {
            assert!(message.contains("[COUNTEREXAMPLE]"));
            assert_eq!(unwarranted_slots, vec![String::from("filter")]);
        }
        other => panic!("expected Counterexample, got {other:?}"),
    }
}

#[test]
fn transducer_abstains_and_clarifies_on_ungrounded_required_slot() {
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let facts = grounded_set(&["fn main"]);
    let raw_args = r#"{"path":"guessed/file.rs","filter":"fn main"}"#;

    let outcome =
        enforce_tool_slot_warrants(&specs, raw_args, &facts, true).expect("enforce succeeds");
    match outcome {
        ToolSlotEnforcement::AbstainClarify {
            indeterminate_slots,
            ..
        } => {
            assert_eq!(indeterminate_slots, vec![String::from("path")]);
        }
        other => panic!("expected AbstainClarify, got {other:?}"),
    }
}
