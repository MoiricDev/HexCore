#![forbid(unsafe_code)]

//! Room-1 frozen black-box oracle for Wave-A Residual 2:
//! `enforce_and_repair_tool_slot_warrants` accepts generic `SlotGrounding`
//! (both `BTreeSet<String>` and `VerifiedSpanGrounding` backed by `aletheia::SpanInclusionProof`).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use hexcore_kernel::aletheia::SpanInclusionProof;
use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::json::Json;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_kernel::warrant::{
    SlotRequirement, SpanGroundingEvidence, ToolSlotSpec, VerifiedSpanGrounding,
};
use hexcore_ports::model::{
    CanonicalJsonSchema, CapabilityMask, DecisionOutcome, DispatchTiming, DynDecisionPort,
    DynPrefixSlotDecisionPort, ModelDescriptor, ModelDialect, ModelPortError, PrefixSlotReceipt,
    SamplingPolicy, ServingCustody, StochasticModelPort, StochasticReceipt, StratifiedPrompt,
    WeightFidelity,
};
use hexcore_runtime::{CegisSlotRepairOutcome, enforce_and_repair_tool_slot_warrants};

struct ScriptedPrefixPort {
    descriptor: ModelDescriptor,
    reply_json: String,
    calls: AtomicUsize,
    restore_hint: Option<(u32, u64)>,
    last_receipt: PrefixSlotReceipt,
}

impl ScriptedPrefixPort {
    fn new(reply_json: &str) -> Self {
        Self {
            descriptor: ModelDescriptor {
                custody: ServingCustody::PinnedEngine {
                    non_folding_template: false,
                },
                fidelity: WeightFidelity::ReferencePrecision,
                capabilities: CapabilityMask::ALL_LANGUAGE,
                supports_logit_tool_subset: false,
                dialect: ModelDialect::generic(),
            },
            reply_json: String::from(reply_json),
            calls: AtomicUsize::new(0),
            restore_hint: None,
            last_receipt: PrefixSlotReceipt {
                hit: false,
                slot_id: Some(3),
                kv_epoch: 11,
                active_lora_epoch: 1,
                cached_prefix_tokens: 0,
            },
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl StochasticModelPort for ScriptedPrefixPort {
    fn descriptor(&self) -> &ModelDescriptor {
        &self.descriptor
    }

    fn model_fingerprint(&self) -> &str {
        "scripted-prefix-port"
    }
}

impl DynDecisionPort for ScriptedPrefixPort {
    fn decide_dyn(
        &mut self,
        prompt: &StratifiedPrompt,
        _schema: &CanonicalJsonSchema,
        _sampling: SamplingPolicy,
    ) -> Result<StochasticReceipt<DecisionOutcome>, ModelPortError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let tail = std::str::from_utf8(&prompt.zone3_volatile_tail).unwrap_or("");
        assert!(
            tail.contains("[COUNTEREXAMPLE]"),
            "repair pass must include [COUNTEREXAMPLE]"
        );
        self.last_receipt = PrefixSlotReceipt {
            hit: self.restore_hint == Some((3, 11)),
            slot_id: Some(3),
            kv_epoch: 11,
            active_lora_epoch: 1,
            cached_prefix_tokens: 64,
        };
        Ok(StochasticReceipt {
            output: DecisionOutcome {
                raw_json: self.reply_json.clone().into_boxed_str(),
            },
            usage: TokenBreakdown {
                billed_input: 80,
                cached_read: 64,
                uncached_input: 16,
                billed_output: 12,
                reasoning_tokens: 0,
                visible_output_tokens: 12,
            },
            timing: DispatchTiming::default(),
            cache_hit_bytes: 256,
            model_fingerprint: Box::from("scripted-prefix-port"),
        })
    }
}

impl DynPrefixSlotDecisionPort for ScriptedPrefixPort {
    fn set_restore_slot_hint(&mut self, hint: Option<(u32, u64)>) {
        self.restore_hint = hint;
    }

    fn last_prefix_slot_receipt(&self) -> PrefixSlotReceipt {
        self.last_receipt
    }
}

fn test_prompt() -> StratifiedPrompt {
    StratifiedPrompt::flat(
        b"z1-sys".to_vec(),
        b"z2-evidence".to_vec(),
        1,
        b"z3-tool-call".to_vec(),
        256,
        1,
    )
}

#[test]
fn enforce_and_repair_accepts_verified_span_grounding_and_repairs_optional_once() {
    let doc = b"source file is crates/hexcore-runtime/src/warrant_gate.rs ok";
    let quote = "crates/hexcore-runtime/src/warrant_gate.rs";
    let start = doc
        .windows(quote.len())
        .position(|w| w == quote.as_bytes())
        .expect("quote present");
    let proof = SpanInclusionProof {
        doc_sha256: sha256_digest(doc),
        byte_offset: start as u32,
        byte_len: quote.len() as u32,
    };
    let span_evidence = [SpanGroundingEvidence {
        doc_bytes: doc,
        proof,
    }];
    let optional_facts = BTreeSet::from([String::from("opt-grounded")]);
    let grounding = VerifiedSpanGrounding::new(&span_evidence, Some(&optional_facts));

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

    // 1. Valid span-grounded required slot + ungrounded optional -> 1-step CEGIS repair -> Proceed.
    let mut port = ScriptedPrefixPort::new(
        r#"{"path":"crates/hexcore-runtime/src/warrant_gate.rs"}"#,
    );
    let outcome = enforce_and_repair_tool_slot_warrants(
        &mut port,
        &test_prompt(),
        &specs,
        r#"{"path":"crates/hexcore-runtime/src/warrant_gate.rs","filter":"fabricated"}"#,
        &grounding,
    )
    .expect("span-grounded CEGIS repair");
    assert_eq!(port.call_count(), 1);
    match outcome {
        CegisSlotRepairOutcome::Proceed {
            sanitized_args_json,
            stripped_slots,
            repairs_used,
            prefix_slot_receipt,
            ..
        } => {
            assert_eq!(repairs_used, 1);
            assert!(stripped_slots.is_empty());
            assert!(prefix_slot_receipt.hit);
            let parsed = Json::parse(&sanitized_args_json).expect("valid json");
            assert_eq!(parsed.field("path").and_then(Json::as_str), Some(quote));
            assert_eq!(parsed.field("filter"), None);
        }
        other => panic!("expected Proceed, got {other:?}"),
    }

    // 2. String present ONLY in optional_facts (no SpanInclusionProof) MUST abstain with 0 model calls.
    let facts_only_opt = BTreeSet::from([String::from("unproven/string.rs")]);
    let strict_grounding = VerifiedSpanGrounding::new(&span_evidence, Some(&facts_only_opt));
    let mut zero_call_port = ScriptedPrefixPort::new(r#"{"path":"unproven/string.rs"}"#);
    let abstain = enforce_and_repair_tool_slot_warrants(
        &mut zero_call_port,
        &test_prompt(),
        &specs,
        r#"{"path":"unproven/string.rs"}"#,
        &strict_grounding,
    )
    .expect("abstain check");
    assert_eq!(zero_call_port.call_count(), 0);
    match abstain {
        CegisSlotRepairOutcome::AbstainClarify {
            indeterminate_slots,
            repairs_used,
            ..
        } => {
            assert_eq!(repairs_used, 0);
            assert_eq!(indeterminate_slots, vec![String::from("path")]);
        }
        other => panic!("expected AbstainClarify, got {other:?}"),
    }

    // 3. Post-repair regression where repair hallucinates an unproven required slot -> AbstainClarify.
    let mut bad_repair_port = ScriptedPrefixPort::new(r#"{"path":"hallucinated/path.rs"}"#);
    let post_abstain = enforce_and_repair_tool_slot_warrants(
        &mut bad_repair_port,
        &test_prompt(),
        &specs,
        r#"{"path":"crates/hexcore-runtime/src/warrant_gate.rs","filter":"fabricated"}"#,
        &grounding,
    )
    .expect("post-repair span check");
    assert_eq!(bad_repair_port.call_count(), 1);
    match post_abstain {
        CegisSlotRepairOutcome::AbstainClarify {
            indeterminate_slots,
            repairs_used,
            ..
        } => {
            assert_eq!(repairs_used, 1);
            assert_eq!(indeterminate_slots, vec![String::from("path")]);
        }
        other => panic!("expected AbstainClarify after bad repair, got {other:?}"),
    }

    // 4. BTreeSet<String> grounding continues to work seamlessly via generic SlotGrounding.
    let string_set = BTreeSet::from([String::from(quote)]);
    let mut set_port = ScriptedPrefixPort::new(r#"{"path":"unused"}"#);
    let ok_set = enforce_and_repair_tool_slot_warrants(
        &mut set_port,
        &test_prompt(),
        &specs,
        r#"{"path":"crates/hexcore-runtime/src/warrant_gate.rs"}"#,
        &string_set,
    )
    .expect("btreeset grounding");
    assert_eq!(set_port.call_count(), 0);
    assert!(matches!(
        ok_set,
        CegisSlotRepairOutcome::Proceed {
            repairs_used: 0,
            ..
        }
    ));
}
