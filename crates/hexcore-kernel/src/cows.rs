//! `COWS` Commit-On-Warrant Speculation bridge over `TreeWY` draft trees, `0 B`
//! rollback telemetry, and Nocturnal `SGNTCAPS` / `HWW` Trace Harvesting.
//!
//! Pure `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`. Delegates canonical
//! `256-bit` domain-separated associative `SimHash` signatures (`SGNTSIG\0`,
//! [`AssociativeDomain::SkillEngram`]) directly to `signet-kernel`.
//!
//! Time complexity:
//! - [`gate_speculative_tree`]: `O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|)))`
//!   over `B in 1..=8` draft nodes, text/tool byte length `L_i`, parameter/fact count `P_i`,
//!   and grounded-fact cardinality `|F_i|`.
//! - [`harvest_rejection_trace`]: `O(R log R + sum_j L_j)` over `R <= 256` rejected branches.
//!
//! Space complexity: `O(B + sum_i (L_i + P_i))` and `O(R + sum_j L_j)` respectively.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use signet_kernel::sha256::{Sha256Hasher, sha256};
pub use signet_kernel::wire::{
    ASSOC_SIG_BITS, ASSOC_SIG_MAGIC, ASSOC_SIG_TOTAL_LEN, ASSOC_SIG_VERSION, ASSOC_SIG_WORDS,
    AssociativeDomain, AssociativeSignature256, compute_associative_signature,
    compute_associative_signature_tokens, decode_associative_signature,
    encode_associative_signature, hamming_distance_words,
};

use crate::json::{Json, push_json_escaped};
use crate::tool_call::{
    RawToolArgValue, ToolCallDecision, ToolCallEnvelope, ToolCallParser, ToolGrammar,
    validate_tool_call_envelope,
};
use crate::warrant::{
    SlotRequirement, SlotWarrantClass, ToolArgBinding, ToolSlotSpec, assess_slot_warrants,
};

/// Minimum speculative draft-tree width `B` accepted by `COWS` (`TreeWY` invariant).
pub const COWS_MIN_BRANCH_WIDTH: usize = 1;
/// Maximum speculative draft-tree width `B` accepted by `COWS` (`B = 1..=8`).
pub const COWS_MAX_BRANCH_WIDTH: usize = 8;
/// Default deterministic `SimHash` seed for nocturnal `SkillEngram` harvesting (`"COWSSIG1"`).
pub const COWS_DEFAULT_SIMHASH_SEED: u64 = 0x434F_5753_5349_4731;
/// Upper wire-size budget (`< 64 KiB`) for nocturnal `SGNTCAPS` / `HWW` distillation bundles.
pub const NOCTURNAL_CAPSULE_BUDGET_BYTES: usize = 65_536;
/// Maximum rejected branches harvested in a single bounded batch (`256 * 128 B = 32 KiB < 64 KiB`).
pub const NOCTURNAL_MAX_HARVEST_BATCH: usize = 256;

/// Target capsule binary format emitted for downstream `imprint` distillation.
pub const NOCTURNAL_TARGET_CAPSULE_FORMAT: &str = "SGNTCAPS";
/// Target ternary distillation mode consumed by downstream `imprint` HWW pipelines.
pub const NOCTURNAL_TARGET_DISTILL_MODE: &str = "ternary_hww";

/// Owned slot specification attached to a speculative [`CowsDraftNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsSlotSpec {
    pub name: String,
    pub requirement: SlotRequirement,
}

/// Owned slot argument binding attached to a speculative [`CowsDraftNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsArgBinding {
    pub name: String,
    pub value: String,
}

/// Single candidate node inside a `B = 1..=8` `TreeWY` / `MTP` speculative draft tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsDraftNode {
    pub node_id: u32,
    pub parent_id: Option<u32>,
    pub candidate_text: String,
    pub tool_call_raw: Option<String>,
    pub claimed_facts: Vec<String>,
    pub grounded_facts: BTreeSet<String>,
    pub dialect: String,
    pub slot_specs: Vec<CowsSlotSpec>,
    pub slot_args: Vec<CowsArgBinding>,
}

/// Complete speculative draft tree request evaluated by [`gate_speculative_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsSpeculationRequest {
    pub nodes: Vec<CowsDraftNode>,
    pub grounded_facts: BTreeSet<String>,
    pub tool_grammar: Option<ToolGrammar>,
    pub strip_unwarranted_optional: bool,
    pub context_sha256: Option<[u8; 32]>,
}

/// Final `TreeWY` materialization status assigned to each draft node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowsBranchStatus {
    Committed,
    PrunedZeroCopy,
    RejectedZeroCopy,
}

impl CowsBranchStatus {
    /// Returns the canonical snake_case wire label (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::PrunedZeroCopy => "pruned_zero_copy",
            Self::RejectedZeroCopy => "rejected_zero_copy",
        }
    }
}

/// Per-node warrant evaluation detail returned inside [`CowsGateReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsNodeEvaluation {
    pub node_id: u32,
    pub parent_id: Option<u32>,
    pub depth: usize,
    pub dialect: String,
    pub status: CowsBranchStatus,
    pub tool_name: Option<String>,
    pub sanitized_args_json: Option<String>,
    pub stripped_optional_slots: Vec<String>,
    pub ungrounded_slots: Vec<String>,
    pub failure_reasons: Vec<String>,
}

/// Ungrounded or malformed speculative branch discarded with `0 B` rollback copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsRejectedBranch {
    pub node_id: u32,
    pub parent_id: Option<u32>,
    pub dialect: String,
    pub tool_name: Option<String>,
    pub candidate_text: String,
    pub tool_call_raw: Option<String>,
    pub ungrounded_slots: Vec<String>,
    pub failure_reasons: Vec<String>,
}

/// Deterministic output of [`gate_speculative_tree`] for `TreeWY` `S_next` materialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowsGateReport {
    pub branch_width: usize,
    pub commit_node_ids: Vec<u32>,
    pub pruned_node_ids: Vec<u32>,
    pub rejected_zero_copy: Vec<CowsRejectedBranch>,
    pub evaluations: Vec<CowsNodeEvaluation>,
    pub rollback_bytes_copied: u64,
    pub all_rejected: bool,
    pub chosen_reference: Option<String>,
    pub context_sha256: Option<[u8; 32]>,
}

/// Input request consumed by [`harvest_rejection_trace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NocturnalHarvestRequest {
    pub context_sha256: [u8; 32],
    pub seed: u64,
    pub chosen_reference: Option<String>,
    pub rejected_branches: Vec<CowsRejectedBranch>,
}

/// Structured disagreement record carrying a verified `SGNTSIG\0` (`SkillEngram`) signature
/// ready to pipe into `imprint` for `< 64 KiB` ternary `SGNTCAPS` / `HWW` distillation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NocturnalDisagreementRecord {
    pub node_id: u32,
    pub parent_id: Option<u32>,
    pub dialect: String,
    pub tool_name: Option<String>,
    pub rejected_payload: String,
    pub rejected_payload_sha256: [u8; 32],
    pub chosen_reference: Option<String>,
    pub chosen_reference_sha256: Option<[u8; 32]>,
    pub ungrounded_slots: Vec<String>,
    pub failure_reasons: Vec<String>,
    pub signature: AssociativeSignature256,
    pub sgntsig_wire_bytes: [u8; ASSOC_SIG_TOTAL_LEN],
    pub target_capsule_format: &'static str,
    pub target_distill_mode: &'static str,
}

/// Aggregate nocturnal harvesting report emitted by [`harvest_rejection_trace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NocturnalHarvestReport {
    pub context_sha256: [u8; 32],
    pub seed: u64,
    pub rollback_bytes_copied: u64,
    pub harvested_count: usize,
    pub total_wire_bytes: usize,
    pub within_capsule_budget: bool,
    pub records: Vec<NocturnalDisagreementRecord>,
}

/// Fail-closed structural and cryptographic errors for `COWS` gating and harvesting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CowsError {
    InvalidBranchWidth {
        count: usize,
        min: usize,
        max: usize,
    },
    DuplicateNodeId(u32),
    MissingParent {
        node_id: u32,
        parent_id: u32,
    },
    NoRootNode,
    MultipleRootNodes(usize),
    CycleDetected(u32),
    UnknownDialect(String),
    HarvestBatchTooLarge {
        count: usize,
        max: usize,
    },
    SignatureError,
}

struct LocalNodeAssessment {
    warranted: bool,
    tool_name: Option<String>,
    sanitized_args_json: Option<String>,
    stripped_optional_slots: Vec<String>,
    ungrounded_slots: Vec<String>,
    failure_reasons: Vec<String>,
}

/// Evaluates every branch of a `B = 1..=8` speculative `MTP` draft tree against
/// slot warrants and tool-call envelopes using a single [`ToolCallParser`].
///
/// Emits the longest warrant-approved commit path (`commit_node_ids`) for `TreeWY`
/// `S_next` materialization and marks ungrounded branches as `rejected_zero_copy`
/// with `rollback_bytes_copied == 0`.
///
/// Complexity: `O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|)))` time,
/// `O(B + sum_i (L_i + P_i))` auxiliary space.
pub fn gate_speculative_tree(
    request: &CowsSpeculationRequest,
    parser: &dyn ToolCallParser,
) -> Result<CowsGateReport, CowsError> {
    gate_speculative_tree_with_resolver(request, |_| Some(parser))
}

/// Evaluates every branch of a `B = 1..=8` speculative draft tree using a per-node
/// dialect parser resolver (`resolve_parser`).
///
/// Complexity: `O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|)))` time,
/// `O(B + sum_i (L_i + P_i))` auxiliary space.
pub fn gate_speculative_tree_with_resolver<'a, F>(
    request: &CowsSpeculationRequest,
    resolve_parser: F,
) -> Result<CowsGateReport, CowsError>
where
    F: Fn(&str) -> Option<&'a dyn ToolCallParser>,
{
    let count = request.nodes.len();
    if !(COWS_MIN_BRANCH_WIDTH..=COWS_MAX_BRANCH_WIDTH).contains(&count) {
        return Err(CowsError::InvalidBranchWidth {
            count,
            min: COWS_MIN_BRANCH_WIDTH,
            max: COWS_MAX_BRANCH_WIDTH,
        });
    }

    // Index nodes by deterministic `node_id` order (`BTreeMap`) and reject duplicates.
    let mut by_id: BTreeMap<u32, &CowsDraftNode> = BTreeMap::new();
    let mut root_count = 0usize;
    for node in &request.nodes {
        if by_id.insert(node.node_id, node).is_some() {
            return Err(CowsError::DuplicateNodeId(node.node_id));
        }
        if node.parent_id.is_none() {
            root_count += 1;
        }
    }

    // Validate all parent pointers exist before checking root count / acyclicity.
    for (&node_id, node) in &by_id {
        if let Some(pid) = node.parent_id
            && !by_id.contains_key(&pid)
        {
            return Err(CowsError::MissingParent {
                node_id,
                parent_id: pid,
            });
        }
    }
    if root_count == 0 {
        return Err(CowsError::NoRootNode);
    }
    if root_count > 1 {
        return Err(CowsError::MultipleRootNodes(root_count));
    }

    // Validate acyclicity and compute root-to-node paths (`O(B^2)`).
    let mut paths_by_id: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &node_id in by_id.keys() {
        let mut rev_path = Vec::with_capacity(count);
        let mut cursor = Some(node_id);
        let mut steps = 0usize;
        while let Some(cur) = cursor {
            steps += 1;
            if steps > count {
                return Err(CowsError::CycleDetected(node_id));
            }
            rev_path.push(cur);
            let cur_node = by_id[&cur];
            if let Some(pid) = cur_node.parent_id {
                if !by_id.contains_key(&pid) {
                    return Err(CowsError::MissingParent {
                        node_id: cur,
                        parent_id: pid,
                    });
                }
                cursor = Some(pid);
            } else {
                cursor = None;
            }
        }
        rev_path.reverse();
        paths_by_id.insert(node_id, rev_path);
    }

    // Evaluate each node individually in deterministic `node_id` order.
    let mut local_by_id: BTreeMap<u32, LocalNodeAssessment> = BTreeMap::new();
    for (&node_id, node) in &by_id {
        let Some(parser) = resolve_parser(node.dialect.as_str()) else {
            return Err(CowsError::UnknownDialect(node.dialect.clone()));
        };
        let assessment = evaluate_single_node(
            node,
            &request.grounded_facts,
            request.tool_grammar.as_ref(),
            request.strip_unwarranted_optional,
            parser,
        );
        local_by_id.insert(node_id, assessment);
    }

    // Propagate ancestor rejections along root-to-node paths and choose the longest
    // fully-warranted commit path (tie-breaking lexicographically on `path` ascending).
    let mut effective_warranted: BTreeMap<u32, bool> = BTreeMap::new();
    let mut ancestor_reject_reason: BTreeMap<u32, String> = BTreeMap::new();
    let mut best_path: Vec<u32> = Vec::new();

    for (&node_id, path) in &paths_by_id {
        let mut failed_ancestor: Option<u32> = None;
        for &anc in &path[..path.len() - 1] {
            if !local_by_id[&anc].warranted {
                failed_ancestor = Some(anc);
                break;
            }
        }
        let own_ok = local_by_id[&node_id].warranted;
        if let Some(anc) = failed_ancestor {
            effective_warranted.insert(node_id, false);
            ancestor_reject_reason.insert(node_id, format!("ancestor_rejected:{anc}"));
        } else if own_ok {
            effective_warranted.insert(node_id, true);
            if path.len() > best_path.len() || (path.len() == best_path.len() && *path < best_path)
            {
                best_path = path.clone();
            }
        } else {
            effective_warranted.insert(node_id, false);
        }
    }

    let commit_set: BTreeSet<u32> = best_path.iter().copied().collect();
    let mut pruned_node_ids = Vec::new();
    let mut rejected_zero_copy = Vec::new();
    let mut evaluations = Vec::with_capacity(count);

    for (&node_id, node) in &by_id {
        let local = &local_by_id[&node_id];
        let depth = paths_by_id[&node_id].len();
        let mut failure_reasons = local.failure_reasons.clone();
        if let Some(anc_reason) = ancestor_reject_reason.get(&node_id) {
            failure_reasons.push(anc_reason.clone());
        }

        let status = if commit_set.contains(&node_id) {
            CowsBranchStatus::Committed
        } else if effective_warranted[&node_id] {
            pruned_node_ids.push(node_id);
            CowsBranchStatus::PrunedZeroCopy
        } else {
            rejected_zero_copy.push(CowsRejectedBranch {
                node_id,
                parent_id: node.parent_id,
                dialect: node.dialect.clone(),
                tool_name: local.tool_name.clone(),
                candidate_text: node.candidate_text.clone(),
                tool_call_raw: node.tool_call_raw.clone(),
                ungrounded_slots: local.ungrounded_slots.clone(),
                failure_reasons: failure_reasons.clone(),
            });
            CowsBranchStatus::RejectedZeroCopy
        };

        evaluations.push(CowsNodeEvaluation {
            node_id,
            parent_id: node.parent_id,
            depth,
            dialect: node.dialect.clone(),
            status,
            tool_name: local.tool_name.clone(),
            sanitized_args_json: local.sanitized_args_json.clone(),
            stripped_optional_slots: local.stripped_optional_slots.clone(),
            ungrounded_slots: local.ungrounded_slots.clone(),
            failure_reasons,
        });
    }

    let chosen_reference = best_path.last().and_then(|leaf_id| {
        let leaf = by_id[leaf_id];
        if !leaf.candidate_text.trim().is_empty() {
            Some(leaf.candidate_text.clone())
        } else {
            leaf.tool_call_raw.clone()
        }
    });

    let all_rejected = best_path.is_empty();

    Ok(CowsGateReport {
        branch_width: count,
        commit_node_ids: best_path,
        pruned_node_ids,
        rejected_zero_copy,
        evaluations,
        rollback_bytes_copied: 0,
        all_rejected,
        chosen_reference,
        context_sha256: request.context_sha256,
    })
}

fn evaluate_single_node(
    node: &CowsDraftNode,
    tree_facts: &BTreeSet<String>,
    grammar: Option<&ToolGrammar>,
    strip_unwarranted_optional: bool,
    parser: &dyn ToolCallParser,
) -> LocalNodeAssessment {
    let mut effective_facts: BTreeSet<String> = tree_facts.clone();
    for fact in &node.grounded_facts {
        effective_facts.insert(fact.clone());
    }

    let mut warranted = true;
    let mut tool_name: Option<String> = None;
    let mut sanitized_args_json: Option<String> = None;
    let mut stripped_optional_slots = Vec::new();
    let mut ungrounded_slots = Vec::new();
    let mut failure_reasons = Vec::new();
    let mut checked_tool_or_slots = false;

    // 1. Explicit slot specs/args via `assess_slot_warrants`.
    if !node.slot_specs.is_empty() || !node.slot_args.is_empty() {
        checked_tool_or_slots = true;
        let specs: Vec<ToolSlotSpec<'_>> = node
            .slot_specs
            .iter()
            .map(|s| ToolSlotSpec {
                name: s.name.as_str(),
                requirement: s.requirement,
            })
            .collect();
        let args: Vec<ToolArgBinding<'_>> = node
            .slot_args
            .iter()
            .map(|a| ToolArgBinding {
                name: a.name.as_str(),
                value: a.value.as_str(),
            })
            .collect();
        let report = assess_slot_warrants(&specs, &args, &effective_facts);
        match report.overall {
            SlotWarrantClass::IndeterminatePremise => {
                warranted = false;
                for slot in &report.indeterminate_slots {
                    push_unique(&mut ungrounded_slots, slot);
                }
                failure_reasons.push(format!(
                    "ungrounded_required_slots:{}",
                    report.indeterminate_slots.join(",")
                ));
            }
            SlotWarrantClass::UnwarrantedOptional if !strip_unwarranted_optional => {
                warranted = false;
                for slot in &report.stripped_optional_slots {
                    push_unique(&mut ungrounded_slots, slot);
                }
                failure_reasons.push(format!(
                    "ungrounded_optional_slots:{}",
                    report.stripped_optional_slots.join(",")
                ));
            }
            SlotWarrantClass::UnwarrantedOptional | SlotWarrantClass::Warranted => {
                for slot in report.stripped_optional_slots {
                    push_unique(&mut stripped_optional_slots, &slot);
                }
            }
        }
    }

    // 2. Tool call parsing & warrant validation (`tool_call_raw` or inline tool call in `candidate_text`).
    let explicit_tool = node.tool_call_raw.as_deref();
    let parse_result = match explicit_tool {
        Some(raw) => Some((true, parser.parse_tool_calls(raw))),
        None if !node.candidate_text.trim().is_empty() => {
            Some((false, parser.parse_tool_calls(&node.candidate_text)))
        }
        None => None,
    };

    if let Some((is_explicit, parsed)) = parse_result {
        match parsed {
            Err(err) => {
                checked_tool_or_slots = true;
                warranted = false;
                failure_reasons.push(format!("malformed_tool_call:{err:?}"));
            }
            Ok(calls) if calls.is_empty() => {
                if is_explicit {
                    checked_tool_or_slots = true;
                    warranted = false;
                    failure_reasons.push(String::from("empty_tool_call"));
                }
            }
            Ok(calls) => {
                checked_tool_or_slots = true;
                for call in &calls {
                    if tool_name.is_none() {
                        tool_name = Some(call.tool_name.clone());
                    }
                    if let Some(g) = grammar {
                        match validate_tool_call_envelope(
                            call,
                            g,
                            &effective_facts,
                            strip_unwarranted_optional,
                        ) {
                            Ok(ToolCallDecision::Execute {
                                sanitized_args_json: args_json,
                                stripped_optional_slots: stripped,
                                ..
                            }) => {
                                if sanitized_args_json.is_none() {
                                    sanitized_args_json = Some(args_json);
                                }
                                for s in stripped {
                                    push_unique(&mut stripped_optional_slots, &s);
                                }
                            }
                            Ok(ToolCallDecision::AbstainMissingEvidence {
                                missing_or_ungrounded_slots,
                                ..
                            }) => {
                                warranted = false;
                                for s in &missing_or_ungrounded_slots {
                                    push_unique(&mut ungrounded_slots, s);
                                }
                                failure_reasons.push(format!(
                                    "ungrounded_tool_slots:{}",
                                    missing_or_ungrounded_slots.join(",")
                                ));
                            }
                            Err(err) => {
                                warranted = false;
                                failure_reasons.push(format!("tool_grammar_violation:{err:?}"));
                            }
                        }
                    } else {
                        // Schema-free fail-closed slot grounding via `assess_slot_warrants`.
                        let (ok, ungrounded, canonical_json) =
                            assess_envelope_without_grammar(call, &effective_facts);
                        if ok {
                            if sanitized_args_json.is_none() {
                                sanitized_args_json = Some(canonical_json);
                            }
                        } else {
                            warranted = false;
                            for s in &ungrounded {
                                push_unique(&mut ungrounded_slots, s);
                            }
                            failure_reasons
                                .push(format!("ungrounded_tool_slots:{}", ungrounded.join(",")));
                        }
                    }
                }
            }
        }
    }

    // 3. Explicit `claimed_facts` grounding via `assess_slot_warrants`.
    if !node.claimed_facts.is_empty() {
        checked_tool_or_slots = true;
        let names: Vec<String> = (0..node.claimed_facts.len())
            .map(|idx| format!("claimed_fact_{idx}"))
            .collect();
        let specs: Vec<ToolSlotSpec<'_>> = names
            .iter()
            .map(|n| ToolSlotSpec {
                name: n.as_str(),
                requirement: SlotRequirement::Required,
            })
            .collect();
        let args: Vec<ToolArgBinding<'_>> = names
            .iter()
            .zip(node.claimed_facts.iter())
            .map(|(n, fact)| ToolArgBinding {
                name: n.as_str(),
                value: fact.as_str(),
            })
            .collect();
        let report = assess_slot_warrants(&specs, &args, &effective_facts);
        if report.overall != SlotWarrantClass::Warranted {
            warranted = false;
            for fact in &node.claimed_facts {
                if fact.trim().is_empty() || !effective_facts.contains(fact) {
                    push_unique(&mut ungrounded_slots, fact);
                    failure_reasons.push(format!("ungrounded_fact:{fact}"));
                }
            }
        }
    }

    // 4. Pure candidate text (no tool call, no explicit slots/claimed_facts): must be non-empty
    //    and anchored to at least one observed grounded fact.
    if !checked_tool_or_slots {
        if node.candidate_text.trim().is_empty() {
            warranted = false;
            failure_reasons.push(String::from("empty_candidate"));
        } else if effective_facts.is_empty() {
            warranted = false;
            failure_reasons.push(String::from("no_grounded_facts"));
        } else {
            let grounded_anchor = effective_facts
                .iter()
                .any(|f| !f.is_empty() && node.candidate_text.contains(f.as_str()));
            if !grounded_anchor {
                warranted = false;
                failure_reasons.push(String::from("ungrounded_candidate_text"));
            }
        }
    }

    LocalNodeAssessment {
        warranted,
        tool_name,
        sanitized_args_json,
        stripped_optional_slots,
        ungrounded_slots,
        failure_reasons,
    }
}

fn assess_envelope_without_grammar(
    call: &ToolCallEnvelope,
    grounded_facts: &BTreeSet<String>,
) -> (bool, Vec<String>, String) {
    let mut owned_vals: Vec<(String, String)> = Vec::with_capacity(call.raw_args.len());
    for (k, raw_val) in &call.raw_args {
        let val_str = match raw_val {
            RawToolArgValue::ScalarText(s) => s.clone(),
            RawToolArgValue::JsonValue(Json::Str(s)) => s.clone(),
            RawToolArgValue::JsonValue(Json::Uint(n)) => n.to_string(),
            RawToolArgValue::JsonValue(Json::Int(n)) => n.to_string(),
            RawToolArgValue::JsonValue(Json::Float(f)) => f.to_string(),
            RawToolArgValue::JsonValue(Json::Bool(b)) => {
                String::from(if *b { "true" } else { "false" })
            }
            RawToolArgValue::JsonValue(Json::Null) => String::new(),
            RawToolArgValue::JsonValue(other) => format!("{other:?}"),
        };
        owned_vals.push((k.clone(), val_str));
    }

    let specs: Vec<ToolSlotSpec<'_>> = owned_vals
        .iter()
        .map(|(k, _)| ToolSlotSpec {
            name: k.as_str(),
            requirement: SlotRequirement::Required,
        })
        .collect();
    let args: Vec<ToolArgBinding<'_>> = owned_vals
        .iter()
        .map(|(k, v)| ToolArgBinding {
            name: k.as_str(),
            value: v.as_str(),
        })
        .collect();

    let report = assess_slot_warrants(&specs, &args, grounded_facts);
    if report.overall == SlotWarrantClass::Warranted {
        (true, Vec::new(), call.canonical_args_json())
    } else {
        (false, report.indeterminate_slots, String::new())
    }
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

/// Converts rejected `COWS` branches into deterministic `signet_kernel::wire::AssociativeSignature256`
/// (`AssociativeDomain::SkillEngram`) `128`-byte `SGNTSIG\0` frames and structured disagreement
/// records ready to pipe into `imprint` for `< 64 KiB` ternary `SGNTCAPS` / `HWW` distillation.
///
/// Complexity: `O(R log R + sum_j L_j)` time, `O(R + sum_j L_j)` auxiliary space.
pub fn harvest_rejection_trace(
    request: &NocturnalHarvestRequest,
) -> Result<NocturnalHarvestReport, CowsError> {
    if request.rejected_branches.len() > NOCTURNAL_MAX_HARVEST_BATCH {
        return Err(CowsError::HarvestBatchTooLarge {
            count: request.rejected_branches.len(),
            max: NOCTURNAL_MAX_HARVEST_BATCH,
        });
    }

    let mut seen_ids = BTreeSet::new();
    for branch in &request.rejected_branches {
        if !seen_ids.insert(branch.node_id) {
            return Err(CowsError::DuplicateNodeId(branch.node_id));
        }
    }

    let mut sorted_branches = request.rejected_branches.clone();
    sorted_branches.sort_by_key(|b| b.node_id);

    let chosen_reference_sha256 = request
        .chosen_reference
        .as_deref()
        .map(|text| sha256(text.as_bytes()));

    let mut records = Vec::with_capacity(sorted_branches.len());
    for branch in sorted_branches {
        let rejected_payload = canonical_rejected_payload(&branch);
        let rejected_payload_sha256 = sha256(rejected_payload.as_bytes());
        let tokens = extract_nocturnal_tokens(&branch, &rejected_payload);
        let record_ctx_sha = derive_record_context_sha256(
            request.context_sha256,
            branch.node_id,
            rejected_payload_sha256,
        );

        let signature = compute_associative_signature_tokens(
            AssociativeDomain::SkillEngram,
            &tokens,
            request.seed,
            record_ctx_sha,
        )
        .map_err(|_| CowsError::SignatureError)?;
        let sgntsig_wire_bytes =
            encode_associative_signature(&signature).map_err(|_| CowsError::SignatureError)?;

        records.push(NocturnalDisagreementRecord {
            node_id: branch.node_id,
            parent_id: branch.parent_id,
            dialect: branch.dialect,
            tool_name: branch.tool_name,
            rejected_payload,
            rejected_payload_sha256,
            chosen_reference: request.chosen_reference.clone(),
            chosen_reference_sha256,
            ungrounded_slots: branch.ungrounded_slots,
            failure_reasons: branch.failure_reasons,
            signature,
            sgntsig_wire_bytes,
            target_capsule_format: NOCTURNAL_TARGET_CAPSULE_FORMAT,
            target_distill_mode: NOCTURNAL_TARGET_DISTILL_MODE,
        });
    }

    let harvested_count = records.len();
    let total_wire_bytes = harvested_count.saturating_mul(ASSOC_SIG_TOTAL_LEN);
    let within_capsule_budget = total_wire_bytes < NOCTURNAL_CAPSULE_BUDGET_BYTES;

    Ok(NocturnalHarvestReport {
        context_sha256: request.context_sha256,
        seed: request.seed,
        rollback_bytes_copied: 0,
        harvested_count,
        total_wire_bytes,
        within_capsule_budget,
        records,
    })
}

fn canonical_rejected_payload(branch: &CowsRejectedBranch) -> String {
    let mut out = String::from("{\"dialect\":");
    push_json_escaped(&mut out, &branch.dialect);
    if let Some(tool) = &branch.tool_name {
        out.push_str(",\"tool_name\":");
        push_json_escaped(&mut out, tool);
    }
    out.push_str(",\"candidate_text\":");
    push_json_escaped(&mut out, &branch.candidate_text);
    if let Some(raw) = &branch.tool_call_raw {
        out.push_str(",\"tool_call_raw\":");
        push_json_escaped(&mut out, raw);
    }
    out.push('}');
    out
}

fn derive_record_context_sha256(
    context_sha256: [u8; 32],
    node_id: u32,
    rejected_payload_sha256: [u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"HEXCORE:COWS:NOCTURNAL:CTX");
    hasher.update(&context_sha256);
    hasher.update(&node_id.to_le_bytes());
    hasher.update(&rejected_payload_sha256);
    hasher.finalize()
}

fn hash_token_u32(tag: &[u8], payload: &[u8]) -> u32 {
    let mut hasher = Sha256Hasher::new();
    hasher.update(b"HEXCORE:COWS:TOK:");
    hasher.update(tag);
    hasher.update(b":");
    hasher.update(payload);
    let digest = hasher.finalize();
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

fn extract_nocturnal_tokens(branch: &CowsRejectedBranch, canonical_payload: &str) -> Vec<u32> {
    let mut tokens = Vec::new();
    tokens.push(hash_token_u32(b"dialect", branch.dialect.as_bytes()));
    if let Some(tool) = &branch.tool_name {
        tokens.push(hash_token_u32(b"tool", tool.as_bytes()));
    } else {
        tokens.push(hash_token_u32(b"tool", b"text"));
    }
    for slot in &branch.ungrounded_slots {
        tokens.push(hash_token_u32(b"slot", slot.as_bytes()));
    }
    for reason in &branch.failure_reasons {
        tokens.push(hash_token_u32(b"reason", reason.as_bytes()));
    }
    for word in
        canonical_payload.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '/')
    {
        if !word.is_empty() {
            tokens.push(hash_token_u32(b"lex", word.as_bytes()));
        }
    }
    tokens
}
