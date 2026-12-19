#![forbid(unsafe_code)]

//! Room 1 Frozen-Proof unit + deterministic property-based oracle tests for `HX1-H3`:
//! - Span-inclusion proof verification and rejection of fabricated quotes.
//! - Fixed-point `Q0.16` local-first Value-of-Computation gate (`VocNetGateDecision`).
//! - Paraconsistent bitemporal Aletheia lattice: Tier 1 > Tier 3 supersession, same-tier
//!   `valid_from` + `supersedes` invalidation, deterministic `Contested` witnesses,
//!   100% permutation commutativity, and duplicate idempotence.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use hexcore_kernel::aletheia::{
    ClaimTriple, DEFAULT_VOC_NET_THRESHOLD_Q16, ResolutionOutcome, SourceTier, SpanInclusionProof,
    VerifiedClaimCandidate, VocNetGateDecision, VocNetGateInput, decide_voc_net_gate,
    evaluate_voc_net_gate, resolve_claim_groups, resolve_claims, verify_span_inclusion,
};
use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::epistemic::{EpistemicStatus, Q16_ONE};

/// Deterministic SplitMix64 PRNG for zero-dependency `#![no_std]`-compatible property tests.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        let len = slice.len();
        if len < 2 {
            return;
        }
        for i in (1..len).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }
}

struct ClaimSpec<'a> {
    doc: &'a [u8],
    quote: &'a str,
    subject: &'a str,
    predicate: &'a str,
    object: &'a str,
    tier: SourceTier,
    valid_from: u64,
    valid_to: Option<u64>,
    observed_at: u64,
    source_id: &'a str,
    supersedes: bool,
}

fn anchored_claim(spec: ClaimSpec<'_>) -> VerifiedClaimCandidate {
    let digest = sha256_digest(spec.doc);
    let doc_str = core::str::from_utf8(spec.doc).expect("utf8 doc");
    let offset = doc_str.find(spec.quote).expect("quote present in doc");
    let proof = SpanInclusionProof {
        doc_sha256: digest,
        byte_offset: u32::try_from(offset).expect("offset fits u32"),
        byte_len: u32::try_from(spec.quote.len()).expect("len fits u32"),
    };
    VerifiedClaimCandidate {
        triple: ClaimTriple::new(spec.subject, spec.predicate, spec.object),
        tier: spec.tier,
        valid_from: spec.valid_from,
        valid_to: spec.valid_to,
        observed_at: spec.observed_at,
        source_id: String::from(spec.source_id),
        verbatim_quote: String::from(spec.quote),
        span_proof: proof,
        supersedes: spec.supersedes,
    }
    .into_verified(spec.doc, digest)
    .expect("anchored claim verifies")
}

#[test]
fn span_inclusion_accepts_exact_quote_and_rejects_fabricated_or_tampered_spans() {
    let doc = b"{\"model\":\"deepseek-v4p1-flash-1214\",\"context_length\":131072}";
    let digest = sha256_digest(doc);
    let quote = "\"context_length\":131072";
    let offset = core::str::from_utf8(doc)
        .unwrap()
        .find(quote)
        .expect("quote exists");
    let valid_proof = SpanInclusionProof {
        doc_sha256: digest,
        byte_offset: u32::try_from(offset).unwrap(),
        byte_len: u32::try_from(quote.len()).unwrap(),
    };

    assert!(verify_span_inclusion(doc, quote, &valid_proof, digest));

    // Fabricated quote with same byte length must fail.
    let fabricated_same_len = "\"context_length\":262144";
    assert_eq!(fabricated_same_len.len(), quote.len());
    assert!(!verify_span_inclusion(
        doc,
        fabricated_same_len,
        &valid_proof,
        digest
    ));

    // Off-by-one byte offset must fail.
    let shifted = SpanInclusionProof {
        byte_offset: valid_proof.byte_offset + 1,
        ..valid_proof
    };
    assert!(!verify_span_inclusion(doc, quote, &shifted, digest));

    // Wrong document SHA-256 must fail.
    let mut bad_digest = digest;
    bad_digest[0] ^= 0xFF;
    assert!(!verify_span_inclusion(doc, quote, &valid_proof, bad_digest));

    // Out-of-bounds and u32::MAX overflow spans must fail without panic.
    let overflow_proof = SpanInclusionProof {
        doc_sha256: digest,
        byte_offset: u32::MAX,
        byte_len: 16,
    };
    assert!(!verify_span_inclusion(
        doc,
        "0123456789abcdef",
        &overflow_proof,
        digest
    ));

    // Empty quote / zero-length span must never verify.
    let zero_proof = SpanInclusionProof {
        doc_sha256: digest,
        byte_offset: 0,
        byte_len: 0,
    };
    assert!(!verify_span_inclusion(doc, "", &zero_proof, digest));
}

#[test]
fn property_span_inclusion_rejects_random_fabrications_and_accepts_true_slices() {
    let mut rng = SplitMix64(0xA1E7_4E1A_59A0_0001);
    for case in 0..256usize {
        let doc_string = format!(
            "case={case};primary=val_{};meta={};tail=end_{}",
            rng.next_u64() % 10_000,
            rng.next_u64() % 99_999,
            rng.next_u64() % 777
        );
        let doc = doc_string.as_bytes();
        let digest = sha256_digest(doc);

        let start = rng.gen_range(doc.len() - 1);
        let max_len = doc.len() - start;
        let len = 1 + rng.gen_range(max_len);
        let quote = &doc_string[start..start + len];

        let proof = SpanInclusionProof {
            doc_sha256: digest,
            byte_offset: u32::try_from(start).unwrap(),
            byte_len: u32::try_from(len).unwrap(),
        };
        assert!(verify_span_inclusion(doc, quote, &proof, digest));

        // Flip one ASCII byte in quote to synthesize a fabricated quote of identical length.
        let mut forged = quote.as_bytes().to_vec();
        forged[0] = if forged[0] == b'X' { b'Y' } else { b'X' };
        let forged_str = core::str::from_utf8(&forged).unwrap();
        assert!(!verify_span_inclusion(doc, forged_str, &proof, digest));
    }
}

#[test]
fn voc_net_gate_checks_local_realms_freshness_before_external_probe() {
    // 1. Fresh local hit short-circuits even when uncertainty, utility, and permission are maximal.
    let fresh = VocNetGateInput {
        local_fresh_hit: true,
        local_age_s: 45,
        local_ttl_s: 3_600,
        epistemic_uncertainty_q16: Q16_ONE,
        expected_utility_q16: Q16_ONE,
        probe_cost_q16: 0,
        min_voc_threshold_q16: DEFAULT_VOC_NET_THRESHOLD_Q16,
        network_permitted: true,
    };
    let fresh_out = evaluate_voc_net_gate(&fresh);
    assert_eq!(fresh_out.decision, VocNetGateDecision::LocalCacheHit);
    assert_eq!(fresh_out.local_ttl_remaining_s, 3_555);
    assert_eq!(
        decide_voc_net_gate(&fresh),
        VocNetGateDecision::LocalCacheHit
    );

    // 2. Expired local TTL + high VoC + network permitted => ExternalProbeWarranted.
    let stale_high_voc = VocNetGateInput {
        local_age_s: 3_600,
        probe_cost_q16: 4_096,
        ..fresh
    };
    let probe_out = evaluate_voc_net_gate(&stale_high_voc);
    assert_eq!(
        probe_out.decision,
        VocNetGateDecision::ExternalProbeWarranted
    );
    assert!(probe_out.net_voc_q16 >= DEFAULT_VOC_NET_THRESHOLD_Q16);

    // 3. Low uncertainty or high probe cost => AbstainLowVoc.
    let low_uncertainty = VocNetGateInput {
        local_fresh_hit: false,
        epistemic_uncertainty_q16: 4_000,
        expected_utility_q16: 32_768,
        probe_cost_q16: 500,
        min_voc_threshold_q16: DEFAULT_VOC_NET_THRESHOLD_Q16,
        network_permitted: true,
        ..VocNetGateInput::default()
    };
    assert_eq!(
        decide_voc_net_gate(&low_uncertainty),
        VocNetGateDecision::AbstainLowVoc
    );

    // 4. Policy disallows network => AbstainLowVoc even on high VoC.
    let denied = VocNetGateInput {
        network_permitted: false,
        ..stale_high_voc
    };
    assert_eq!(
        decide_voc_net_gate(&denied),
        VocNetGateDecision::AbstainLowVoc
    );
}

#[test]
fn property_voc_net_gate_is_overflow_free_and_strictly_local_first() {
    let mut rng = SplitMix64(0xB0C4_E7A0_1234_5678);
    for _ in 0..512 {
        let local_fresh_hit = (rng.next_u64() & 1) == 1;
        let local_age_s = rng.next_u64() % 10_000;
        let local_ttl_s = rng.next_u64() % 10_000;
        let epistemic_uncertainty_q16 = (rng.next_u64() % 65_536) as u16;
        let expected_utility_q16 = (rng.next_u64() % 65_536) as u16;
        let probe_cost_q16 = (rng.next_u64() % 65_536) as u16;
        let min_voc_threshold_q16 = (rng.next_u64() % 65_536) as u16;
        let network_permitted = (rng.next_u64() & 1) == 1;

        let input = VocNetGateInput {
            local_fresh_hit,
            local_age_s,
            local_ttl_s,
            epistemic_uncertainty_q16,
            expected_utility_q16,
            probe_cost_q16,
            min_voc_threshold_q16,
            network_permitted,
        };
        let out = evaluate_voc_net_gate(&input);
        assert!(out.evoi_q16 <= epistemic_uncertainty_q16);
        assert!(out.evoi_q16 <= expected_utility_q16);
        assert!(out.net_voc_q16 <= out.evoi_q16);
        if local_fresh_hit && local_age_s < local_ttl_s {
            assert_eq!(out.decision, VocNetGateDecision::LocalCacheHit);
            assert_eq!(out.local_ttl_remaining_s, local_ttl_s - local_age_s);
        } else if !network_permitted {
            assert_eq!(out.decision, VocNetGateDecision::AbstainLowVoc);
        }
    }
}

#[test]
fn lattice_tier1_supersedes_stale_tier3_regardless_of_order() {
    let doc_primary = b"official release: deepseek-v4p1-flash-1214 context=131072";
    let doc_web = b"blog rumor: deepseek-v4p1-flash-1214 context=32768";

    let tier1 = anchored_claim(ClaimSpec {
        doc: doc_primary,
        quote: "context=131072",
        subject: "deepseek-v4p1-flash-1214",
        predicate: "context_length",
        object: "131072",
        tier: SourceTier::PrimaryAuthority,
        valid_from: 1_700_000_100,
        valid_to: None,
        observed_at: 1_700_000_200,
        source_id: "https://api.example.invalid/v1/models",
        supersedes: false,
    });
    let tier3 = anchored_claim(ClaimSpec {
        doc: doc_web,
        quote: "context=32768",
        subject: "deepseek-v4p1-flash-1214",
        predicate: "context_length",
        object: "32768",
        tier: SourceTier::SecondaryWeb,
        valid_from: 1_700_000_500,
        valid_to: None,
        observed_at: 1_700_000_600,
        source_id: "https://blog.example.invalid/post",
        supersedes: false,
    });

    let ab = resolve_claims(&[tier1.clone(), tier3.clone()], 1_700_001_000);
    let ba = resolve_claims(&[tier3, tier1], 1_700_001_000);
    assert_eq!(ab, ba);

    match ab {
        ResolutionOutcome::Warranted(fact) => {
            assert_eq!(fact.triple.object, "131072");
            assert_eq!(fact.tier, SourceTier::PrimaryAuthority);
            assert_eq!(fact.status, EpistemicStatus::Verified);
            assert_eq!(fact.invalidated_witnesses.len(), 1);
            assert_eq!(fact.invalidated_witnesses[0].triple.object, "32768");
            assert_eq!(
                fact.invalidated_witnesses[0].status,
                EpistemicStatus::Invalidated
            );
        }
        other => panic!("expected Warranted, got {other:?}"),
    }
}

#[test]
fn lattice_same_tier_newer_valid_from_with_supersedes_invalidates_older() {
    let doc_old = b"v1 paper: arXiv:2611.41696 reports latency_ms=42";
    let doc_erratum = b"v2 erratum: arXiv:2611.41696 reports latency_ms=19";

    let older = anchored_claim(ClaimSpec {
        doc: doc_old,
        quote: "latency_ms=42",
        subject: "arXiv:2611.41696",
        predicate: "latency_ms",
        object: "42",
        tier: SourceTier::PeerReviewed,
        valid_from: 1_000,
        valid_to: None,
        observed_at: 1_010,
        source_id: "https://arxiv.org/abs/2611.41696v1",
        supersedes: false,
    });
    let newer_erratum = anchored_claim(ClaimSpec {
        doc: doc_erratum,
        quote: "latency_ms=19",
        subject: "arXiv:2611.41696",
        predicate: "latency_ms",
        object: "19",
        tier: SourceTier::PeerReviewed,
        valid_from: 2_000,
        valid_to: None,
        observed_at: 2_010,
        source_id: "https://arxiv.org/abs/2611.41696v2",
        supersedes: true,
    });

    let r1 = resolve_claims(&[older.clone(), newer_erratum.clone()], 3_000);
    let r2 = resolve_claims(&[newer_erratum, older], 3_000);
    assert_eq!(r1, r2);

    match r1 {
        ResolutionOutcome::Warranted(fact) => {
            assert_eq!(fact.triple.object, "19");
            assert_eq!(fact.invalidated_witnesses.len(), 1);
            assert_eq!(fact.invalidated_witnesses[0].triple.object, "42");
            assert_eq!(
                fact.invalidated_witnesses[0].status,
                EpistemicStatus::Invalidated
            );
        }
        other => panic!("expected Warranted, got {other:?}"),
    }
}

#[test]
fn lattice_same_tier_disagreement_without_supersedes_is_contested_and_commutative() {
    let doc_a = b"paper A: parameter_count=16B";
    let doc_b = b"paper B: parameter_count=32B";

    let c_a = anchored_claim(ClaimSpec {
        doc: doc_a,
        quote: "parameter_count=16B",
        subject: "model-x",
        predicate: "parameter_count",
        object: "16B",
        tier: SourceTier::PeerReviewed,
        valid_from: 1_000,
        valid_to: None,
        observed_at: 1_001,
        source_id: "https://arxiv.org/abs/0001",
        supersedes: false,
    });
    let c_b = anchored_claim(ClaimSpec {
        doc: doc_b,
        quote: "parameter_count=32B",
        subject: "model-x",
        predicate: "parameter_count",
        object: "32B",
        tier: SourceTier::PeerReviewed,
        valid_from: 2_000,
        valid_to: None,
        observed_at: 2_001,
        source_id: "https://arxiv.org/abs/0002",
        supersedes: false,
    });

    let ab = resolve_claims(&[c_a.clone(), c_b.clone()], 5_000);
    let ba = resolve_claims(&[c_b, c_a], 5_000);
    assert_eq!(ab, ba);

    match ab {
        ResolutionOutcome::Contested(w1, w2) => {
            assert_eq!(w1.triple.object, "16B");
            assert_eq!(w2.triple.object, "32B");
            assert!(w1 < w2);
        }
        other => panic!("expected Contested, got {other:?}"),
    }
}

#[test]
fn lattice_expired_claims_are_invalidated_and_do_not_block_active_lower_tier() {
    let doc_expired = b"old spec: api_port=8000";
    let doc_active = b"mirror doc: api_port=8090";

    let expired_t1 = anchored_claim(ClaimSpec {
        doc: doc_expired,
        quote: "api_port=8000",
        subject: "clotho",
        predicate: "api_port",
        object: "8000",
        tier: SourceTier::PrimaryAuthority,
        valid_from: 100,
        valid_to: Some(500),
        observed_at: 100,
        source_id: "https://spec.example.invalid/v1",
        supersedes: false,
    });
    let active_t3 = anchored_claim(ClaimSpec {
        doc: doc_active,
        quote: "api_port=8090",
        subject: "clotho",
        predicate: "api_port",
        object: "8090",
        tier: SourceTier::SecondaryWeb,
        valid_from: 600,
        valid_to: None,
        observed_at: 610,
        source_id: "https://mirror.example.invalid/v2",
        supersedes: false,
    });

    // At t=1000, Tier 1 is expired -> invalidated; active Tier 3 resolves.
    match resolve_claims(&[expired_t1.clone(), active_t3], 1_000) {
        ResolutionOutcome::Warranted(fact) => {
            assert_eq!(fact.triple.object, "8090");
            assert_eq!(fact.invalidated_witnesses.len(), 1);
            assert_eq!(fact.invalidated_witnesses[0].triple.object, "8000");
        }
        other => panic!("expected Warranted, got {other:?}"),
    }

    // All expired -> ResolutionOutcome::Invalidated.
    assert!(matches!(
        resolve_claims(&[expired_t1], 1_000),
        ResolutionOutcome::Invalidated(w) if w.len() == 1 && w[0].status == EpistemicStatus::Invalidated
    ));
}

#[test]
fn property_lattice_is_100_percent_commutative_and_idempotent_across_random_multisets() {
    let mut rng = SplitMix64(0xA1E7_4E1A_C0DE_0003);
    let objects = ["alpha", "beta", "gamma", "delta"];
    let tiers = [
        SourceTier::PrimaryAuthority,
        SourceTier::PeerReviewed,
        SourceTier::SecondaryWeb,
    ];

    for case in 0..512usize {
        let count = 1 + rng.gen_range(12);
        let now_epoch_s = 5_000u64;
        let mut base = Vec::with_capacity(count);

        for idx in 0..count {
            let obj = objects[rng.gen_range(objects.len())];
            let tier = tiers[rng.gen_range(tiers.len())];
            let valid_from = 1_000 + (rng.next_u64() % 4_500);
            let valid_to = if rng.next_u64().is_multiple_of(5) {
                Some(valid_from + (rng.next_u64() % 2_000))
            } else {
                None
            };
            let supersedes = rng.next_u64().is_multiple_of(4);
            let quote = format!("val={obj}");
            let doc = format!("doc#{case}#{idx}:{quote}");
            let src = format!("https://src{}.example.invalid/{idx}", rng.gen_range(6));
            base.push(anchored_claim(ClaimSpec {
                doc: doc.as_bytes(),
                quote: &quote,
                subject: "entity-k",
                predicate: "attr-p",
                object: obj,
                tier,
                valid_from,
                valid_to,
                observed_at: valid_from + 1,
                source_id: &src,
                supersedes,
            }));
        }

        let canonical = resolve_claims(&base, now_epoch_s);

        // 1. Permutation commutativity across 8 independent shuffles.
        for _ in 0..8 {
            let mut permuted = base.clone();
            rng.shuffle(&mut permuted);
            assert_eq!(
                resolve_claims(&permuted, now_epoch_s),
                canonical,
                "commutativity failed on case {case}"
            );
        }

        // 2. Duplicate idempotence across duplicated + shuffled multisets.
        let mut duplicated = base.clone();
        duplicated.extend(base.iter().take((count / 2).max(1)).cloned());
        rng.shuffle(&mut duplicated);
        assert_eq!(
            resolve_claims(&duplicated, now_epoch_s),
            canonical,
            "idempotence failed on case {case}"
        );
    }
}

#[test]
fn resolve_claim_groups_partitions_predicates_commutatively() {
    let doc1 = b"p1: arch=moe";
    let doc2 = b"p2: dtype=bf16";
    let c1 = anchored_claim(ClaimSpec {
        doc: doc1,
        quote: "arch=moe",
        subject: "deepseek-v4p1",
        predicate: "arch",
        object: "moe",
        tier: SourceTier::PrimaryAuthority,
        valid_from: 100,
        valid_to: None,
        observed_at: 101,
        source_id: "https://api.example.invalid/1",
        supersedes: false,
    });
    let c2 = anchored_claim(ClaimSpec {
        doc: doc2,
        quote: "dtype=bf16",
        subject: "deepseek-v4p1",
        predicate: "dtype",
        object: "bf16",
        tier: SourceTier::PeerReviewed,
        valid_from: 100,
        valid_to: None,
        observed_at: 101,
        source_id: "https://arxiv.org/abs/2",
        supersedes: false,
    });

    // Mixed predicates return Indeterminate from single-predicate resolve_claims.
    assert_eq!(
        resolve_claims(&[c1.clone(), c2.clone()], 200),
        ResolutionOutcome::Indeterminate
    );

    let g1 = resolve_claim_groups(&[c1.clone(), c2.clone()], 200);
    let g2 = resolve_claim_groups(&[c2, c1], 200);
    assert_eq!(g1, g2);
    assert_eq!(g1.len(), 2);
}
