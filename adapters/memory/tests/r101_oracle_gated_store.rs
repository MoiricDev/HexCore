#![forbid(unsafe_code)]

//! Room-1 frozen Contract C oracle for `PersistentMemoryStore` (`adapters/memory`):
//! - Raw `append_episodic` and `stage_triple` with `EpistemicStatus::Verified` fail closed
//!   with `MemoryStoreError::UnwarrantedVerifiedWrite`.
//! - `append_verified_episodic` and `stage_verified_triple` require valid `ExecutionEvidence`
//!   (`OracleWarrantProof` + non-zero `OracleReceiptDigest` + `exit_code == 0` + non-signal
//!   negative check rejecting `>= 128` and `< 0`).
//! - `Conjectured`, digest-anchored `Observed`, and warrant-attested `Verified` records
//!   survive WAL reopen and `run_manage_consolidation` atomic compaction.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hexcore_kernel::council::sha256_digest;
use hexcore_kernel::epistemic::{
    DigestAnchor, EpistemicError, EpistemicStatus, ExecutionEvidence, OracleReceiptDigest,
    compute_oracle_warrant_digest, mint_oracle_warrant,
};
use hexcore_memory::store::{MemoryStoreError, PersistentMemoryStore};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn scratch_wal_path(tag: &str) -> (PathBuf, PathBuf) {
    let root = if Path::new("/data/tmp").is_dir() {
        PathBuf::from("/data/tmp")
    } else {
        std::env::temp_dir()
    };
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = root.join(format!(
        "hx-r101-mem-oracle-{tag}-{}-{n}",
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean prior scratch dir");
    }
    fs::create_dir_all(&dir).expect("create scratch dir");
    let wal = dir.join("memory.wal");
    (dir, wal)
}

fn sample_receipt(label: &str) -> OracleReceiptDigest {
    OracleReceiptDigest::from_command_spec(
        sha256_digest(label.as_bytes()),
        "cargo test -p hexcore-memory --locked",
    )
}

#[test]
fn forged_raw_verified_writes_fail_closed_on_episodic_and_triples() {
    let (dir, wal) = scratch_wal_path("forged-raw");
    let mut store = PersistentMemoryStore::open(&wal).expect("open store");

    let ep_err = store.append_episodic(
        "sess-forged",
        1,
        "assistant",
        "forged verified episodic payload",
        EpistemicStatus::Verified,
    );
    assert_eq!(ep_err, Err(MemoryStoreError::UnwarrantedVerifiedWrite));
    assert_eq!(store.episodic_records().len(), 0);

    let tr_err = store.stage_triple(
        "kernel",
        "discharges",
        "forged_obligation",
        1,
        EpistemicStatus::Verified,
        65_000,
        1,
    );
    assert_eq!(tr_err, Err(MemoryStoreError::UnwarrantedVerifiedWrite));
    assert_eq!(store.active_grounded_triples().len(), 0);

    // Next non-verified sequence IDs start at 1 (failed writes consumed no IDs or WAL lines).
    let obs_seq = store
        .append_episodic(
            "sess-forged",
            1,
            "user",
            "grounded observation after rejected forge",
            EpistemicStatus::Observed,
        )
        .expect("observed write succeeds");
    assert_eq!(obs_seq, 1);

    let reopened = PersistentMemoryStore::open(&wal).expect("reopen clean WAL");
    assert_eq!(reopened.episodic_records().len(), 1);
    assert_eq!(
        reopened.episodic_records()[0].status,
        EpistemicStatus::Observed
    );

    fs::remove_dir_all(&dir).expect("cleanup scratch dir");
}

#[test]
fn append_verified_episodic_and_stage_verified_triple_enforce_execution_evidence() {
    let (dir, wal) = scratch_wal_path("evidence-gate");
    let mut store = PersistentMemoryStore::open(&wal).expect("open store");

    let receipt = sample_receipt("test result: ok. 18 passed; 0 failed");

    // 1. ExecutionEvidence::mint enforces confinement, exit_code == 0, non-zero non-signal negative, and bound digest.
    assert_eq!(
        ExecutionEvidence::mint(0, 1, false, receipt),
        Err(EpistemicError::UnconfinedOracle)
    );
    assert_eq!(
        ExecutionEvidence::mint(2, 1, true, receipt),
        Err(EpistemicError::PositiveCheckFailed(2))
    );
    assert_eq!(
        ExecutionEvidence::mint(0, 0, true, receipt),
        Err(EpistemicError::VacuousFalsifiabilityCheck)
    );
    assert_eq!(
        ExecutionEvidence::mint(0, 1, true, OracleReceiptDigest::zero()),
        Err(EpistemicError::UnboundReceiptDigest)
    );
    for sig in [128, 137, 139, 143, -1, -9, -15] {
        assert_eq!(
            ExecutionEvidence::mint(sig, 1, true, receipt),
            Err(EpistemicError::SignalTerminated(sig))
        );
        assert_eq!(
            ExecutionEvidence::mint(0, sig, true, receipt),
            Err(EpistemicError::SignalTerminated(sig))
        );
    }

    // 2. Tampering fields alongside an authentic OracleWarrantProof MUST fail closed in store methods.
    let bad_exit = ExecutionEvidence {
        warrant: mint_oracle_warrant(0, 101, true, receipt).expect("mint warrant"),
        receipt,
        exit_code: 1,
        negative_exit_code: 101,
    };
    assert_eq!(
        store.append_verified_episodic("s", 1, "oracle", "bad exit", &bad_exit),
        Err(MemoryStoreError::UnwarrantedVerifiedWrite)
    );

    for bad_neg in [0, 128, 137, 139, -1, -11] {
        let tampered_neg = ExecutionEvidence {
            warrant: mint_oracle_warrant(0, 101, true, receipt).expect("mint warrant"),
            receipt,
            exit_code: 0,
            negative_exit_code: bad_neg,
        };
        assert_eq!(
            store.append_verified_episodic("s", 1, "oracle", "bad neg", &tampered_neg),
            Err(MemoryStoreError::UnwarrantedVerifiedWrite)
        );
        assert_eq!(
            store.stage_verified_triple(("a", "b", "c"), 1, 60_000, 1, &tampered_neg),
            Err(MemoryStoreError::UnwarrantedVerifiedWrite)
        );
    }

    let mismatched_receipt = ExecutionEvidence {
        warrant: mint_oracle_warrant(0, 101, true, receipt).expect("mint warrant"),
        receipt: sample_receipt("different stdout digest"),
        exit_code: 0,
        negative_exit_code: 101,
    };
    assert_eq!(
        store.append_verified_episodic("s", 1, "oracle", "mismatch", &mismatched_receipt),
        Err(MemoryStoreError::UnwarrantedVerifiedWrite)
    );
    assert_eq!(
        store.stage_verified_triple(("a", "b", "c"), 1, 60_000, 1, &mismatched_receipt),
        Err(MemoryStoreError::UnwarrantedVerifiedWrite)
    );

    // 3. Authentic ExecutionEvidence admits Verified episodic and bi-temporal triple writes.
    let valid_ev = ExecutionEvidence::mint(0, 101, true, receipt).expect("valid evidence");
    let expected_warrant_digest = compute_oracle_warrant_digest(receipt);

    let v_seq = store
        .append_verified_episodic(
            "s",
            2,
            "oracle",
            "verified contract-c theorem holds",
            &valid_ev,
        )
        .expect("verified episodic write");
    assert_eq!(v_seq, 1);

    let t_id = store
        .stage_verified_triple(
            ("contract_c", "enforces", "oracle_warrant_proof"),
            2,
            65_000,
            v_seq,
            &valid_ev,
        )
        .expect("verified triple write");
    assert_eq!(t_id, 1);

    assert_eq!(
        store.episodic_records()[0].status,
        EpistemicStatus::Verified
    );
    assert_eq!(
        store.episodic_records()[0].warrant_digest,
        Some(expected_warrant_digest)
    );
    let grounded = store.active_grounded_triples();
    assert_eq!(grounded.len(), 1);
    assert_eq!(grounded[0].status, EpistemicStatus::Verified);
    assert_eq!(grounded[0].warrant_digest, Some(expected_warrant_digest));

    fs::remove_dir_all(&dir).expect("cleanup scratch dir");
}

#[test]
fn conjectured_observed_and_verified_records_survive_wal_reopen_and_consolidation() {
    let (dir, wal) = scratch_wal_path("reopen-consolidate");
    let receipt = sample_receipt("test result: ok. 7 passed; 0 failed");
    let valid_ev = ExecutionEvidence::mint(0, 101, true, receipt).expect("valid evidence");
    let expected_warrant = compute_oracle_warrant_digest(receipt);
    let anchor = DigestAnchor {
        repo_hash: 0x51A0_CAFE_0101_0001,
        path_hash: sha256_digest(b"crates/hexcore-kernel/src/retrieval_funnel.rs"),
        pre_image: sha256_digest(b"pub struct LoopShiftFilter { ... }"),
    };

    {
        let mut store = PersistentMemoryStore::open(&wal).expect("open store");
        let v_seq = store
            .append_verified_episodic(
                "sess-persist",
                2,
                "oracle",
                "verified ville supermartingale bound",
                &valid_ev,
            )
            .expect("append verified");
        store
            .stage_verified_triple(
                ("ville_bound", "caps_fpr_bps", "500"),
                2,
                65_000,
                v_seq,
                &valid_ev,
            )
            .expect("stage verified triple");

        let obs_seq = store
            .append_observed_episodic(
                "sess-persist",
                3,
                "sensor",
                "observed lag1 anchor in retrieval_funnel",
                anchor,
            )
            .expect("append anchored observed");
        store
            .stage_observed_triple(
                ("retrieval_funnel", "defines", "LoopShiftFilter"),
                3,
                58_000,
                obs_seq,
                anchor,
            )
            .expect("stage anchored observed triple");

        let conj_seq = store
            .append_episodic(
                "sess-persist",
                8,
                "assistant",
                "conjectured council jsd threshold candidate",
                EpistemicStatus::Conjectured,
            )
            .expect("append conjectured episodic");
        store
            .stage_triple(
                "council_jsd",
                "candidate_weight",
                "half_q16",
                8,
                EpistemicStatus::Conjectured,
                20_000,
                conj_seq,
            )
            .expect("stage fresh conjectured triple");
        store
            .stage_triple(
                "stale_hypothesis",
                "claims",
                "unbounded_drift",
                1,
                EpistemicStatus::Conjectured,
                10_000,
                conj_seq,
            )
            .expect("stage stale conjectured triple");
    }

    // 1. Reopen WAL prior to consolidation: all 3 episodic records and 4 triples must load intact.
    let mut reopened = PersistentMemoryStore::open(&wal).expect("reopen before consolidation");
    assert_eq!(reopened.episodic_records().len(), 3);
    assert_eq!(reopened.all_triples().count(), 4);

    let report = reopened
        .run_manage_consolidation(10, 5)
        .expect("run manage consolidation");
    assert_eq!(report.decayed_conjectures_pruned, 1);
    assert_eq!(report.contradictions_closed, 0);

    // 2. Reopen compacted WAL: Verified warrant_digest, Observed DigestAnchor, and fresh Conjectured survive.
    let compacted = PersistentMemoryStore::open(&wal).expect("reopen compacted WAL");
    assert_eq!(compacted.episodic_records().len(), 3);
    assert_eq!(
        compacted.episodic_records()[0].status,
        EpistemicStatus::Verified
    );
    assert_eq!(
        compacted.episodic_records()[0].warrant_digest,
        Some(expected_warrant)
    );
    assert_eq!(
        compacted.episodic_records()[1].status,
        EpistemicStatus::Observed
    );
    assert_eq!(compacted.episodic_records()[1].anchor, Some(anchor));
    assert_eq!(
        compacted.episodic_records()[2].status,
        EpistemicStatus::Conjectured
    );

    let triples: Vec<_> = compacted.all_triples().collect();
    assert_eq!(triples.len(), 3);
    assert_eq!(triples[0].status, EpistemicStatus::Verified);
    assert_eq!(triples[0].warrant_digest, Some(expected_warrant));
    assert_eq!(triples[1].status, EpistemicStatus::Observed);
    assert_eq!(triples[1].anchor, Some(anchor));
    assert_eq!(triples[2].status, EpistemicStatus::Conjectured);
    assert_eq!(triples[2].subject, "council_jsd");

    // 3. On-disk raw WAL forgery (`"status":3` without warrant_digest) fails closed on open.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&wal)
            .expect("open wal for raw tamper test");
        writeln!(
            f,
            r#"{{"kind":"episodic","seq":99,"session_id":"tamper","epoch":11,"role":"assistant","status":3,"content":"disk-injected verified lie"}}"#
        )
        .expect("append forged line");
    }
    let tampered_open = PersistentMemoryStore::open(&wal);
    assert_eq!(
        tampered_open.unwrap_err(),
        MemoryStoreError::UnwarrantedVerifiedWrite
    );

    fs::remove_dir_all(&dir).expect("cleanup scratch dir");
}

#[test]
fn display_errors_and_uppercase_or_malformed_wal_hex_branches_are_enforced() {
    assert_eq!(
        MemoryStoreError::UnwarrantedVerifiedWrite.to_string(),
        "verified memory write requires valid Contract C ExecutionEvidence"
    );
    assert_eq!(
        MemoryStoreError::Io(String::from("disk full")).to_string(),
        "memory store I/O error: disk full"
    );
    assert_eq!(
        MemoryStoreError::CorruptWalLine {
            line: 7,
            detail: String::from("bad json")
        }
        .to_string(),
        "corrupt WAL record at line 7: bad json"
    );

    // 1. Mixed uppercase 'A'..'F', lowercase 'a'..'f', and '0'..'9' in both hi and lo nibbles.
    let (dir, wal) = scratch_wal_path("uppercase-hex");
    let upper_warrant = "0123456789ABCDEFabcdefA0B1C2D3E4F50A1B2C3D4E5F60718293A4B5C6D7E8";
    let upper_path = "FEDCBA9876543210fedcba9876543210A55A0FF0123456789ABCDEF012345678";
    let upper_pre = "ABCDEF0123456789abcdef0123456789CAFEBABEDEADBEEF0011223344556677";
    fs::write(
        &wal,
        format!(
            concat!(
                r#"{{"kind":"episodic","seq":1,"session_id":"u","epoch":1,"role":"oracle","status":3,"warrant_digest":"{w}","content":"upper verified"}}"#,
                "\n",
                r#"{{"kind":"episodic","seq":2,"session_id":"u","epoch":1,"role":"sensor","status":1,"anchor_repo":77,"anchor_path":"{p}","anchor_pre":"{r}","content":"upper observed"}}"#,
                "\n",
                r#"{{"kind":"triple","id":1,"subject":"s","predicate":"p","object":"o","valid_from":1,"status":3,"confidence_q16":60000,"source_seq":1,"warrant_digest":"{w}"}}"#,
                "\n"
            ),
            w = upper_warrant,
            p = upper_path,
            r = upper_pre,
        ),
    )
    .expect("write uppercase WAL");

    let store = PersistentMemoryStore::open(&wal).expect("open uppercase WAL");
    assert_eq!(store.episodic_records().len(), 2);
    let wd = store.episodic_records()[0]
        .warrant_digest
        .expect("decoded warrant");
    assert_eq!(wd[0], 0x01);
    assert_eq!(wd[5], 0xAB);
    assert_eq!(wd[6], 0xCD);
    assert_eq!(wd[7], 0xEF);
    assert_eq!(wd[8], 0xab);
    assert_eq!(wd[11], 0xA0);
    assert_eq!(wd[17], 0x0A);
    assert_eq!(wd[31], 0xE8);

    let anc = store.episodic_records()[1].anchor.expect("decoded anchor");
    assert_eq!(anc.repo_hash, 77);
    assert_eq!(anc.path_hash[0], 0xFE);
    assert_eq!(anc.pre_image[0], 0xAB);

    // 2. Invalid warrant_digest hex (wrong length, all-zero, invalid hi/lo ASCII boundaries) fails closed.
    let bad_warrants = [
        String::from("ABCD"),
        "0".repeat(64),
        format!("/{}", "a".repeat(63)),
        format!("a/{}", "a".repeat(62)),
        format!(":{}", "a".repeat(63)),
        format!("a:{}", "a".repeat(62)),
        format!("@{}", "a".repeat(63)),
        format!("a@{}", "a".repeat(62)),
        format!("G{}", "a".repeat(63)),
        format!("aG{}", "a".repeat(62)),
        format!("`{}", "a".repeat(63)),
        format!("a`{}", "a".repeat(62)),
        format!("g{}", "a".repeat(63)),
        format!("ag{}", "a".repeat(62)),
    ];
    for bad in &bad_warrants {
        fs::write(
            &wal,
            format!(
                r#"{{"kind":"episodic","seq":1,"session_id":"u","epoch":1,"role":"oracle","status":3,"warrant_digest":"{bad}","content":"bad"}}"#
            ),
        )
        .expect("write bad warrant WAL");
        assert_eq!(
            PersistentMemoryStore::open(&wal).unwrap_err(),
            MemoryStoreError::UnwarrantedVerifiedWrite,
            "expected UnwarrantedVerifiedWrite for `{bad}`"
        );
    }

    // 3. Malformed anchor fields fail closed with CorruptWalLine.
    let bad_anchors = [
        format!(
            r#"{{"kind":"episodic","seq":1,"session_id":"u","epoch":1,"role":"sensor","status":1,"anchor_repo":1,"anchor_pre":"{upper_pre}","content":"missing path"}}"#
        ),
        format!(
            r#"{{"kind":"episodic","seq":1,"session_id":"u","epoch":1,"role":"sensor","status":1,"anchor_repo":1,"anchor_path":"{upper_path}","content":"missing pre"}}"#
        ),
        format!(
            r#"{{"kind":"episodic","seq":1,"session_id":"u","epoch":1,"role":"sensor","status":1,"anchor_repo":1,"anchor_path":"ZZZZ","anchor_pre":"{upper_pre}","content":"bad path"}}"#
        ),
        format!(
            r#"{{"kind":"episodic","seq":1,"session_id":"u","epoch":1,"role":"sensor","status":1,"anchor_repo":1,"anchor_path":"{upper_path}","anchor_pre":"ZZZZ","content":"bad pre"}}"#
        ),
    ];
    for line in &bad_anchors {
        fs::write(&wal, line).expect("write bad anchor WAL");
        match PersistentMemoryStore::open(&wal) {
            Err(MemoryStoreError::CorruptWalLine { line: 1, .. }) => {}
            other => panic!("expected CorruptWalLine at line 1, got {other:?}"),
        }
    }

    fs::remove_dir_all(&dir).expect("cleanup scratch dir");
}
