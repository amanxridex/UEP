//! Adversarial Security Regression Suite for UEP Quantum Guard.
//!
//! Tests active downgrade attacks, forged ML-DSA/SLH-DSA/Hybrid keys and signatures,
//! corrupted ML-KEM ciphertexts, AEAD replay and epoch overflow, tampered AST plan
//! digests, write replay, encrypted persistent reference tampering & key rotation,
//! tampered Merkle audit proofs, and experimental privacy accounting bounds.

use std::collections::{BTreeMap, BTreeSet};

use uep_core::ast::Effect;
use uep_core::authority::{canonical_plan_digest, AuthorityGrantSpec, ExecutionAuthority};
use uep_core::budget::BudgetSpec;
use uep_core::error::ErrorCode;
#[cfg(feature = "experimental-privacy")]
use uep_core::experimental_privacy::{
    dp_noisy_count, DpPrivacyAccountant, SelectiveRecordCommitment,
};
use uep_core::parser::parse_program;
use uep_core::quantum::{
    begin_client_handshake, client_finish_handshake, run_in_memory_handshake,
    server_accept_handshake, AlgorithmId, CryptoPolicy, EphemeralKemSecret, IdentityKeyPair,
    KemScheme, ReplayCache, SecurityProfile, SignatureScheme,
};
use uep_core::receipts::{
    commit_inputs, commit_output, AuthDecision, CapabilityAttestation, ExecutionReceipt,
    MerkleAuditLog, ReceiptIssueSpec, ReceiptOutcome, ReceiptResources,
};
use uep_core::refs::{ReferenceManager, ReferencePolicy};
use uep_core::security::Principal;
use uep_core::value::{TableData, Value};

#[test]
fn all_pq_and_hybrid_handshakes_and_channel_roundtrip() {
    let cases = [
        (SecurityProfile::ClassicalBaseline, CryptoPolicy::classical_benchmark_only()),
        (SecurityProfile::PqStandard, CryptoPolicy::pq_default()),
        (SecurityProfile::PqHybrid, CryptoPolicy {
            allowed_profiles: vec![SecurityProfile::PqHybrid],
            required_min_profile: SecurityProfile::PqHybrid,
            ..CryptoPolicy::pq_default()
        }),
        (SecurityProfile::PqHighAssurance, CryptoPolicy::pq_high_assurance()),
    ];

    for (expected_prof, policy) in cases {
        let cli_id = IdentityKeyPair::generate(expected_prof.signature_scheme()).unwrap();
        let srv_id = IdentityKeyPair::generate(expected_prof.signature_scheme()).unwrap();
        let (mut cli, mut srv, hs_bytes) = run_in_memory_handshake(
            "client_1",
            "tenant_x",
            &cli_id,
            &srv_id,
            policy.clone(),
            policy,
        )
        .unwrap();
        assert_eq!(cli.profile, expected_prof);
        assert_eq!(srv.profile, expected_prof);
        assert!(hs_bytes > 0);

        // Encrypt c2s -> s2c and decrypt
        let ct = cli.seal(b"confidential IP query payload").unwrap();
        let pt = srv.open(&ct).unwrap();
        assert_eq!(pt, b"confidential IP query payload");

        // Replay must be rejected
        assert_eq!(srv.open(&ct).unwrap_err().code, ErrorCode::ReplayDetected);

        // Bitflip tampering must fail AEAD auth tag
        let mut ct2 = cli.seal(b"second frame").unwrap();
        let last = ct2.len() - 1;
        ct2[last] ^= 0x01;
        assert_eq!(srv.open(&ct2).unwrap_err().code, ErrorCode::CryptographicError);

        // Forward-secret epoch rekey
        assert_eq!(cli.rekey(true).unwrap(), 1);
        assert_eq!(srv.rekey(false).unwrap(), 1);
        let ct_ep1 = cli.seal(b"post-rekey secret").unwrap();
        assert_eq!(srv.open(&ct_ep1).unwrap(), b"post-rekey secret");
    }
}

#[test]
fn slh_dsa_hash_based_signatures_and_corrupted_input_rejection() {
    let sk = IdentityKeyPair::generate(SignatureScheme::SlhDsaShake128f).unwrap();
    let pk = sk.public_key();
    let msg = b"UEP FIPS-205 policy root anchor";
    let mut sig = sk.sign(msg).unwrap();
    assert!(pk.verify(msg, &sig).is_ok());

    sig.bytes[10] ^= 0xff;
    assert_eq!(pk.verify(msg, &sig).unwrap_err().code, ErrorCode::Unauthenticated);

    // Wrong length ML-DSA and ML-KEM inputs fail cleanly without panic
    let mut bad_sig = sig.clone();
    bad_sig.bytes.truncate(12);
    assert_eq!(
        pk.verify(msg, &bad_sig).unwrap_err().code,
        ErrorCode::CryptographicError
    );

    let eph = EphemeralKemSecret::generate(KemScheme::MlKem768).unwrap();
    let mut pub_k = eph.public_key();
    pub_k.bytes.truncate(100);
    assert_eq!(
        pub_k.encapsulate().unwrap_err().code,
        ErrorCode::CryptographicError
    );
}

#[test]
fn downgrade_prevention_and_emergency_algorithm_revocation() {
    let mut policy = CryptoPolicy::pq_default();
    // Emergency revocation of ML-KEM-768 disables PqStandard & PqHybrid, forcing PqHighAssurance
    policy.revoke_algorithm(AlgorithmId::MlKem768);
    assert!(!policy.is_profile_valid(SecurityProfile::PqStandard));
    assert!(!policy.is_profile_valid(SecurityProfile::PqHybrid));
    assert!(policy.is_profile_valid(SecurityProfile::PqHighAssurance));

    let sel = policy
        .negotiate(
            &[SecurityProfile::PqStandard, SecurityProfile::PqHighAssurance],
            SecurityProfile::PqStandard,
        )
        .unwrap();
    assert_eq!(sel, SecurityProfile::PqHighAssurance);

    // Offering only Classical or revoked PqStandard fails closed with DowngradeRejected
    let err = policy
        .negotiate(
            &[SecurityProfile::ClassicalBaseline, SecurityProfile::PqStandard],
            SecurityProfile::ClassicalBaseline,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::DowngradeRejected);

    // Handshake clock skew & replay protection check
    let mut replay = ReplayCache::default();
    let cli = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let srv = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let (mut hello, _p) =
        begin_client_handshake("c1", "t1", &cli, CryptoPolicy::pq_default()).unwrap();
    assert!(server_accept_handshake(
        &hello,
        "srv",
        &srv,
        None,
        &CryptoPolicy::pq_default(),
        &mut replay,
    )
    .is_ok());
    // Replaying exact same ClientHello nonce fails with ReplayDetected
    assert_eq!(
        server_accept_handshake(
            &hello,
            "srv",
            &srv,
            None,
            &CryptoPolicy::pq_default(),
            &mut replay,
        )
        .unwrap_err()
        .code,
        ErrorCode::ReplayDetected
    );
    // Manipulated future timestamp fails skew validation
    hello.timestamp_unix += 9_999;
    assert_eq!(
        server_accept_handshake(
            &hello,
            "srv",
            &srv,
            None,
            &CryptoPolicy::pq_default(),
            &mut replay,
        )
        .unwrap_err()
        .code,
        ErrorCode::Unauthenticated
    );
}

#[test]
fn forged_execution_authority_and_plan_substitution_rejected() {
    let trusted_issuer = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let attacker = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();

    let honest_script = r#"return read memdb.query(table="users") | limit(5)"#;
    let injected_script = r#"return read memdb.query(table="users") | limit(9999)"#;
    let prog_honest = parse_program(honest_script).unwrap();
    let prog_injected = parse_program(injected_script).unwrap();

    let mut auth = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "r1".into(),
            client_id: "c1".into(),
            tenant_id: "t1".into(),
            plan_digest: canonical_plan_digest(&prog_honest),
            authorized_providers: ["memdb"].iter().map(|s| s.to_string()).collect(),
            permitted_capabilities: ["memdb.query"].iter().map(|s| s.to_string()).collect(),
            allow_read: true,
            allow_write: false,
            data_scopes: ["memdb:read"].iter().map(|s| s.to_string()).collect(),
            ref_scopes: BTreeSet::new(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            ttl_secs: 60,
            policy_version: 2,
        },
        &trusted_issuer,
    )
    .unwrap();

    // Modified AST script is rejected immediately
    assert_eq!(
        auth.verify_for_program(
            &trusted_issuer.public_key(),
            2,
            "c1",
            "t1",
            &prog_injected,
            |_| vec!["memdb:read".into()],
            &BudgetSpec::default(),
            None,
        )
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );

    // Self-minted signature by attacker is rejected even with matching digest
    let evil_auth = ExecutionAuthority::issue(
        AuthorityGrantSpec {
            request_id: "r2".into(),
            client_id: "c1".into(),
            tenant_id: "t1".into(),
            plan_digest: canonical_plan_digest(&prog_injected),
            authorized_providers: ["memdb"].iter().map(|s| s.to_string()).collect(),
            permitted_capabilities: ["memdb.query"].iter().map(|s| s.to_string()).collect(),
            allow_read: true,
            allow_write: true,
            data_scopes: ["memdb:read"].iter().map(|s| s.to_string()).collect(),
            ref_scopes: BTreeSet::new(),
            max_budget: BudgetSpec::default(),
            requires_approval: false,
            approved_by: None,
            ttl_secs: 60,
            policy_version: 2,
        },
        &attacker,
    )
    .unwrap();
    assert_eq!(
        evil_auth
            .verify_for_program(
                &trusted_issuer.public_key(),
                2,
                "c1",
                "t1",
                &prog_injected,
                |_| vec![],
                &BudgetSpec::default(),
                None,
            )
            .unwrap_err()
            .code,
        ErrorCode::Unauthenticated
    );

    // Budget inflation or stale policy version fails closed
    auth.policy_version = 1;
    assert_eq!(
        auth.verify_for_program(
            &trusted_issuer.public_key(),
            2,
            "c1",
            "t1",
            &prog_honest,
            |_| vec![],
            &BudgetSpec::default(),
            None,
        )
        .unwrap_err()
        .code,
        ErrorCode::Unauthenticated
    );

    // Wire roundtrip check
    let encoded = evil_auth.encode();
    let decoded = ExecutionAuthority::decode(&encoded).unwrap();
    assert_eq!(decoded, evil_auth);
}

#[test]
fn encrypted_persistent_refs_and_key_rotation_and_merkle_receipts() {
    let rm = ReferenceManager::new_encrypted(ReferencePolicy::quantum_protected());
    let alice = Principal {
        id: "alice".into(),
        tenant: "tenant_alpha".into(),
        scopes: ["dataset:read"].iter().map(|s| s.to_string()).collect(),
        budget_ceiling: BudgetSpec::default(),
    };
    let mallory = Principal {
        id: "mallory".into(),
        tenant: "tenant_beta".into(),
        scopes: ["dataset:read"].iter().map(|s| s.to_string()).collect(),
        budget_ceiling: BudgetSpec::default(),
    };

    let tbl = Value::Table(TableData::new(
        vec!["id".into(), "country".into()],
        vec![
            vec![Value::Int(1), Value::Text("DE".into())],
            vec![Value::Int(2), Value::Text("IN".into())],
        ],
    ));
    let handle = rm
        .store(
            &alice,
            "sess1",
            tbl,
            ["dataset:read"].iter().map(|s| s.to_string()).collect(),
            Some(120),
        )
        .unwrap();

    // Snapshot commitment verifies for owner; cross-tenant denied
    let snap1 = rm.verify_snapshot_commitment(&alice, &handle.id).unwrap();
    assert_eq!(
        rm.resolve(&mallory, &handle.id).unwrap_err().code,
        ErrorCode::PermissionDenied
    );

    // Rotate master encryption key -> old ciphertext re-encrypted cleanly, snapshot commitment preserved
    let epoch = rm.rotate_master_key().unwrap();
    assert_eq!(epoch, 2);
    let snap2 = rm.verify_snapshot_commitment(&alice, &handle.id).unwrap();
    assert_eq!(snap1, snap2);

    // ExecutionReceipt + Merkle inclusion proof verification & tamper rejection
    let signer = IdentityKeyPair::generate(SignatureScheme::HybridEd25519MlDsa65).unwrap();
    let mut log = MerkleAuditLog::default();
    let in_c = commit_inputs(&BTreeMap::new()).unwrap();
    let out_c = commit_output(Some(&Value::Int(42)), None).unwrap();
    let r1 = ExecutionReceipt::issue(
        ReceiptIssueSpec {
            execution_id: "e1".into(),
            request_id: "r1".into(),
            plan_digest: [0x11; 48],
            capabilities_used: vec![CapabilityAttestation {
                cap_id: "math.sum".into(),
                cap_digest: "d1".into(),
                effect: Effect::Read,
                provider_id: "math".into(),
            }],
            authorization_decision: AuthDecision::Allowed,
            authority_digest: Some([0x22; 48]),
            input_commitment: in_c,
            output_commitment: out_c,
            provider_identities: vec!["math".into()],
            outcome: ReceiptOutcome::Succeeded,
            error_code: None,
            resources: ReceiptResources {
                ops_executed: 1,
                elapsed_ms: 2,
                input_bytes: 20,
                output_bytes: 9,
                approx_output_tokens: 2,
                refs_created: 0,
            },
            policy_version: 1,
            started_at_ms: 1000,
            completed_at_ms: 1002,
        },
        &signer,
    )
    .unwrap();
    let idx = log.append_verified(&r1, &signer.public_key()).unwrap();
    let root = log.root();
    let proof = log.inclusion_proof(idx).unwrap();
    assert!(MerkleAuditLog::verify_inclusion(&root, &r1, &proof).is_ok());

    let mut tampered = r1.clone();
    tampered.outcome = ReceiptOutcome::Failed;
    assert_eq!(
        MerkleAuditLog::verify_inclusion(&root, &tampered, &proof)
            .unwrap_err()
            .code,
        ErrorCode::CryptographicError
    );
    assert_eq!(
        tampered.verify(&signer.public_key()).unwrap_err().code,
        ErrorCode::Unauthenticated
    );
    let _ = client_finish_handshake; // keep import clean if referenced
}

#[cfg(feature = "experimental-privacy")]
#[test]
fn experimental_privacy_commitments_and_dp_budget() {
    let mut row = BTreeMap::new();
    row.insert("attorney".into(), "Dr. Elena Weber".into());
    row.insert("jurisdiction".into(), "DE".into());
    let (comm, salts) = SelectiveRecordCommitment::commit_record(&row).unwrap();
    assert!(comm.verify_revealed_field("jurisdiction", "DE", &salts["jurisdiction"]));
    assert!(!comm.verify_revealed_field("jurisdiction", "US", &salts["jurisdiction"]));

    let mut acct = DpPrivacyAccountant::new(1.0).unwrap();
    let n1 = dp_noisy_count(1000, 0.5, &mut acct).unwrap();
    assert!(n1 >= 0.0);
    assert!(dp_noisy_count(1000, 0.5, &mut acct).is_ok());
    assert_eq!(
        dp_noisy_count(1000, 0.2, &mut acct).unwrap_err().code,
        ErrorCode::BudgetExceeded
    );
}

#[test]
fn persistent_replay_crash_recovery_refs_and_merkle_consistency_anti_truncation() {
    use uep_core::quantum::{current_unix_secs, os_random_32, PersistentReplayLog};
    use uep_core::receipts::PersistedAuditCheckpoint;

    let tmp_dir = std::env::temp_dir().join(format!(
        "uep_p3_secgate_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Replay protection across simulated process restarts
    let wal_path = tmp_dir.join("replay.wal");
    let nonce1 = os_random_32().unwrap();
    let exp = current_unix_secs() + 300;
    {
        let mut rpl = PersistentReplayLog::open(&wal_path).unwrap();
        rpl.check_and_record(nonce1, exp).unwrap();
        assert_eq!(rpl.active_count(), 1);
    }
    // Simulated restart: reopen from disk
    {
        let mut rpl2 = PersistentReplayLog::open(&wal_path).unwrap();
        assert_eq!(
            rpl2.check_and_record(nonce1, exp).unwrap_err().code,
            ErrorCode::ReplayDetected
        );
        rpl2.compact().unwrap();
        assert_eq!(rpl2.active_count(), 1);
    }

    // 2. Durable encrypted reference recovery + revocation + key rotation across crash/restart
    let alice = Principal {
        id: "alice".into(),
        tenant: "tenant_a".into(),
        scopes: ["dataset:read"].iter().map(|s| s.to_string()).collect(),
        budget_ceiling: BudgetSpec::default(),
    };
    let vault_dir = tmp_dir.join("refs_vault");
    let (id_keep, id_revoke);
    {
        let rm = ReferenceManager::open_persistent(&vault_dir, ReferencePolicy::quantum_protected())
            .unwrap();
        let t1 = Value::Table(TableData::new(
            vec!["k".into()],
            vec![vec![Value::Int(101)]],
        ));
        let t2 = Value::Table(TableData::new(
            vec!["k".into()],
            vec![vec![Value::Int(202)]],
        ));
        id_keep = rm
            .store(
                &alice,
                "s1",
                t1,
                ["dataset:read"].iter().map(|s| s.to_string()).collect(),
                Some(120),
            )
            .unwrap()
            .id;
        id_revoke = rm
            .store(
                &alice,
                "s1",
                t2,
                ["dataset:read"].iter().map(|s| s.to_string()).collect(),
                Some(120),
            )
            .unwrap()
            .id;
        assert_eq!(rm.rotate_master_key().unwrap(), 2);
        rm.revoke_ref(&id_revoke);
    }
    // Reopen persisted vault cleanly -> encrypted keep succeeds under epoch 2, revoked stays blocked
    {
        let rm2 = ReferenceManager::open_persistent(&vault_dir, ReferencePolicy::quantum_protected())
            .unwrap();
        let (val, _, _) = rm2.resolve(&alice, &id_keep).unwrap();
        assert_eq!(val.row_count(), 1);
        assert!(rm2.verify_snapshot_commitment(&alice, &id_keep).is_ok());
        assert_eq!(
            rm2.resolve(&alice, &id_revoke).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
    }

    // 3. RFC 6962 Merkle Consistency Proofs + Anti-Truncation Checkpoint across trees sizes 1..7
    let signer = IdentityKeyPair::generate(SignatureScheme::MlDsa65).unwrap();
    let mut log = MerkleAuditLog::default();
    let in_c = commit_inputs(&BTreeMap::new()).unwrap();
    let mut roots = Vec::new();
    let mut all_recs = Vec::new();
    for i in 0..7usize {
        let out_c = commit_output(Some(&Value::Int(i as i64)), None).unwrap();
        let r = ExecutionReceipt::issue(
            ReceiptIssueSpec {
                execution_id: format!("ex_{}", i),
                request_id: format!("rq_{}", i),
                plan_digest: [0x33; 48],
                capabilities_used: Vec::new(),
                authorization_decision: AuthDecision::Allowed,
                authority_digest: None,
                input_commitment: in_c,
                output_commitment: out_c,
                provider_identities: vec!["memdb".into()],
                outcome: ReceiptOutcome::Succeeded,
                error_code: None,
                resources: ReceiptResources {
                    ops_executed: 1,
                    elapsed_ms: 1,
                    input_bytes: 10,
                    output_bytes: 8,
                    approx_output_tokens: 1,
                    refs_created: 0,
                },
                policy_version: 1,
                started_at_ms: 1000,
                completed_at_ms: 1001,
            },
            &signer,
        )
        .unwrap();
        log.append_verified(&r, &signer.public_key()).unwrap();
        roots.push(log.root());
        all_recs.push(r);
    }

    // Verify all inclusion proofs & pairwise consistency proofs
    for new_sz in 1..=7 {
        for old_sz in 1..=new_sz {
            let mut sub_log = MerkleAuditLog::default();
            for rec in &all_recs[..new_sz] {
                sub_log.append_verified(rec, &signer.public_key()).unwrap();
            }
            let cp = sub_log.consistency_proof(old_sz, new_sz).unwrap();
            assert!(
                MerkleAuditLog::verify_consistency(
                    old_sz,
                    &roots[old_sz - 1],
                    new_sz,
                    &roots[new_sz - 1],
                    &cp,
                )
                .is_ok(),
                "consistency failed for old_sz={} new_sz={}",
                old_sz,
                new_sz
            );
            // Tampering old root must fail
            let mut bad_root = roots[old_sz - 1];
            bad_root[0] ^= 0xAA;
            assert_eq!(
                MerkleAuditLog::verify_consistency(
                    old_sz,
                    &bad_root,
                    new_sz,
                    &roots[new_sz - 1],
                    &cp,
                )
                .unwrap_err()
                .code,
                ErrorCode::CryptographicError
            );
        }
    }

    let ckpt_path = tmp_dir.join("audit_ckpt.bin");
    PersistedAuditCheckpoint::save_atomic(&ckpt_path, &log).unwrap();
    assert!(PersistedAuditCheckpoint::load_and_verify_against(&ckpt_path, &log).is_ok());

    // Simulated truncated log (length 3 vs checkpoint 7) MUST be rejected
    let mut truncated_log = MerkleAuditLog::default();
    for rec in &all_recs[..3] {
        truncated_log.append_verified(rec, &signer.public_key()).unwrap();
    }
    assert_eq!(
        PersistedAuditCheckpoint::load_and_verify_against(&ckpt_path, &truncated_log)
            .unwrap_err()
            .code,
        ErrorCode::CryptographicError
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
