mod common;

use common::{
    base_hybrid_config, build_multi_server_manifest, build_signed_proposal, gen_keypair,
    issue_bound_ticket_for_test, server_entry_for_test, sign_lock_entry_helper,
    signed_server_entry, start_lock_test_server, TestServer,
};
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    derive_bucket, encode_quarter, hash_pubkey_sha3, AnchorManifest, CommitteeSignature,
    CreatorHeartbeat, ImportAck, LockEntry, LockReceipt, MigrationCert, MigrationProposal,
    MigrationVeto, NominatedBy, ProposalInitiator, QuorumCertificate, SnapshotExport,
};
use humoco_sync_server::crypto::unix_now;
use humoco_sync_server::db::DbError;
use humoco_sync_server::lock_rotation::{LockCommitRequest, LockFreezeRequest, LockImportRequest};
use humoco_sync_server::locks::{LockBatchRequest, LockTicketRequest, TicketCallerAuth};

struct ThreeServerFixture {
    a1_sk: SigningKey,
    a2_sk: SigningKey,
    a3_sk: SigningKey,
    a4_sk: SigningKey,
    s1: TestServer,
    s2: TestServer,
    s3: TestServer,
    s4: TestServer,
    creator_sk: SigningKey,
    cosigner_sk: SigningKey,
    owner_sk: SigningKey,
    rcv_sk: SigningKey,
    manifest1: AnchorManifest,
    anchor_id: [u8; 32],
    quarter: u16,
    now: u64,
    root: LockEntry,
    child_a: LockEntry,
    _child_b: LockEntry,
}

async fn setup_three_plus_target(
    timelock_secs: Option<u64>,
    with_cosigner: bool,
) -> ThreeServerFixture {
    let (a1_sk, _, s1) = start_lock_test_server(true, timelock_secs).await;
    let (a2_sk, _, s2) = start_lock_test_server(true, timelock_secs).await;
    let (a3_sk, _, s3) = start_lock_test_server(true, timelock_secs).await;
    let (a4_sk, _, s4) = start_lock_test_server(true, timelock_secs).await;
    let creator_sk = SigningKey::from_bytes(&[11u8; 32]);
    let cosigner_sk = SigningKey::from_bytes(&[12u8; 32]);
    let owner_sk = SigningKey::from_bytes(&[13u8; 32]);
    let rcv_sk = SigningKey::from_bytes(&[14u8; 32]);
    let quarter = encode_quarter(2031, 4).unwrap();
    let now = unix_now();

    let e1 = server_entry_for_test(&s1, &a1_sk, NominatedBy::Creator);
    let e2 = server_entry_for_test(&s2, &a2_sk, NominatedBy::Creator);
    let e3 = server_entry_for_test(&s3, &a3_sk, NominatedBy::Creator);
    let e4 = server_entry_for_test(&s4, &a4_sk, NominatedBy::Creator);
    let cosigs = if with_cosigner {
        vec![cosigner_sk.verifying_key().to_bytes()]
    } else {
        Vec::new()
    };
    let manifest1 = build_multi_server_manifest(
        vec![e1.clone(), e2.clone(), e3.clone()],
        vec![e4],
        2,
        creator_sk.verifying_key().to_bytes(),
        cosigs,
        now.saturating_sub(120) * 1_000,
        quarter,
    );
    let anchor_id = manifest1.rev1_anchor_id().unwrap();
    let root = sign_lock_entry_helper(
        anchor_id,
        [0x10; 32],
        [0; 32],
        0,
        0,
        [0x20; 32],
        &owner_sk,
        hash_pubkey_sha3(&rcv_sk.verifying_key().to_bytes()),
        Some(hash_pubkey_sha3(&owner_sk.verifying_key().to_bytes())),
        Some(&creator_sk),
        0,
    );
    let child_a = sign_lock_entry_helper(
        anchor_id,
        [0x21; 32],
        root.slot,
        0,
        1,
        [0x31; 32],
        &rcv_sk,
        hash_pubkey_sha3(&[0x51; 32]),
        None,
        None,
        0,
    );
    let child_b = sign_lock_entry_helper(
        anchor_id,
        [0x22; 32],
        root.slot,
        1,
        1,
        [0x32; 32],
        &owner_sk,
        hash_pubkey_sha3(&[0x52; 32]),
        None,
        None,
        0,
    );

    let batch_s1 = vec![root.to_wire_hex().unwrap(), child_a.to_wire_hex().unwrap()];
    let batch_s2 = vec![root.to_wire_hex().unwrap()];
    let batch_s3 = vec![root.to_wire_hex().unwrap(), child_b.to_wire_hex().unwrap()];
    for (srv, se, entries) in [
        (&s1, &e1, batch_s1),
        (&s2, &e2, batch_s2),
        (&s3, &e3, batch_s3),
    ] {
        let tkt = issue_bound_ticket_for_test(srv, anchor_id, quarter, now, Some(root.slot));
        let bkt = derive_bucket(&anchor_id, &se.lock_pub);
        let (code, _) = srv
            .state
            .db
            .process_lock_batch(
                &srv.state.config,
                LockBatchRequest {
                    anchor_id,
                    bucket: bkt,
                    recipient_nonce: [0x33; 32],
                    entries,
                    manifest: Some(manifest1.clone()),
                    genesis_ticket: Some(tkt),
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(code, 200);
    }

    ThreeServerFixture {
        a1_sk,
        a2_sk,
        a3_sk,
        a4_sk,
        s1,
        s2,
        s3,
        s4,
        creator_sk,
        cosigner_sk,
        owner_sk,
        rcv_sk,
        manifest1,
        anchor_id,
        quarter,
        now,
        root,
        child_a,
        _child_b: child_b,
    }
}

fn propose_servers(
    servers: &[&TestServer],
    manifest: &AnchorManifest,
    prop: &MigrationProposal,
    at: u64,
) -> Vec<SnapshotExport> {
    servers
        .iter()
        .map(|srv| {
            let (code, v) = srv
                .state
                .db
                .process_lock_freeze(
                    &srv.state.config,
                    LockFreezeRequest::Propose {
                        proposal: prop.clone(),
                        current_manifest: Some(manifest.clone()),
                    },
                    at,
                )
                .unwrap();
            assert_eq!(code, 200);
            serde_json::from_value(v["snapshot_export"].clone()).unwrap()
        })
        .collect()
}

fn import_targets(
    targets: &[&TestServer],
    manifest: &AnchorManifest,
    prop: &MigrationProposal,
    snaps: &[SnapshotExport],
    qcs: &[QuorumCertificate],
    at: u64,
) -> ([u8; 32], Vec<ImportAck>) {
    let mut acks = Vec::with_capacity(targets.len());
    let mut ish = [0u8; 32];
    for srv in targets {
        let (code, v) = srv
            .state
            .db
            .process_lock_import(
                &srv.state.config,
                LockImportRequest {
                    anchor_id: prop.anchor_id,
                    active_manifest: manifest.clone(),
                    proposal: prop.clone(),
                    snapshots: snaps.to_vec(),
                    quorum_certificates: qcs.to_vec(),
                },
                at,
            )
            .unwrap();
        assert_eq!(code, 200);
        let ack: ImportAck = serde_json::from_value(v["import_ack"].clone()).unwrap();
        ish = ack.imported_state_hash;
        acks.push(ack);
    }
    (ish, acks)
}

fn sign_commit_and_build_rev2(
    signers: &[&TestServer],
    prev_manifest: &AnchorManifest,
    prop: &MigrationProposal,
    ish: [u8; 32],
    acks: Vec<ImportAck>,
    at: u64,
) -> AnchorManifest {
    let mut csigs = Vec::with_capacity(signers.len());
    for srv in signers {
        let (code, v) = srv
            .state
            .db
            .process_lock_commit(
                &srv.state.config,
                LockCommitRequest::SignCommit {
                    anchor_id: prop.anchor_id,
                    proposal: prop.clone(),
                    imported_state_hash: ish,
                    import_acks: acks.clone(),
                },
                at,
            )
            .unwrap();
        assert_eq!(code, 200);
        csigs.push(serde_json::from_value(v["committee_signature"].clone()).unwrap());
    }
    let cert = MigrationCert {
        anchor_id: prop.anchor_id,
        genesis_manifest: Some(Box::new(prev_manifest.clone())),
        proposal: prop.clone(),
        imported_state_hash: ish,
        import_acks: acks,
        commit_sigs: csigs,
    };
    let (rev2, _) = cert.verify_step(&prop.anchor_id, prev_manifest).unwrap();
    rev2
}

#[tokio::test]
async fn t_k3_1_and_2_sign_commit_locks_state_hash_and_retries_idempotently() {
    let fx = setup_three_plus_target(Some(0), true).await;
    let new_servers = vec![
        server_entry_for_test(&fx.s1, &fx.a1_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s2, &fx.a2_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s3, &fx.a3_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s4, &fx.a4_sk, NominatedBy::Creator),
    ];
    let prop = build_signed_proposal(
        fx.anchor_id,
        1,
        3,
        new_servers,
        Vec::new(),
        fx.quarter,
        fx.now - 5,
        ProposalInitiator::Creator,
        Some(&fx.creator_sk),
        vec![(&fx.cosigner_sk, 0)],
    );
    let snaps_all = propose_servers(&[&fx.s1, &fx.s2, &fx.s3], &fx.manifest1, &prop, fx.now);
    let targets = [&fx.s1, &fx.s2, &fx.s3, &fx.s4];

    let (h1, acks_h1) = import_targets(
        &targets,
        &fx.manifest1,
        &prop,
        &snaps_all[0..2],
        &[],
        fx.now,
    );
    let (h2, acks_h2) = import_targets(
        &targets,
        &fx.manifest1,
        &prop,
        &snaps_all[1..3],
        &[],
        fx.now,
    );
    assert_ne!(h1, h2);

    let (c1, sc1_v) = fx
        .s1
        .state
        .db
        .process_lock_commit(
            &fx.s1.state.config,
            LockCommitRequest::SignCommit {
                anchor_id: fx.anchor_id,
                proposal: prop.clone(),
                imported_state_hash: h1,
                import_acks: acks_h1.clone(),
            },
            fx.now,
        )
        .unwrap();
    assert_eq!(c1, 200);
    let sig1: CommitteeSignature =
        serde_json::from_value(sc1_v["committee_signature"].clone()).unwrap();

    let (c_idem, sc_idem_v) = fx
        .s1
        .state
        .db
        .process_lock_commit(
            &fx.s1.state.config,
            LockCommitRequest::SignCommit {
                anchor_id: fx.anchor_id,
                proposal: prop.clone(),
                imported_state_hash: h1,
                import_acks: acks_h1,
            },
            fx.now + 10,
        )
        .unwrap();
    assert_eq!(c_idem, 200);
    let sig_idem: CommitteeSignature =
        serde_json::from_value(sc_idem_v["committee_signature"].clone()).unwrap();
    assert_eq!(sig_idem.committed_at, sig1.committed_at);

    let (c_conf, v_conf) = fx
        .s1
        .state
        .db
        .process_lock_commit(
            &fx.s1.state.config,
            LockCommitRequest::SignCommit {
                anchor_id: fx.anchor_id,
                proposal: prop,
                imported_state_hash: h2,
                import_acks: acks_h2,
            },
            fx.now + 11,
        )
        .unwrap();
    assert_eq!(c_conf, 409);
    assert_eq!(v_conf["error"], "commit_state_hash_conflict");
    assert_eq!(v_conf["committed_state_hash"], hex::encode(h1));

    let st = fx
        .s1
        .state
        .db
        .get_lock_freeze_status(&fx.s1.state.config, fx.anchor_id, fx.now + 11)
        .unwrap();
    assert_eq!(st["committed_state_hash"], hex::encode(h1));
}

#[tokio::test]
async fn t_k3_3_veto_rejected_after_sign_commit_persisted() {
    let fx = setup_three_plus_target(Some(0), true).await;
    let new_servers = vec![
        server_entry_for_test(&fx.s1, &fx.a1_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s2, &fx.a2_sk, NominatedBy::Creator),
    ];
    let prop = build_signed_proposal(
        fx.anchor_id,
        1,
        2,
        new_servers,
        Vec::new(),
        fx.quarter,
        fx.now - 5,
        ProposalInitiator::Creator,
        Some(&fx.creator_sk),
        vec![(&fx.cosigner_sk, 0)],
    );
    let snaps = propose_servers(&[&fx.s1, &fx.s2], &fx.manifest1, &prop, fx.now);
    let (h1, acks_h1) =
        import_targets(&[&fx.s1, &fx.s2], &fx.manifest1, &prop, &snaps, &[], fx.now);

    let (c_sc, _) = fx
        .s1
        .state
        .db
        .process_lock_commit(
            &fx.s1.state.config,
            LockCommitRequest::SignCommit {
                anchor_id: fx.anchor_id,
                proposal: prop.clone(),
                imported_state_hash: h1,
                import_acks: acks_h1,
            },
            fx.now,
        )
        .unwrap();
    assert_eq!(c_sc, 200);

    let mut veto = MigrationVeto {
        anchor_id: fx.anchor_id,
        from_rev: 1,
        proposal_hash: prop.core_digest().unwrap(),
        vetoer_pub: fx.cosigner_sk.verifying_key().to_bytes(),
        vetoed_at: fx.now + 1,
        sig: [0; 64],
    };
    veto.sig = fx.cosigner_sk.sign(&veto.digest()).to_bytes();
    let err = fx
        .s1
        .state
        .db
        .process_lock_freeze(
            &fx.s1.state.config,
            LockFreezeRequest::Veto { veto },
            fx.now + 1,
        )
        .unwrap_err();
    assert!(
        matches!(err, DbError::Http { status: 409, ref message } if message.contains("commit already signed")),
        "Veto after SignCommit must fail with 409 commit already signed, got {err:?}"
    );
}

#[tokio::test]
async fn t_k4_1_stateless_import_leaves_live_bucket_untouched() {
    let fx = setup_three_plus_target(Some(0), true).await;
    let s4_pub = fx.s4.state.db.lock_pubkey_bytes().unwrap();
    let s4_bkt_hex = hex::encode(derive_bucket(&fx.anchor_id, &s4_pub));
    let new_servers = vec![
        server_entry_for_test(&fx.s1, &fx.a1_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s2, &fx.a2_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s3, &fx.a3_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s4, &fx.a4_sk, NominatedBy::Creator),
    ];
    let prop = build_signed_proposal(
        fx.anchor_id,
        1,
        3,
        new_servers,
        Vec::new(),
        fx.quarter,
        fx.now - 10,
        ProposalInitiator::Creator,
        Some(&fx.creator_sk),
        vec![(&fx.cosigner_sk, 0)],
    );
    let snaps = propose_servers(&[&fx.s1, &fx.s2], &fx.manifest1, &prop, fx.now);
    let (ish, acks) = import_targets(&[&fx.s4], &fx.manifest1, &prop, &snaps, &[], fx.now);
    assert_eq!(acks.len(), 1);
    assert_ne!(ish, [0u8; 32]);

    assert!(fx
        .s4
        .state
        .db
        .lock_entries_in_bucket(&s4_bkt_hex)
        .unwrap()
        .is_empty());
    assert!(fx
        .s4
        .state
        .db
        .get_static_anchor_manifest(&hex::encode(fx.anchor_id))
        .unwrap()
        .is_none());
    let freeze_err = fx
        .s4
        .state
        .db
        .get_lock_freeze_status(&fx.s4.state.config, fx.anchor_id, fx.now)
        .unwrap_err();
    assert!(matches!(freeze_err, DbError::Http { status: 404, .. }));
}

#[tokio::test]
async fn t_k4_3_finalize_rejects_mismatched_snapshots_without_mutating() {
    let fx = setup_three_plus_target(Some(0), true).await;
    let s4_bkt_hex = hex::encode(derive_bucket(
        &fx.anchor_id,
        &fx.s4.state.db.lock_pubkey_bytes().unwrap(),
    ));
    let new_servers = vec![
        server_entry_for_test(&fx.s1, &fx.a1_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s2, &fx.a2_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s3, &fx.a3_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s4, &fx.a4_sk, NominatedBy::Creator),
    ];
    let prop = build_signed_proposal(
        fx.anchor_id,
        1,
        3,
        new_servers,
        Vec::new(),
        fx.quarter,
        fx.now - 10,
        ProposalInitiator::Creator,
        Some(&fx.creator_sk),
        vec![(&fx.cosigner_sk, 0)],
    );
    let snaps = propose_servers(&[&fx.s1, &fx.s2, &fx.s3], &fx.manifest1, &prop, fx.now);
    let (h1, acks_h1) = import_targets(
        &[&fx.s1, &fx.s2, &fx.s3, &fx.s4],
        &fx.manifest1,
        &prop,
        &snaps[0..2],
        &[],
        fx.now,
    );
    let rev2_man =
        sign_commit_and_build_rev2(&[&fx.s1, &fx.s2], &fx.manifest1, &prop, h1, acks_h1, fx.now);

    let bad_fin = fx
        .s4
        .state
        .db
        .process_lock_commit(
            &fx.s4.state.config,
            LockCommitRequest::Finalize {
                anchor_id: fx.anchor_id,
                new_manifest: rev2_man,
                import_snapshots: snaps[1..3].to_vec(),
                import_quorum_certificates: Vec::new(),
            },
            fx.now + 2,
        )
        .unwrap_err();
    assert!(matches!(bad_fin, DbError::Http { status: 409, .. }));
    assert!(fx
        .s4
        .state
        .db
        .lock_entries_in_bucket(&s4_bkt_hex)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn t_k4_2_and_5_finalize_succeeds_after_attacker_import_flood() {
    let (a1_sk, _, s1) = start_lock_test_server(true, Some(0)).await;
    let (a2_sk, _, s2) = start_lock_test_server(true, Some(0)).await;
    let (a3_sk, _, s3) = start_lock_test_server(true, Some(0)).await;
    let (a4_sk, _, s4) = start_lock_test_server(true, Some(0)).await;
    let (a5_sk, _, s5) = start_lock_test_server(true, Some(0)).await;
    let (a6_sk, _, s6) = start_lock_test_server(true, Some(0)).await;
    let creator_sk = SigningKey::from_bytes(&[31u8; 32]);
    let owner_sk = SigningKey::from_bytes(&[33u8; 32]);
    let quarter = encode_quarter(2031, 4).unwrap();
    let now = unix_now();
    let e1 = server_entry_for_test(&s1, &a1_sk, NominatedBy::Creator);
    let e2 = server_entry_for_test(&s2, &a2_sk, NominatedBy::Creator);
    let e3 = server_entry_for_test(&s3, &a3_sk, NominatedBy::Creator);
    let e4 = server_entry_for_test(&s4, &a4_sk, NominatedBy::Creator);
    let e5 = server_entry_for_test(&s5, &a5_sk, NominatedBy::Creator);
    let e6 = server_entry_for_test(&s6, &a6_sk, NominatedBy::Creator);
    let man1 = build_multi_server_manifest(
        vec![e1.clone(), e2.clone(), e3.clone(), e5.clone(), e6.clone()],
        vec![e4.clone()],
        3,
        creator_sk.verifying_key().to_bytes(),
        Vec::new(),
        now.saturating_sub(120) * 1_000,
        quarter,
    );
    let aid = man1.rev1_anchor_id().unwrap();
    let rev1_srvs = [&s1, &s2, &s3, &s5, &s6];
    let rev1_entries = [&e1, &e2, &e3, &e5, &e6];
    let mut roots = Vec::new();
    for (idx, (srv, se)) in rev1_srvs.iter().zip(rev1_entries.iter()).enumerate() {
        let r = sign_lock_entry_helper(
            aid,
            [(0x60 + idx as u8); 32],
            [0; 32],
            0,
            0,
            [(0x70 + idx as u8); 32],
            &owner_sk,
            hash_pubkey_sha3(&owner_sk.verifying_key().to_bytes()),
            None,
            Some(&creator_sk),
            0,
        );
        let tkt = issue_bound_ticket_for_test(srv, aid, quarter, now, None);
        let bkt = derive_bucket(&aid, &se.lock_pub);
        let (c, _) = srv
            .state
            .db
            .process_lock_batch(
                &srv.state.config,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt,
                    recipient_nonce: [0x33; 32],
                    entries: vec![r.to_wire_hex().unwrap()],
                    manifest: Some(man1.clone()),
                    genesis_ticket: Some(tkt),
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(c, 200);
        roots.push(r);
    }
    let prop = build_signed_proposal(
        aid,
        1,
        3,
        vec![e1, e2, e3, e4.clone(), e5],
        Vec::new(),
        quarter,
        now - 10,
        ProposalInitiator::Creator,
        Some(&creator_sk),
        Vec::new(),
    );
    let snaps = propose_servers(&rev1_srvs, &man1, &prop, now);
    let h1_snaps = snaps[0..3].to_vec();
    let (h1, acks_h1) = import_targets(
        &[&s1, &s2, &s3, &s4, &s5],
        &man1,
        &prop,
        &h1_snaps,
        &[],
        now,
    );
    let rev2_man = sign_commit_and_build_rev2(&[&s1, &s2, &s3], &man1, &prop, h1, acks_h1, now);

    // T-K4-5: Attacker floods target s4 with 6 distinct valid ?lock_import payloads after SignCommit(H1)
    let flood_subsets: [[usize; 3]; 6] = [
        [0, 1, 3],
        [0, 1, 4],
        [0, 2, 3],
        [0, 2, 4],
        [1, 2, 3],
        [1, 3, 4],
    ];
    let mut flood_hashes = std::collections::HashSet::new();
    for (i, [a, b, c]) in flood_subsets.iter().enumerate() {
        let (imp_c, imp_v) = s4
            .state
            .db
            .process_lock_import(
                &s4.state.config,
                LockImportRequest {
                    anchor_id: aid,
                    active_manifest: man1.clone(),
                    proposal: prop.clone(),
                    snapshots: vec![snaps[*a].clone(), snaps[*b].clone(), snaps[*c].clone()],
                    quorum_certificates: Vec::new(),
                },
                now + 1 + i as u64,
            )
            .unwrap();
        assert_eq!(imp_c, 200);
        let ack: ImportAck = serde_json::from_value(imp_v["import_ack"].clone()).unwrap();
        assert_ne!(ack.imported_state_hash, h1);
        flood_hashes.insert(ack.imported_state_hash);
    }
    assert_eq!(flood_hashes.len(), 6);

    let (fin_c, fin_v) = s4
        .state
        .db
        .process_lock_commit(
            &s4.state.config,
            LockCommitRequest::Finalize {
                anchor_id: aid,
                new_manifest: rev2_man,
                import_snapshots: h1_snaps,
                import_quorum_certificates: Vec::new(),
            },
            now + 10,
        )
        .unwrap();
    assert_eq!(fin_c, 200);
    assert_eq!(fin_v["bucket_freeze_state"], "active");
    let s4_bkt_hex = hex::encode(derive_bucket(&aid, &e4.lock_pub));
    let entries_s4 = s4.state.db.lock_entries_in_bucket(&s4_bkt_hex).unwrap();
    assert_eq!(entries_s4.len(), 3);
    assert!(entries_s4.contains_key(&hex::encode(roots[0].slot)));
    assert!(entries_s4.contains_key(&hex::encode(roots[1].slot)));
    assert!(entries_s4.contains_key(&hex::encode(roots[2].slot)));
    assert!(!entries_s4.contains_key(&hex::encode(roots[3].slot)));
}

#[tokio::test]
async fn t_h3_3_root_conflict_1entry_never_promotes_without_strict_qc() {
    let fx = setup_three_plus_target(Some(0), false).await;
    let c_branch0_b = sign_lock_entry_helper(
        fx.anchor_id,
        [0x44; 32],
        fx.root.slot,
        0,
        1,
        [0x45; 32],
        &fx.rcv_sk,
        hash_pubkey_sha3(&[0x59; 32]),
        None,
        None,
        0,
    );
    let bkt3 = derive_bucket(&fx.anchor_id, &fx.s3.state.db.lock_pubkey_bytes().unwrap());
    let (c3, _) = fx
        .s3
        .state
        .db
        .process_lock_batch(
            &fx.s3.state.config,
            LockBatchRequest {
                anchor_id: fx.anchor_id,
                bucket: bkt3,
                recipient_nonce: [0x77; 32],
                entries: vec![c_branch0_b.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
                quorum_certificates: Vec::new(),
            },
            fx.now + 1,
        )
        .unwrap();
    assert_eq!(c3, 200);

    let new_servers = vec![
        server_entry_for_test(&fx.s1, &fx.a1_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s2, &fx.a2_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s3, &fx.a3_sk, NominatedBy::Creator),
        server_entry_for_test(&fx.s4, &fx.a4_sk, NominatedBy::Creator),
    ];
    let prop = build_signed_proposal(
        fx.anchor_id,
        1,
        3,
        new_servers,
        Vec::new(),
        fx.quarter,
        fx.now - 5,
        ProposalInitiator::Creator,
        Some(&fx.creator_sk),
        Vec::new(),
    );
    let snaps = propose_servers(&[&fx.s1, &fx.s3], &fx.manifest1, &prop, fx.now + 2);
    let (ish, acks) = import_targets(
        &[&fx.s1, &fx.s2, &fx.s3, &fx.s4],
        &fx.manifest1,
        &prop,
        &snaps,
        &[],
        fx.now + 2,
    );
    let rev2 = sign_commit_and_build_rev2(
        &[&fx.s1, &fx.s3],
        &fx.manifest1,
        &prop,
        ish,
        acks,
        fx.now + 2,
    );
    let (fc, _) = fx
        .s4
        .state
        .db
        .process_lock_commit(
            &fx.s4.state.config,
            LockCommitRequest::Finalize {
                anchor_id: fx.anchor_id,
                new_manifest: rev2,
                import_snapshots: snaps,
                import_quorum_certificates: Vec::new(),
            },
            fx.now + 3,
        )
        .unwrap();
    assert_eq!(fc, 200);

    let bkt4 = derive_bucket(&fx.anchor_id, &fx.s4.state.db.lock_pubkey_bytes().unwrap());
    let (retry_c, retry_v) = fx
        .s4
        .state
        .db
        .process_lock_batch(
            &fx.s4.state.config,
            LockBatchRequest {
                anchor_id: fx.anchor_id,
                bucket: bkt4,
                recipient_nonce: [0x88; 32],
                entries: vec![fx.child_a.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
                quorum_certificates: Vec::new(),
            },
            fx.now + 4,
        )
        .unwrap();
    assert_eq!(retry_c, 200);
    assert_eq!(retry_v["status"], "conflict");
    assert!(!fx
        .s4
        .state
        .db
        .lock_entries_in_bucket(&hex::encode(bkt4))
        .unwrap()
        .contains_key(&hex::encode(fx.child_a.slot)));
}

struct DualQcConflictFixture {
    _admins: [SigningKey; 4],
    _dirs: [tempfile::TempDir; 2],
    s1: TestServer,
    _keep: [TestServer; 2],
    aid: [u8; 32],
    bkt1: [u8; 32],
    target_entry: LockEntry,
    qc_a: QuorumCertificate,
    qc_b: QuorumCertificate,
    now: u64,
}

async fn setup_dual_qc_conflict_bucket() -> DualQcConflictFixture {
    let (a1_sk, _, s1) = start_lock_test_server(true, Some(0)).await;
    let (a2_sk, _, s2) = start_lock_test_server(true, Some(0)).await;
    let (a4_sk, _, s4) = start_lock_test_server(true, Some(0)).await;
    let (a3_sk, a3_pk) = gen_keypair();
    let mut cfg3 = base_hybrid_config(&a3_pk);
    cfg3.lock.allow_pow_tickets = true;
    cfg3.lock.ticket_pow_bits = 8;
    cfg3.lock.proposal_timelock_secs = 0;
    cfg3.normalize();
    let dir3a = tempfile::TempDir::new().unwrap();
    let dir3b = tempfile::TempDir::new().unwrap();
    let db3a_path = dir3a.path().join("test.redb");
    let db3b_path = dir3b.path().join("test.redb");
    drop(humoco_sync_server::db::SyncDb::open(&db3a_path, &cfg3.server.server_pepper_hex).unwrap());
    std::fs::copy(&db3a_path, &db3b_path).unwrap();
    let db3a =
        humoco_sync_server::db::SyncDb::open(&db3a_path, &cfg3.server.server_pepper_hex).unwrap();
    let db3b =
        humoco_sync_server::db::SyncDb::open(&db3b_path, &cfg3.server.server_pepper_hex).unwrap();
    let lock_pub3 = db3a.lock_pubkey_bytes().unwrap();

    let creator_sk = SigningKey::from_bytes(&[21u8; 32]);
    let owner_sk = SigningKey::from_bytes(&[22u8; 32]);
    let rcv_sk = SigningKey::from_bytes(&[23u8; 32]);
    let quarter = encode_quarter(2031, 4).unwrap();
    let now = unix_now();
    let e1 = server_entry_for_test(&s1, &a1_sk, NominatedBy::Creator);
    let e2 = server_entry_for_test(&s2, &a2_sk, NominatedBy::Creator);
    let e3 = signed_server_entry(
        "https://sync3.example/sync.php",
        "https://sync3.example/humoco_sync_data",
        &a3_sk,
        lock_pub3,
        NominatedBy::Creator,
    );
    let e4 = server_entry_for_test(&s4, &a4_sk, NominatedBy::Creator);
    let man1 = build_multi_server_manifest(
        vec![e1.clone(), e2.clone(), e3.clone()],
        vec![e4.clone()],
        2,
        creator_sk.verifying_key().to_bytes(),
        Vec::new(),
        (now - 60) * 1_000,
        quarter,
    );
    let aid = man1.rev1_anchor_id().unwrap();
    let e0 = sign_lock_entry_helper(
        aid,
        [0x50; 32],
        [0; 32],
        0,
        0,
        [0x51; 32],
        &owner_sk,
        hash_pubkey_sha3(&rcv_sk.verifying_key().to_bytes()),
        None,
        Some(&creator_sk),
        0,
    );
    let a1 = sign_lock_entry_helper(
        aid,
        [0x52; 32],
        e0.slot,
        0,
        1,
        [0xA1; 32],
        &rcv_sk,
        hash_pubkey_sha3(&[0x61; 32]),
        None,
        None,
        0,
    );
    let b1 = sign_lock_entry_helper(
        aid,
        [0x52; 32],
        e0.slot,
        0,
        1,
        [0xB1; 32],
        &rcv_sk,
        hash_pubkey_sha3(&[0x62; 32]),
        None,
        None,
        0,
    );
    let post_entry = |db: &humoco_sync_server::db::SyncDb,
                      cfg: &humoco_sync_server::config::Config,
                      entries: &[&LockEntry]|
     -> LockReceipt {
        let tkt_nonce = humoco_proto::solve_ticket_pow(&aid, quarter, now, 8, 0, 200_000).unwrap();
        let tkt = db
            .issue_genesis_ticket(
                cfg,
                TicketCallerAuth::UnauthenticatedPow,
                LockTicketRequest {
                    anchor_id: aid,
                    retain_until_quarter: quarter,
                    bound_root_slot: None,
                    pow_timestamp: Some(now),
                    pow_nonce: Some(tkt_nonce),
                },
                now,
            )
            .unwrap();
        let bkt = derive_bucket(&aid, &db.lock_pubkey_bytes().unwrap());
        let (c, v) = db
            .process_lock_batch(
                cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt,
                    recipient_nonce: [0x11; 32],
                    entries: entries.iter().map(|e| e.to_wire_hex().unwrap()).collect(),
                    manifest: Some(man1.clone()),
                    genesis_ticket: Some(tkt),
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(c, 200);
        serde_json::from_value::<LockReceipt>(v["receipts"][1].clone()).unwrap()
    };
    let qc_a = QuorumCertificate {
        slot: a1.slot,
        child_lock: a1.child_lock,
        receipts: vec![
            post_entry(&s1.state.db, &s1.state.config, &[&e0, &a1]),
            post_entry(&db3a, &cfg3, &[&e0, &a1]),
        ],
    };
    let qc_b = QuorumCertificate {
        slot: b1.slot,
        child_lock: b1.child_lock,
        receipts: vec![
            post_entry(&s2.state.db, &s2.state.config, &[&e0, &b1]),
            post_entry(&db3b, &cfg3, &[&e0, &b1]),
        ],
    };

    let prop = build_signed_proposal(
        aid,
        1,
        3,
        vec![e1.clone(), e2, e3, e4],
        Vec::new(),
        quarter,
        now - 5,
        ProposalInitiator::Creator,
        Some(&creator_sk),
        Vec::new(),
    );
    let (s1_freeze_c, _) = s1
        .state
        .db
        .process_lock_freeze(
            &s1.state.config,
            LockFreezeRequest::Propose {
                proposal: prop.clone(),
                current_manifest: Some(man1.clone()),
            },
            now + 1,
        )
        .unwrap();
    assert_eq!(s1_freeze_c, 200);
    let snaps = [&db3a, &*s2.state.db]
        .iter()
        .zip([&cfg3, &*s2.state.config])
        .map(|(db, cfg)| {
            let (c, v) = db
                .process_lock_freeze(
                    cfg,
                    LockFreezeRequest::Propose {
                        proposal: prop.clone(),
                        current_manifest: Some(man1.clone()),
                    },
                    now + 1,
                )
                .unwrap();
            assert_eq!(c, 200);
            serde_json::from_value::<SnapshotExport>(v["snapshot_export"].clone()).unwrap()
        })
        .collect::<Vec<_>>();
    let (ish, acks) = import_targets(&[&s1, &s2, &s4], &man1, &prop, &snaps, &[], now + 1);
    let ack3: ImportAck = serde_json::from_value(
        db3a.process_lock_import(
            &cfg3,
            LockImportRequest {
                anchor_id: aid,
                active_manifest: man1.clone(),
                proposal: prop.clone(),
                snapshots: snaps.clone(),
                quorum_certificates: Vec::new(),
            },
            now + 1,
        )
        .unwrap()
        .1["import_ack"]
            .clone(),
    )
    .unwrap();
    let mut all_acks = acks;
    all_acks.push(ack3);
    let mut csigs = Vec::new();
    for (db, cfg) in [(&*s1.state.db, &*s1.state.config), (&db3a, &cfg3)] {
        let (c, v) = db
            .process_lock_commit(
                cfg,
                LockCommitRequest::SignCommit {
                    anchor_id: aid,
                    proposal: prop.clone(),
                    imported_state_hash: ish,
                    import_acks: all_acks.clone(),
                },
                now + 1,
            )
            .unwrap();
        assert_eq!(c, 200);
        csigs.push(serde_json::from_value(v["committee_signature"].clone()).unwrap());
    }
    let cert = MigrationCert {
        anchor_id: aid,
        genesis_manifest: Some(Box::new(man1.clone())),
        proposal: prop,
        imported_state_hash: ish,
        import_acks: all_acks,
        commit_sigs: csigs,
    };
    let (rev2, _) = cert.verify_step(&aid, &man1).unwrap();
    let (fc, _) = s1
        .state
        .db
        .process_lock_commit(
            &s1.state.config,
            LockCommitRequest::Finalize {
                anchor_id: aid,
                new_manifest: rev2,
                import_snapshots: snaps,
                import_quorum_certificates: Vec::new(),
            },
            now + 2,
        )
        .unwrap();
    assert_eq!(fc, 200);

    DualQcConflictFixture {
        _admins: [a1_sk, a2_sk, a3_sk, a4_sk],
        _dirs: [dir3a, dir3b],
        s1,
        _keep: [s2, s4],
        aid,
        bkt1: derive_bucket(&aid, &e1.lock_pub),
        target_entry: a1,
        qc_a,
        qc_b,
        now,
    }
}

#[tokio::test]
async fn t_h3_4_equal_rev_dual_qc_tie_upgrades_to_dual_qc_locked_and_blocks_healing() {
    let fx = setup_dual_qc_conflict_bucket().await;
    let (tie_c, tie_v) = fx
        .s1
        .state
        .db
        .process_lock_batch(
            &fx.s1.state.config,
            LockBatchRequest {
                anchor_id: fx.aid,
                bucket: fx.bkt1,
                recipient_nonce: [0x22; 32],
                entries: vec![fx.target_entry.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
                quorum_certificates: vec![fx.qc_a.clone(), fx.qc_b],
            },
            fx.now + 3,
        )
        .unwrap();
    assert_eq!(tie_c, 200);
    assert_eq!(tie_v["status"], "conflict");
    assert!(!fx
        .s1
        .state
        .db
        .lock_entries_in_bucket(&hex::encode(fx.bkt1))
        .unwrap()
        .contains_key(&hex::encode(fx.target_entry.slot)));

    let (after_c, after_v) = fx
        .s1
        .state
        .db
        .process_lock_batch(
            &fx.s1.state.config,
            LockBatchRequest {
                anchor_id: fx.aid,
                bucket: fx.bkt1,
                recipient_nonce: [0x23; 32],
                entries: vec![fx.target_entry.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
                quorum_certificates: vec![fx.qc_a],
            },
            fx.now + 4,
        )
        .unwrap();
    assert_eq!(after_c, 200);
    assert_eq!(after_v["status"], "conflict");
}

async fn setup_cold_empty_rev2_bucket(
    fx: &ThreeServerFixture,
) -> (TestServer, AnchorManifest, [u8; 32], [u8; 32]) {
    let (a_new_sk, _, s_cold) = start_lock_test_server(true, Some(0)).await;
    let e_new = server_entry_for_test(&s_cold, &a_new_sk, NominatedBy::Creator);
    let empty_man = build_multi_server_manifest(
        vec![server_entry_for_test(
            &fx.s1,
            &fx.a1_sk,
            NominatedBy::Creator,
        )],
        vec![e_new.clone()],
        1,
        fx.creator_sk.verifying_key().to_bytes(),
        vec![fx.cosigner_sk.verifying_key().to_bytes()],
        fx.now.saturating_sub(120) * 1_000,
        fx.quarter,
    );
    let empty_aid = empty_man.rev1_anchor_id().unwrap();
    let mut hb = CreatorHeartbeat {
        anchor_id: empty_aid,
        timestamp_secs: fx.now - 20,
        sig: [0; 64],
    };
    hb.sig = fx.creator_sk.sign(&hb.digest()).to_bytes();
    assert_eq!(
        fx.s1
            .state
            .db
            .process_lock_freeze(
                &fx.s1.state.config,
                LockFreezeRequest::Heartbeat {
                    heartbeat: hb,
                    current_manifest: Some(empty_man.clone()),
                },
                fx.now - 10,
            )
            .unwrap()
            .0,
        200
    );
    let e_prop = build_signed_proposal(
        empty_aid,
        1,
        2,
        vec![
            server_entry_for_test(&fx.s1, &fx.a1_sk, NominatedBy::Creator),
            e_new.clone(),
        ],
        Vec::new(),
        fx.quarter,
        fx.now - 5,
        ProposalInitiator::Creator,
        Some(&fx.creator_sk),
        vec![(&fx.cosigner_sk, 0)],
    );
    let e_snaps = propose_servers(&[&fx.s1], &empty_man, &e_prop, fx.now);
    let (e_ish, e_acks) = import_targets(
        &[&fx.s1, &s_cold],
        &empty_man,
        &e_prop,
        &e_snaps,
        &[],
        fx.now,
    );
    let empty_rev2 =
        sign_commit_and_build_rev2(&[&fx.s1], &empty_man, &e_prop, e_ish, e_acks, fx.now);
    let (c_fin, _) = s_cold
        .state
        .db
        .process_lock_commit(
            &s_cold.state.config,
            LockCommitRequest::Finalize {
                anchor_id: empty_aid,
                new_manifest: empty_rev2.clone(),
                import_snapshots: e_snaps,
                import_quorum_certificates: Vec::new(),
            },
            fx.now,
        )
        .unwrap();
    assert_eq!(c_fin, 200);
    let bkt_cold = derive_bucket(&empty_aid, &e_new.lock_pub);
    (s_cold, empty_rev2, empty_aid, bkt_cold)
}

#[tokio::test]
async fn t_h4_1_cold_empty_migrated_bucket_admits_ticket_and_persists_flag() {
    let fx = setup_three_plus_target(Some(0), true).await;
    let (s_cold, empty_rev2, empty_aid, bkt_cold) = setup_cold_empty_rev2_bucket(&fx).await;

    let r0 = sign_lock_entry_helper(
        empty_aid,
        [0x91; 32],
        [0; 32],
        0,
        0,
        [0x92; 32],
        &fx.owner_sk,
        hash_pubkey_sha3(&fx.owner_sk.verifying_key().to_bytes()),
        Some(hash_pubkey_sha3(&fx.owner_sk.verifying_key().to_bytes())),
        Some(&fx.creator_sk),
        0,
    );
    let r1 = sign_lock_entry_helper(
        empty_aid,
        [0x93; 32],
        r0.slot,
        0,
        1,
        [0x94; 32],
        &fx.owner_sk,
        hash_pubkey_sha3(&[0x95; 32]),
        None,
        None,
        0,
    );
    let tkt = s_cold
        .state
        .db
        .issue_genesis_ticket(
            &s_cold.state.config,
            TicketCallerAuth::UnauthenticatedPow,
            LockTicketRequest {
                anchor_id: empty_aid,
                retain_until_quarter: fx.quarter,
                bound_root_slot: Some(r0.slot),
                pow_timestamp: Some(fx.now),
                pow_nonce: Some(
                    humoco_proto::solve_ticket_pow(&empty_aid, fx.quarter, fx.now, 8, 0, 200_000)
                        .unwrap(),
                ),
            },
            fx.now,
        )
        .unwrap();
    let (c_admit, _) = s_cold
        .state
        .db
        .process_lock_batch(
            &s_cold.state.config,
            LockBatchRequest {
                anchor_id: empty_aid,
                bucket: bkt_cold,
                recipient_nonce: [0xA1; 32],
                entries: vec![r0.to_wire_hex().unwrap()],
                manifest: Some(empty_rev2),
                genesis_ticket: Some(tkt),
                known_head_receipt: None,
                quorum_certificates: Vec::new(),
            },
            fx.now + 1,
        )
        .unwrap();
    assert_eq!(c_admit, 200);
    let (c_next, _) = s_cold
        .state
        .db
        .process_lock_batch(
            &s_cold.state.config,
            LockBatchRequest {
                anchor_id: empty_aid,
                bucket: bkt_cold,
                recipient_nonce: [0xA2; 32],
                entries: vec![r1.to_wire_hex().unwrap()],
                manifest: None,
                genesis_ticket: None,
                known_head_receipt: None,
                quorum_certificates: Vec::new(),
            },
            fx.now + 2,
        )
        .unwrap();
    assert_eq!(c_next, 200);
}
