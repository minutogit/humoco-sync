mod common;
use common::*;

use ed25519_dalek::Signer;
use humoco_sync_server::config::Config;
use humoco_sync_server::crypto::{
    create_pow_challenge, format_pow_registration_message, leading_zero_bits, sha256_hex, unix_now,
};
use humoco_sync_server::db::{AccountStatus, ConditionalPrecondition};
use sha2::{Digest, Sha256};

fn solve_pow_nonce(challenge: &str, difficulty_bits: u8) -> String {
    for n in 0u64..10_000_000 {
        let nonce_str = n.to_string();
        let mut hasher = Sha256::new();
        hasher.update(challenge.as_bytes());
        hasher.update(b":");
        hasher.update(nonce_str.as_bytes());
        if leading_zero_bits(&hasher.finalize()) >= difficulty_bits {
            return nonce_str;
        }
    }
    panic!("Failed to solve test PoW nonce within bound");
}

fn pow_api_config(admin_pk: &str, difficulty_bits: u8) -> Config {
    let mut cfg = base_hybrid_config(admin_pk);
    cfg.mode.enable_builtin_ui = false;
    cfg.mode.enable_public_registration = true;
    cfg.mode.registration_gates = vec!["pow".to_string(), "email".to_string()];
    cfg.security.pow_difficulty_bits = difficulty_bits;
    cfg
}

#[tokio::test]
async fn pow_api_challenge_and_submit_succeeds_without_builtin_ui_and_info_exposes_registration() {
    let (_, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 8)).await;

    let info: serde_json::Value = srv
        .client
        .get(format!("{}/sync.php?info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["registration"]["pow_difficulty_bits"], 8);
    assert_eq!(info["registration"]["gates"], serde_json::json!(["pow"]));

    let chal_resp = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(chal_resp.status().as_u16(), 200);
    let chal_json: serde_json::Value = chal_resp.json().await.unwrap();
    let challenge = chal_json["challenge"].as_str().unwrap().to_string();
    assert_eq!(chal_json["difficulty_bits"], 8);
    assert!(chal_json["expires_at"].as_u64().unwrap() > unix_now());

    let nonce = solve_pow_nonce(&challenge, 8);
    let msg = format_pow_registration_message(&admin_pk, &user_pk, &challenge, &nonce);
    let sig = hex::encode(user_sk.sign(msg.as_bytes()).to_bytes());

    let sub_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status().as_u16(), 200);
    let sub_json: serde_json::Value = sub_resp.json().await.unwrap();
    assert_eq!(sub_json["registered"], true);
    assert_eq!(sub_json["profile"], "free");

    let rec = srv.state.db.get_registered_user(&user_pk).unwrap().unwrap();
    assert_eq!(rec.status, AccountStatus::Active);
    assert_eq!(rec.registration_gate, "pow");
}

#[tokio::test]
async fn pow_api_rejects_cross_server_replay_signature() {
    let (_, admin_pk) = gen_keypair();
    let (_, other_server_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 6)).await;

    let chal_json: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge = chal_json["challenge"].as_str().unwrap();
    let nonce = solve_pow_nonce(challenge, 6);

    // Signed for a different server's drop_pub
    let wrong_msg = format_pow_registration_message(&other_server_pk, &user_pk, challenge, &nonce);
    let sig = hex::encode(user_sk.sign(wrong_msg.as_bytes()).to_bytes());

    let resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"], "Invalid PoW registration signature");
    assert!(srv
        .state
        .db
        .get_registered_user(&user_pk)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn pow_api_rejects_whitespace_padded_challenge_and_jti_replay() {
    let (_, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 6)).await;

    let chal_json: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let challenge = chal_json["challenge"].as_str().unwrap();
    let nonce = solve_pow_nonce(challenge, 6);

    let padded = format!(" {} ", challenge);
    let padded_msg = format_pow_registration_message(&admin_pk, &user_pk, &padded, &nonce);
    let padded_sig = hex::encode(user_sk.sign(padded_msg.as_bytes()).to_bytes());
    let padded_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": padded,
            "nonce": nonce,
            "signature": padded_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(padded_resp.status().as_u16(), 400);
    let padded_body: serde_json::Value = padded_resp.json().await.unwrap();
    assert_eq!(padded_body["error"], "Malformed PoW challenge");

    // Clean submit succeeds once
    let valid_msg = format_pow_registration_message(&admin_pk, &user_pk, challenge, &nonce);
    let valid_sig = hex::encode(user_sk.sign(valid_msg.as_bytes()).to_bytes());
    let ok_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": valid_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);

    // Remove user account while retaining USED_ACTION_JTIS, then replay the exact same HTTP
    // POST /register/pow/submit request -> must fail with 409 "PoW challenge already used"
    let (_, _, removed) = srv.state.db.delete_account_and_data(&user_pk).unwrap();
    assert!(removed);
    let replay_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": challenge,
            "nonce": nonce,
            "signature": valid_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status().as_u16(), 409);
    let replay_body: serde_json::Value = replay_resp.json().await.unwrap();
    assert_eq!(replay_body["error"], "PoW challenge already used");
}

#[tokio::test]
async fn pow_api_enforces_max_free_users_without_burning_jti() {
    let (_, admin_pk) = gen_keypair();
    let (u1_sk, u1_pk) = gen_keypair();
    let (u2_sk, u2_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.max_free_users = 1;
    let srv = TestServer::start(cfg).await;

    // Register first user via PoW API
    let c1: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": u1_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch1 = c1["challenge"].as_str().unwrap();
    let n1 = solve_pow_nonce(ch1, 6);
    let s1 = hex::encode(
        u1_sk
            .sign(format_pow_registration_message(&admin_pk, &u1_pk, ch1, &n1).as_bytes())
            .to_bytes(),
    );
    let r1 = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(
            &serde_json::json!({ "pubkey": u1_pk, "challenge": ch1, "nonce": n1, "signature": s1 }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 200);

    // Pre-issue challenge for u2, then verify challenge gate now rejects at 503
    let c2_blocked = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": u2_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(c2_blocked.status().as_u16(), 503);
    let c2_err: serde_json::Value = c2_blocked.json().await.unwrap();
    assert_eq!(c2_err["error"], "free_user_limit_reached");

    // Submit with a pre-created challenge must return 503 and NOT burn the JTI
    let now = unix_now();
    let pre_ch = create_pow_challenge(srv.state.db.pepper(), &u2_pk, 6, now);
    let pre_n = solve_pow_nonce(&pre_ch, 6);
    let pre_sig = hex::encode(
        u2_sk
            .sign(format_pow_registration_message(&admin_pk, &u2_pk, &pre_ch, &pre_n).as_bytes())
            .to_bytes(),
    );
    let sub_blocked = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": u2_pk,
            "challenge": pre_ch,
            "nonce": pre_n,
            "signature": pre_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_blocked.status().as_u16(), 503);

    // After increasing max_free_users, the exact same JTI can still succeed
    let mut larger_cfg = (*srv.state.config).clone();
    larger_cfg.storage.max_free_users = 2;
    let jti = format!("pow:{}", sha256_hex(pre_ch.as_bytes()));
    let rec = srv
        .state
        .db
        .register_pow_user_atomic(&larger_cfg, &u2_pk, &jti, now + 300, now)
        .unwrap();
    assert_eq!(rec.pubkey, u2_pk);

    // max_free_users = 0 means unlimited, and non-free-pool profiles are never capped by it
    let (_, u3_pk) = gen_keypair();
    let mut unlimited_cfg = larger_cfg.clone();
    unlimited_cfg.storage.max_free_users = 0;
    let c3 = create_pow_challenge(srv.state.db.pepper(), &u3_pk, 6, now);
    let j3 = format!("pow:{}", sha256_hex(c3.as_bytes()));
    let r3 = srv
        .state
        .db
        .register_pow_user_atomic(&unlimited_cfg, &u3_pk, &j3, now + 300, now)
        .unwrap();
    assert_eq!(r3.profile, "free");

    let (_, pro_pk) = gen_keypair();
    let mut pro_default_cfg = (*srv.state.config).clone();
    pro_default_cfg.storage.max_free_users = 1; // already saturated by existing free users
    pro_default_cfg.mode.default_public_profile = "pro".to_string();
    let c4 = create_pow_challenge(srv.state.db.pepper(), &pro_pk, 6, now);
    let j4 = format!("pow:{}", sha256_hex(c4.as_bytes()));
    let r4 = srv
        .state
        .db
        .register_pow_user_atomic(&pro_default_cfg, &pro_pk, &j4, now + 300, now)
        .unwrap();
    assert_eq!(r4.profile, "pro");
}

#[tokio::test]
async fn maintenance_prunes_inactive_empty_free_account_but_preserves_suspended_paid_and_hybrid() {
    let (_, admin_pk) = gen_keypair();
    let (_, stale_pk) = gen_keypair();
    let (_, fresh_pk) = gen_keypair();
    let (_, suspended_pk) = gen_keypair();
    let (_, time_limited_free_pk) = gen_keypair();
    let (_, unlimited_pro_pk) = gen_keypair();
    let (_, hybrid_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.inactive_free_account_days = 60;
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    db.register_or_upgrade_user(
        &srv.state.config,
        &stale_pk,
        "free",
        Some("stale@example.org"),
        None,
        "email",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &stale_pk,
        "post",
        None,
        b"old-post",
        &ConditionalPrecondition::None,
        t0,
    )
    .unwrap();

    db.register_or_upgrade_user(
        &srv.state.config,
        &suspended_pk,
        "free",
        Some("banned@example.org"),
        None,
        "email",
        t0,
    )
    .unwrap();
    db.set_user_status(&suspended_pk, AccountStatus::Suspended, t0)
        .unwrap();

    db.register_or_upgrade_user(
        &srv.state.config,
        &time_limited_free_pk,
        "free",
        None,
        Some(365),
        "code",
        t0,
    )
    .unwrap();
    db.register_or_upgrade_user(
        &srv.state.config,
        &unlimited_pro_pk,
        "pro",
        None,
        None,
        "code",
        t0,
    )
    .unwrap();
    db.register_or_upgrade_user(
        &srv.state.config,
        &hybrid_pk,
        "free",
        None,
        None,
        "open",
        t0,
    )
    .unwrap();
    db.put_admin_members(
        &srv.state.config,
        "card",
        std::slice::from_ref(&hybrid_pk),
        t0,
    )
    .unwrap();
    db.register_or_upgrade_user(
        &srv.state.config,
        &fresh_pk,
        "free",
        None,
        None,
        "pow",
        t0 + 35 * 86_400,
    )
    .unwrap();

    db.run_maintenance(&srv.state.config, t0 + 90 * 86_400)
        .unwrap();

    assert!(db.get_registered_user(&stale_pk).unwrap().is_none());
    db.check_email_not_used_by_other("stale@example.org", &fresh_pk)
        .unwrap();
    assert_eq!(
        db.get_registered_user(&suspended_pk)
            .unwrap()
            .unwrap()
            .status,
        AccountStatus::Suspended
    );
    assert!(db
        .get_registered_user(&time_limited_free_pk)
        .unwrap()
        .is_some());
    assert!(db.get_registered_user(&unlimited_pro_pk).unwrap().is_some());
    assert!(db.get_registered_user(&hybrid_pk).unwrap().is_some());
    assert!(db.get_registered_user(&fresh_pk).unwrap().is_some());
}

#[tokio::test]
async fn maintenance_preserves_free_account_via_last_activity_or_active_slot_independently() {
    let (_, admin_pk) = gen_keypair();
    let (_, activity_bumped_pk) = gen_keypair();
    let (_, active_slot_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.inactive_free_account_days = 60;
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    // Empty at day 90 (30d post expires day 65), saved ONLY by last_activity_at = day 35 (55d < 60d)
    db.register_or_upgrade_user(
        &srv.state.config,
        &activity_bumped_pk,
        "free",
        None,
        None,
        "pow",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &activity_bumped_pk,
        "post",
        None,
        b"short-post",
        &ConditionalPrecondition::None,
        t0 + 35 * 86_400,
    )
    .unwrap();

    // Idle 80d (>= 60d), saved ONLY by unexpired 90d backup uploaded day 10 (expires day 100 > 90)
    db.register_or_upgrade_user(
        &srv.state.config,
        &active_slot_pk,
        "free",
        None,
        None,
        "pow",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &active_slot_pk,
        "backup",
        None,
        b"live-backup",
        &ConditionalPrecondition::None,
        t0 + 10 * 86_400,
    )
    .unwrap();

    db.run_maintenance(&srv.state.config, t0 + 90 * 86_400)
        .unwrap();

    assert!(db
        .get_registered_user(&activity_bumped_pk)
        .unwrap()
        .is_some());
    assert!(db.get_registered_user(&active_slot_pk).unwrap().is_some());
}

#[tokio::test]
async fn suspended_free_account_does_not_consume_pool_cap_and_is_rejected_by_pow_api() {
    let (_, admin_pk) = gen_keypair();
    let (banned_sk, banned_pk) = gen_keypair();
    let (active_sk, active_pk) = gen_keypair();

    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.storage.max_free_users = 1;
    let srv = TestServer::start(cfg).await;

    let t0 = unix_now();
    srv.state
        .db
        .register_or_upgrade_user(&srv.state.config, &banned_pk, "free", None, None, "pow", t0)
        .unwrap();
    srv.state
        .db
        .set_user_status(&banned_pk, AccountStatus::Suspended, t0)
        .unwrap();

    // Suspended account MUST be rejected with 403 on both challenge and submit
    let banned_chal = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": banned_pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(banned_chal.status().as_u16(), 403);

    let pre_ch = create_pow_challenge(srv.state.db.pepper(), &banned_pk, 6, t0);
    let pre_n = solve_pow_nonce(&pre_ch, 6);
    let pre_sig = hex::encode(
        banned_sk
            .sign(
                format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{banned_pk}\n{pre_ch}\n{pre_n}")
                    .as_bytes(),
            )
            .to_bytes(),
    );
    let banned_sub = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": banned_pk,
            "challenge": pre_ch,
            "nonce": pre_n,
            "signature": pre_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(banned_sub.status().as_u16(), 403);

    // Suspended ban record must NOT consume max_free_users = 1, so active_pk succeeds!
    let c_active: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": active_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch = c_active["challenge"].as_str().unwrap();
    let n = solve_pow_nonce(ch, 6);
    let sig = hex::encode(
        active_sk
            .sign(format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{active_pk}\n{ch}\n{n}").as_bytes())
            .to_bytes(),
    );
    let ok_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": active_pk,
            "challenge": ch,
            "nonce": n,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 200);
}

#[tokio::test]
async fn concurrent_subnet_burst_enforces_daily_cap_and_failed_submit_releases_reservation() {
    let (_, admin_pk) = gen_keypair();
    let mut cfg = pow_api_config(&admin_pk, 6);
    cfg.security.max_registrations_per_ipv4_24_per_day = 1;
    let srv = TestServer::start(cfg).await;

    let now = unix_now();
    // 1. Pre-create a valid PoW for bad_pk whose DB write will fail because max_free_users=0 after?
    // Wait: fail via already-used JTI so try_reserve_registration_subnet IS taken then dropped before commit!
    let (fail_sk, fail_pk) = gen_keypair();
    let used_ch = create_pow_challenge(srv.state.db.pepper(), &fail_pk, 6, now);
    let used_jti = format!("pow:{}", sha256_hex(used_ch.as_bytes()));
    srv.state
        .db
        .consume_action_jti(&used_jti, now + 300, now)
        .unwrap();
    let used_n = solve_pow_nonce(&used_ch, 6);
    let used_sig = hex::encode(
        fail_sk
            .sign(
                format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{fail_pk}\n{used_ch}\n{used_n}")
                    .as_bytes(),
            )
            .to_bytes(),
    );
    let fail_resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": fail_pk,
            "challenge": used_ch,
            "nonce": used_n,
            "signature": used_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fail_resp.status().as_u16(), 409);

    // 2. Concurrent valid submissions with cap = 1: dropped reservation must have released the slot,
    //    so EXACTLY 1 concurrent submit returns 200 and the other 4 return 429!
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let (sk, pk) = gen_keypair();
        let ch = create_pow_challenge(srv.state.db.pepper(), &pk, 6, now);
        let n = solve_pow_nonce(&ch, 6);
        let sig = hex::encode(
            sk.sign(format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{pk}\n{ch}\n{n}").as_bytes())
                .to_bytes(),
        );
        let client = srv.client.clone();
        let url = format!("{}/register/pow/submit", srv.base_url);
        set.spawn(async move {
            client
                .post(url)
                .json(&serde_json::json!({
                    "pubkey": pk,
                    "challenge": ch,
                    "nonce": n,
                    "signature": sig,
                }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let mut statuses = Vec::with_capacity(5);
    while let Some(res) = set.join_next().await {
        statuses.push(res.unwrap());
    }
    let ok_count = statuses.iter().filter(|&&s| s == 200).count();
    let throttled_count = statuses.iter().filter(|&&s| s == 429).count();
    assert_eq!(
        ok_count, 1,
        "Exact /24 daily cap of 1 must hold under concurrency: {:?}",
        statuses
    );
    assert_eq!(
        throttled_count, 4,
        "Remaining concurrent requests must get 429: {:?}",
        statuses
    );
}

#[tokio::test]
async fn pow_submit_returns_only_profile_granted_channels() {
    let (_, admin_pk) = gen_keypair();
    let (user_sk, user_pk) = gen_keypair();
    let mut cfg = pow_api_config(&admin_pk, 6);
    // Remove "backup" from free profile while keeping it on "pro"
    let free_prof = cfg
        .profiles
        .get_mut("free")
        .expect("free profile must exist");
    free_prof.channels.remove("backup");
    let srv = TestServer::start(cfg).await;

    let ch_json: serde_json::Value = srv
        .client
        .post(format!("{}/register/pow/challenge", srv.base_url))
        .json(&serde_json::json!({ "pubkey": user_pk }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ch = ch_json["challenge"].as_str().unwrap();
    let n = solve_pow_nonce(ch, 6);
    let sig = hex::encode(
        user_sk
            .sign(format!("HUMOCO-SYNC-POW-REG-V1\n{admin_pk}\n{user_pk}\n{ch}\n{n}").as_bytes())
            .to_bytes(),
    );
    let resp = srv
        .client
        .post(format!("{}/register/pow/submit", srv.base_url))
        .json(&serde_json::json!({
            "pubkey": user_pk,
            "challenge": ch,
            "nonce": n,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    let chans: Vec<String> = body["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        !chans.contains(&"backup".to_string()),
        "free profile omitted backup: {:?}",
        chans
    );
    assert!(chans.contains(&"card".to_string()));
}

#[tokio::test]
async fn browser_landing_page_serves_html_only_for_explicit_text_html_accept() {
    let (_, admin_pk) = gen_keypair();
    let srv = TestServer::start(pow_api_config(&admin_pk, 8)).await;

    // Non-HTML Accept headers must keep returning 405 Method Not Allowed
    for accept in ["*/*", "application/json", "text/html;q=0"] {
        let resp = srv
            .client
            .get(format!("{}/sync.php", srv.base_url))
            .header("Accept", accept)
            .header("Host", "evil.attacker.invalid")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            405,
            "Accept: {} must return 405",
            accept
        );
    }

    // Explicit text/html returns 200 with canonical public_base_url deep-link (ignoring Host header)
    let html_resp = srv
        .client
        .get(format!("{}/sync.php", srv.base_url))
        .header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8")
        .header("Host", "evil.attacker.invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status().as_u16(), 200);
    assert_eq!(
        html_resp
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        html_resp
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Accept")
    );
    let body = html_resp.text().await.unwrap();
    assert!(body.contains("humoco://sync?url="));
    assert!(!body.contains("evil.attacker.invalid"));

    // Root GET / also includes the Open in Human Money App deep-link button
    let root_body = srv
        .client
        .get(format!("{}/", srv.base_url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(root_body.contains("humoco://sync?url="));
}
