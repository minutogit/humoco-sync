mod common;
use common::*;

use ed25519_dalek::Signer;
use humoco_sync_server::config::Config;
use humoco_sync_server::crypto::{
    create_pow_challenge, format_pow_registration_message, leading_zero_bits, sha256_hex,
    unix_now,
};
use humoco_sync_server::db::{AccountStatus, ConditionalPrecondition, DbError};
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
    assert_eq!(
        info["registration"]["gates"],
        serde_json::json!(["pow"])
    );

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
    assert!(srv.state.db.get_registered_user(&user_pk).unwrap().is_none());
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

    // Reusing exact challenge via atomic DB path rejects with 409 even if user were absent
    let (_, second_pk) = gen_keypair();
    let dup_challenge = create_pow_challenge(srv.state.db.pepper(), &second_pk, 6, unix_now());
    let dup_jti = format!("pow:{}", sha256_hex(dup_challenge.as_bytes()));
    srv.state
        .db
        .consume_action_jti(&dup_jti, unix_now() + 300, unix_now())
        .unwrap();
    let dup_err = srv
        .state
        .db
        .register_pow_user_atomic(
            &srv.state.config,
            &second_pk,
            &dup_jti,
            unix_now() + 300,
            unix_now(),
        )
        .unwrap_err();
    assert!(
        matches!(
            dup_err,
            DbError::Http { status: 409, ref message } if message == "PoW challenge already used"
        ),
        "Unexpected dup_err: {:?}",
        dup_err
    );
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
        .json(&serde_json::json!({ "pubkey": u1_pk, "challenge": ch1, "nonce": n1, "signature": s1 }))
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
}

#[tokio::test]
async fn maintenance_prunes_inactive_empty_free_account_and_email_index_but_preserves_protected_accounts() {
    let (_, admin_pk) = gen_keypair();
    let (stale_sk, stale_pk) = gen_keypair();
    let (_, fresh_pk) = gen_keypair();
    let (_, suspended_pk) = gen_keypair();
    let (_, paid_pk) = gen_keypair();
    let (_, hybrid_pk) = gen_keypair();
    let (active_put_sk, active_put_pk) = gen_keypair();

    let cfg = pow_api_config(&admin_pk, 6);
    let srv = TestServer::start(cfg).await;
    let db = &srv.state.db;
    let t0 = unix_now();

    // 1. Stale empty free account with email (uploads 1 card slot at t0, then idle 121 days)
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
        "card",
        None,
        b"old-card",
        &ConditionalPrecondition::None,
        t0,
    )
    .unwrap();
    let _ = stale_sk;

    // 2. Suspended free account (MUST NEVER be deleted even after 200 days)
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

    // 3. Paid non-free-pool account (pro, valid_until far ahead)
    db.register_or_upgrade_user(
        &srv.state.config,
        &paid_pk,
        "pro",
        None,
        Some(365),
        "code",
        t0,
    )
    .unwrap();

    // 4. Hybrid admin_app member who also has a free registered record
    db.register_or_upgrade_user(&srv.state.config, &hybrid_pk, "free", None, None, "open", t0)
        .unwrap();
    db.put_admin_members(&srv.state.config, "card", std::slice::from_ref(&hybrid_pk), t0)
        .unwrap();

    // 5. Active free user who bumps activity via put_slot at day 50
    db.register_or_upgrade_user(
        &srv.state.config,
        &active_put_pk,
        "free",
        None,
        None,
        "pow",
        t0,
    )
    .unwrap();
    db.put_slot(
        &srv.state.config,
        &active_put_pk,
        "backup",
        None,
        b"fresh-backup",
        &ConditionalPrecondition::None,
        t0 + 50 * 86_400,
    )
    .unwrap();
    let _ = active_put_sk;

    // 6. Fresh empty free user registered at day 30 (only 91 days old at day 121 < 120d)
    db.register_or_upgrade_user(
        &srv.state.config,
        &fresh_pk,
        "free",
        None,
        None,
        "pow",
        t0 + 30 * 86_400,
    )
    .unwrap();

    // Run maintenance at t0 + 121 days:
    // - stale_pk slot expired at 90d and last_activity was t0 (121d >= 120d) -> deleted + email freed
    // - active_put_pk bumped last_activity_at to day 50 (only 71d idle < 120d) -> kept!
    let t121 = t0 + 121 * 86_400;
    db.run_maintenance(&srv.state.config, t121).unwrap();

    assert!(
        db.get_registered_user(&stale_pk).unwrap().is_none(),
        "Inactive empty free user past 120d must be removed"
    );
    // Email from stale_pk must now be reusable by another key
    db.check_email_not_used_by_other("stale@example.org", &fresh_pk)
        .unwrap();

    assert_eq!(
        db.get_registered_user(&suspended_pk).unwrap().unwrap().status,
        AccountStatus::Suspended,
        "Suspended free user MUST remain banned forever"
    );
    assert!(db.get_registered_user(&paid_pk).unwrap().is_some());
    assert!(db.get_registered_user(&hybrid_pk).unwrap().is_some());
    assert!(db.get_registered_user(&active_put_pk).unwrap().is_some());
    assert!(db.get_registered_user(&fresh_pk).unwrap().is_some());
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
