use std::collections::{BTreeMap, HashMap};

use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    bucket_purge_after_secs, compute_bucket_init_head, compute_bucket_step_head, decode_hex_fixed,
    decode_quarter, derive_bucket, derive_slot_file_id, format_quarter, parse_quarter,
    required_lock_pow_bits, AnchorManifest, ConflictProvenance, GenesisTicket, LockCommittee,
    LockEntry, LockPubKey, LockReceipt, LockReceiptKind, QuorumCertificate,
    LOCK_ENTRY_IDENTITY_LEN, LOCK_ENTRY_WIRE_LEN,
};
use redb::{ReadableTable, ReadableTableMetadata, WriteTransaction};
use serde::{Deserialize, Serialize};
use sha3::{Digest as _, Sha3_256};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::crypto::{
    format_lock_delegate_signature_message, format_lock_probe_signature_message,
    format_lock_selftest_signature_message, is_valid_lock_delegation_url, sha256_hex,
    verify_ed25519_hex,
};
use crate::db::{
    AccountStatus, DbError, RegisteredUserRecord, SyncDb, ADMIN_MEMBERS, LOCK_ANCHORS,
    LOCK_BUCKETS, LOCK_CONFLICTS, LOCK_ENTRIES, LOCK_FILE_INDEX, LOCK_OUTPUT_CLAIMS,
    LOCK_QUARTER_INDEX, LOCK_ROTATIONS, NONCES, REGISTERED_USERS, SERVER_META,
};
use crate::lock_rotation::{
    manifests_share_chain_prefix, AnchorRotationRecord, LockEntryStorageExt,
};

pub(crate) const LOCK_KEY_META: &str = "lock_key";
const LOCK_DELEGATION_META: &str = "lock_delegation";
const LOCK_SELFTEST_META: &str = "lock_selftest";
pub(crate) const LOCK_USED_INODES_META: &str = "lock_used_inodes";
const LOCK_SELFTEST_PROBE_META: &str = "lock_selftest_probe";
const TICKET_POW_WINDOW_SECS: u64 = 300;
const TICKET_POW_REPLAY_TTL_SECS: u64 = 600;
const MAX_LOCK_BATCH_ENTRIES: usize = 64;

/// FIPS 202 `SHA3-256(b"abc")` KAT digest used by `?lock_selftest`.
const SHA3_256_ABC_KAT_HEX: &str =
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockDelegation {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub admin_pub: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub lock_pub: LockPubKey,
    pub write_url: String,
    pub read_url: String,
    pub issued_at: u64,
    #[serde(with = "humoco_proto::types::serde_hex_64")]
    pub sig: [u8; 64],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelftestChecks {
    pub ext_sodium: String,
    pub sha3_256: String,
    pub atomic_link_eexist: String,
    pub fsync: String,
    pub ignore_user_abort: String,
    pub storage_writable: String,
    pub inode_budget: String,
    pub fastcgi_finish_request: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelftestReport {
    pub runtime: String,
    pub checked_at: u64,
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub lock_pub: LockPubKey,
    pub php_version: Option<String>,
    pub checks: SelftestChecks,
    pub free_inodes: u64,
    pub all_passed: bool,
    #[serde(with = "humoco_proto::types::serde_hex_64")]
    pub sig: [u8; 64],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockTicketRequest {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    pub retain_until_quarter: u16,
    pub pow_timestamp: Option<u64>,
    pub pow_nonce: Option<u64>,
    #[serde(default, with = "humoco_proto::types::serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBatchRequest {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub bucket: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub recipient_nonce: [u8; 32],
    pub entries: Vec<String>,
    pub manifest: Option<AnchorManifest>,
    pub genesis_ticket: Option<GenesisTicket>,
    pub known_head_receipt: Option<LockReceipt>,
    #[serde(default)]
    pub quorum_certificates: Vec<QuorumCertificate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBatchConflict {
    pub entry_index: usize,
    pub slot: String,
    pub receipt: LockReceipt,
    pub competing_entry: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBatchResponse {
    pub status: String,
    pub bucket: String,
    pub retain_until_quarter: u16,
    pub receipts: Vec<LockReceipt>,
    pub conflict: Option<LockBatchConflict>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BucketFreezeState {
    Active,
    PreProposal {
        frozen_at: u64,
        expires_at: u64,
    },
    PermanentProposal {
        from_rev: u64,
        #[serde(with = "humoco_proto::types::serde_hex_32")]
        proposal_hash: [u8; 32],
        frozen_at: u64,
        effective_at: u64,
    },
    SelfFrozen {
        frozen_at: u64,
        reason: String,
    },
    EpochFrozen {
        committed_rev: u64,
        frozen_at: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockBucketRecord {
    pub anchor_id: [u8; 32],
    pub retain_until_quarter: u16,
    pub creator_mig_pub: [u8; 32],
    pub write_seq: u64,
    pub bucket_head: [u8; 32],
    #[serde(default, with = "humoco_proto::types::serde_hex_opt_32")]
    pub bound_root_slot: Option<[u8; 32]>,
    #[serde(default)]
    pub ticket_admitted: bool,
    #[serde(default)]
    pub entry_count: u64,
    pub freeze_state: BucketFreezeState,
}

pub enum TicketCallerAuth<'a> {
    SignedMember {
        pubkey_hex: &'a str,
        timestamp: i64,
        nonce: &'a str,
        sig: &'a str,
        raw_body: &'a [u8],
    },
    UnauthenticatedPow,
}

struct PendingReceipt {
    kind: LockReceiptKind,
    slot: [u8; 32],
    child_lock: [u8; 32],
    entry_hash: [u8; 32],
    write_seq: u64,
    bucket_head: [u8; 32],
}

struct PendingConflict {
    idx: usize,
    slot: [u8; 32],
    receipt: PendingReceipt,
    stored_hex: String,
}

enum LockBatchTxOutcome {
    Frozen {
        status_code: u16,
        body: serde_json::Value,
    },
    OutputBranchClaimed {
        parent_slot: String,
        output_branch: u8,
    },
    MissingParent,
    BucketEntryLimitReached,
    Committed {
        retain_until_quarter: u16,
        manifest_revision: u64,
        pending_receipts: Vec<PendingReceipt>,
        conflict: Option<Box<PendingConflict>>,
    },
}

pub(crate) fn is_quarter_retention_expired(retain_until_quarter: u16, now_secs: u64) -> bool {
    bucket_purge_after_secs(retain_until_quarter)
        .map(|purge_at| now_secs >= purge_at)
        .unwrap_or(true)
}

struct ConflictQcScope<'a> {
    active_manifest: Option<&'a AnchorManifest>,
    anchor_id: &'a [u8; 32],
    retain_until_quarter: u16,
    origin_rev: u64,
    current_revision: u64,
}

enum GroupQcResolution {
    StrictWinner(Box<LockEntry>),
    EqualRevTie,
    NoQc,
}

fn max_valid_qc_rev_for_conflict(
    entry: &LockEntry,
    entry_hash: [u8; 32],
    qcs: &[QuorumCertificate],
    scope: &ConflictQcScope<'_>,
) -> Option<u64> {
    let manifest = scope.active_manifest?;
    let min_rev = scope.origin_rev.max(1);
    if min_rev > scope.current_revision {
        return None;
    }
    for r in (min_rev..=scope.current_revision).rev() {
        let Ok(comm_r) = manifest.committee_for_revision(r) else {
            continue;
        };
        if r < scope.current_revision && comm_r.threshold < 2 {
            continue;
        }
        let matched = qcs.iter().any(|qc| {
            qc.slot == entry.slot
                && qc.child_lock == entry.child_lock
                && qc.receipts.iter().all(|rcpt| rcpt.entry_hash == entry_hash)
                && qc
                    .verify_with_anchor_and_revision(
                        &comm_r,
                        scope.anchor_id,
                        scope.retain_until_quarter,
                        r,
                    )
                    .is_ok()
        });
        if matched {
            return Some(r);
        }
    }
    None
}

fn resolve_strict_qc_winner(
    entries: &[LockEntry],
    qcs: &[QuorumCertificate],
    scope: &ConflictQcScope<'_>,
) -> GroupQcResolution {
    if qcs.is_empty() {
        return GroupQcResolution::NoQc;
    }
    let mut best_rev: Option<u64> = None;
    let mut best_entries: Vec<LockEntry> = Vec::new();
    for entry in entries {
        if let Ok(eh) = entry.entry_hash() {
            if let Some(rev) = max_valid_qc_rev_for_conflict(entry, eh, qcs, scope) {
                match best_rev {
                    Some(cur) if rev > cur => {
                        best_rev = Some(rev);
                        best_entries = vec![entry.clone()];
                    }
                    Some(cur) if rev == cur => {
                        best_entries.push(entry.clone());
                    }
                    None => {
                        best_rev = Some(rev);
                        best_entries = vec![entry.clone()];
                    }
                    _ => {}
                }
            }
        }
    }
    match (best_rev, best_entries.len()) {
        (Some(_), 1) => {
            GroupQcResolution::StrictWinner(Box::new(best_entries.into_iter().next().unwrap()))
        }
        (Some(_), n) if n >= 2 => GroupQcResolution::EqualRevTie,
        _ => GroupQcResolution::NoQc,
    }
}

fn has_valid_qc_for_entry(
    entry: &LockEntry,
    entry_hash: [u8; 32],
    qcs: &[QuorumCertificate],
    active_committee: Option<&LockCommittee>,
    anchor_id: &[u8; 32],
    retain_until_quarter: u16,
    current_revision: u64,
) -> bool {
    let Some(comm) = active_committee else {
        return false;
    };
    qcs.iter().any(|qc| {
        qc.slot == entry.slot
            && qc.child_lock == entry.child_lock
            && qc.receipts.iter().all(|r| r.entry_hash == entry_hash)
            && qc
                .verify_with_anchor_and_revision(
                    comm,
                    anchor_id,
                    retain_until_quarter,
                    current_revision,
                )
                .is_ok()
    })
}

pub(crate) fn load_lock_signing_key_read(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<SigningKey, DbError> {
    let raw = meta
        .get(LOCK_KEY_META)?
        .ok_or_else(|| DbError::Backend("Missing SERVER_META['lock_key']".to_string()))?;
    let bytes = raw.value();
    if bytes.len() != 32 {
        return Err(DbError::Backend("Corrupted lock_key length".to_string()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(bytes);
    Ok(SigningKey::from_bytes(&seed))
}

pub(crate) fn read_used_inodes(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<u64, DbError> {
    match meta.get(LOCK_USED_INODES_META)? {
        Some(g) if g.value().len() == 8 => {
            let arr: [u8; 8] = g
                .value()
                .try_into()
                .map_err(|_| DbError::Backend("invalid used_inodes".to_string()))?;
            Ok(u64::from_le_bytes(arr))
        }
        Some(_) => Err(DbError::Backend("corrupted lock_used_inodes".to_string())),
        None => Ok(0),
    }
}

fn sign_lock_receipt(
    lock_sk: &SigningKey,
    bucket: [u8; 32],
    retain_until_quarter: u16,
    manifest_revision: u64,
    recipient_nonce: [u8; 32],
    pending: PendingReceipt,
) -> LockReceipt {
    let mut r = LockReceipt {
        kind: pending.kind,
        lock_pub: lock_sk.verifying_key().to_bytes(),
        bucket,
        slot: pending.slot,
        child_lock: pending.child_lock,
        entry_hash: pending.entry_hash,
        retain_until_quarter,
        manifest_revision,
        write_seq: pending.write_seq,
        bucket_head: pending.bucket_head,
        recipient_nonce,
        sig: [0u8; 64],
    };
    r.sig = lock_sk.sign(&r.digest()).to_bytes();
    r
}

pub(crate) fn bucket_entry_prefix(bucket_hex: &str) -> String {
    format!("{}:", bucket_hex)
}

pub(crate) fn bucket_slot_key(bucket_hex: &str, slot_hex: &str) -> String {
    format!("{}:{}", bucket_hex, slot_hex)
}

pub(crate) fn output_claim_key(
    bucket_hex: &str,
    parent_slot_hex: &str,
    output_branch: u8,
) -> String {
    format!("{}:{}:{}", bucket_hex, parent_slot_hex, output_branch)
}

pub(crate) fn quarter_index_key(quarter: u16, bucket_hex: &str) -> String {
    format!("{:05}:{}", quarter, bucket_hex)
}

pub(crate) fn file_index_key(quarter_str: &str, bucket_hex: &str, file_hex: &str) -> String {
    format!("{}/{}/{}", quarter_str, bucket_hex, file_hex)
}

pub(crate) fn remove_keys_with_prefix(
    table: &mut redb::Table<'_, &str, &[u8]>,
    prefix: &str,
) -> Result<Vec<(String, Vec<u8>)>, DbError> {
    let mut matched = Vec::new();
    for entry in table.iter()? {
        let (k, v) = entry?;
        if k.value().starts_with(prefix) {
            matched.push((k.value().to_string(), v.value().to_vec()));
        }
    }
    for (k, _) in &matched {
        let _ = table.remove(k.as_str())?;
    }
    Ok(matched)
}

impl SyncDb {
    pub fn lock_pubkey_bytes(&self) -> Result<[u8; 32], DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        Ok(load_lock_signing_key_read(&meta)?
            .verifying_key()
            .to_bytes())
    }

    pub fn lock_pubkey_hex(&self) -> Result<String, DbError> {
        Ok(hex::encode(self.lock_pubkey_bytes()?))
    }

    pub fn sign_slot_ack(
        &self,
        pubkey: &str,
        channel: &str,
        etag: &str,
        timestamp: u64,
    ) -> Result<serde_json::Value, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        let lock_sk = load_lock_signing_key_read(&meta)?;
        let lock_pub_hex = hex::encode(lock_sk.verifying_key().to_bytes());
        let msg = format!(
            "HUMOCO-SLOT-ACK-V1\n{}\n{}\n{}\n{}\n{}",
            lock_pub_hex, pubkey, channel, etag, timestamp
        );
        let sig_hex = hex::encode(lock_sk.sign(msg.as_bytes()).to_bytes());
        Ok(serde_json::json!({
            "lock_pub": lock_pub_hex,
            "pubkey": pubkey,
            "channel": channel,
            "etag": etag,
            "timestamp": timestamp,
            "sig": sig_hex,
        }))
    }

    pub fn get_lock_delegation(&self) -> Result<Option<LockDelegation>, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        match meta.get(LOCK_DELEGATION_META)? {
            Some(g) => Ok(Some(serde_json::from_slice(g.value())?)),
            None => Ok(None),
        }
    }

    pub fn set_lock_delegation(
        &self,
        cfg: &Config,
        del: LockDelegation,
    ) -> Result<LockDelegation, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        if cfg.server.admin_pubkey.is_empty() {
            return Err(DbError::http(
                403,
                "server.admin_pubkey must be configured to delegate lock key",
            ));
        }
        let admin_pub_hex = hex::encode(del.admin_pub);
        if admin_pub_hex != cfg.server.admin_pubkey {
            return Err(DbError::http(
                403,
                "Delegation admin_pub does not match configured admin_pubkey",
            ));
        }
        let lock_pub = self.lock_pubkey_bytes()?;
        if del.lock_pub != lock_pub {
            return Err(DbError::http(
                400,
                "Delegation lock_pub does not match this server's lock_pub",
            ));
        }
        if del.issued_at == 0
            || !is_valid_lock_delegation_url(&del.write_url)
            || !is_valid_lock_delegation_url(&del.read_url)
        {
            return Err(DbError::http(400, "Invalid lock delegation payload"));
        }

        let lock_pub_hex = hex::encode(del.lock_pub);
        let msg = format_lock_delegate_signature_message(
            &admin_pub_hex,
            &lock_pub_hex,
            &del.write_url,
            &del.read_url,
            del.issued_at,
        );
        let sig_hex = hex::encode(del.sig);
        if !verify_ed25519_hex(&admin_pub_hex, &sig_hex, msg.as_bytes()) {
            return Err(DbError::http(401, "Invalid lock delegation signature"));
        }

        let write_txn = self.raw_db().begin_write()?;
        {
            let mut meta = write_txn.open_table(SERVER_META)?;
            let encoded = serde_json::to_vec(&del)?;
            meta.insert(LOCK_DELEGATION_META, encoded.as_slice())?;
        }
        write_txn.commit()?;
        Ok(del)
    }

    pub fn get_or_run_lock_selftest(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<SelftestReport, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        {
            let read_txn = self.raw_db().begin_read()?;
            let meta = read_txn.open_table(SERVER_META)?;
            if let Some(g) = meta.get(LOCK_SELFTEST_META)? {
                let report: SelftestReport = serde_json::from_slice(g.value())?;
                return Ok(report);
            }
        }
        self.run_lock_selftest(cfg, now_secs)
    }

    pub fn run_lock_selftest(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<SelftestReport, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }

        let sha3_ok = hex::encode(Sha3_256::digest(b"abc")) == SHA3_256_ABC_KAT_HEX;
        let write_txn = self.raw_db().begin_write()?;
        let (lock_sk, used_inodes, storage_writable) = {
            let mut meta = write_txn.open_table(SERVER_META)?;
            let sk = load_lock_signing_key_read(&meta)?;
            let used = read_used_inodes(&meta)?;
            let probe_bytes = now_secs.to_le_bytes();
            let writable = meta
                .insert(LOCK_SELFTEST_PROBE_META, probe_bytes.as_slice())
                .is_ok();
            (sk, used, writable)
        };
        write_txn.commit()?;

        let free_inodes = cfg.lock.max_inodes.saturating_sub(used_inodes);
        let inode_ok = free_inodes > 0;
        let all_passed = sha3_ok && storage_writable && inode_ok;

        let checks = SelftestChecks {
            ext_sodium: "not_applicable".to_string(),
            sha3_256: if sha3_ok { "pass" } else { "fail" }.to_string(),
            atomic_link_eexist: "not_applicable".to_string(),
            fsync: if storage_writable { "pass" } else { "fail" }.to_string(),
            ignore_user_abort: "not_applicable".to_string(),
            storage_writable: if storage_writable { "pass" } else { "fail" }.to_string(),
            inode_budget: if inode_ok { "pass" } else { "fail" }.to_string(),
            fastcgi_finish_request: "not_applicable".to_string(),
        };

        let lock_pub = lock_sk.verifying_key().to_bytes();
        let lock_pub_hex = hex::encode(lock_pub);
        let canonical_checks_line = format!(
            "{},{},{},{},{},{},{},{},{}",
            checks.ext_sodium,
            checks.sha3_256,
            checks.atomic_link_eexist,
            checks.fsync,
            checks.ignore_user_abort,
            checks.storage_writable,
            checks.inode_budget,
            checks.fastcgi_finish_request,
            free_inodes
        );
        let checks_digest_hex = sha256_hex(canonical_checks_line.as_bytes());
        let msg = format_lock_selftest_signature_message(
            "rust",
            now_secs,
            &lock_pub_hex,
            all_passed,
            &checks_digest_hex,
        );
        let sig = lock_sk.sign(msg.as_bytes()).to_bytes();

        let report = SelftestReport {
            runtime: "rust".to_string(),
            checked_at: now_secs,
            lock_pub,
            php_version: None,
            checks,
            free_inodes,
            all_passed,
            sig,
        };

        let save_txn = self.raw_db().begin_write()?;
        {
            let mut meta = save_txn.open_table(SERVER_META)?;
            let encoded = serde_json::to_vec(&report)?;
            meta.insert(LOCK_SELFTEST_META, encoded.as_slice())?;
        }
        save_txn.commit()?;
        Ok(report)
    }

    pub fn sign_lock_probe(
        &self,
        cfg: &Config,
        client_nonce: &str,
        now_secs: u64,
    ) -> Result<serde_json::Value, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        let clean_nonce = client_nonce.trim();
        let nonce_bytes = decode_hex_fixed::<32>(clean_nonce).map_err(|_| {
            DbError::http(
                400,
                "Invalid probe client_nonce (expected 64 lowercase hex)",
            )
        })?;
        if nonce_bytes == [0u8; 32] {
            return Err(DbError::http(400, "Probe client_nonce must be non-zero"));
        }

        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        let lock_sk = load_lock_signing_key_read(&meta)?;
        let lock_pub_hex = hex::encode(lock_sk.verifying_key().to_bytes());
        let msg = format_lock_probe_signature_message(&lock_pub_hex, clean_nonce, now_secs);
        let sig_hex = hex::encode(lock_sk.sign(msg.as_bytes()).to_bytes());

        Ok(serde_json::json!({
            "probe_ok": true,
            "lock_pub": lock_pub_hex,
            "client_nonce": clean_nonce,
            "server_time": now_secs,
            "sig": sig_hex,
        }))
    }

    pub fn get_lock_info_json(
        &self,
        cfg: &Config,
        now_secs: u64,
    ) -> Result<serde_json::Value, DbError> {
        if !cfg.lock.enabled {
            return Ok(serde_json::Value::Null);
        }
        let selftest = self.get_or_run_lock_selftest(cfg, now_secs)?;
        let read_txn = self.raw_db().begin_read()?;
        let meta = read_txn.open_table(SERVER_META)?;
        let lock_pub_hex = hex::encode(
            load_lock_signing_key_read(&meta)?
                .verifying_key()
                .as_bytes(),
        );
        let delegation = match meta.get(LOCK_DELEGATION_META)? {
            Some(g) => Some(serde_json::from_slice::<LockDelegation>(g.value())?),
            None => None,
        };
        let used_inodes = read_used_inodes(&meta)?;
        let inode_warning =
            used_inodes.saturating_mul(100) >= cfg.lock.max_inodes.saturating_mul(80);

        Ok(serde_json::json!({
            "lock_pub": lock_pub_hex,
            "delegation": delegation,
            "max_retention_quarter": cfg.lock.max_retention_quarter,
            "max_inodes": cfg.lock.max_inodes,
            "used_inodes": used_inodes,
            "inode_warning": inode_warning,
            "max_entries_per_bucket": cfg.lock.max_entries_per_bucket,
            "max_entries_per_bound_bucket": cfg.lock.max_entries_per_bound_bucket,
            "pow_base_bits": cfg.lock.pow_base_bits,
            "allow_pow_tickets": cfg.lock.allow_pow_tickets,
            "ticket_pow_bits": cfg.lock.ticket_pow_bits,
            "selftest": selftest,
        }))
    }

    pub fn issue_genesis_ticket(
        &self,
        cfg: &Config,
        caller: TicketCallerAuth<'_>,
        req: LockTicketRequest,
        now_secs: u64,
    ) -> Result<GenesisTicket, DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        if decode_quarter(req.retain_until_quarter).is_err() {
            return Err(DbError::http(400, "Invalid retain_until_quarter"));
        }
        if req.bound_root_slot == Some([0u8; 32]) {
            return Err(DbError::http(400, "bound_root_slot must be non-zero"));
        }
        if is_quarter_retention_expired(req.retain_until_quarter, now_secs) {
            return Err(DbError::http(410, "retention_expired"));
        }
        if req.retain_until_quarter > cfg.lock.max_retention_quarter {
            return Err(DbError::http(
                422,
                "Requested retain_until_quarter exceeds server lock.max_retention_quarter",
            ));
        }

        let write_txn = self.raw_db().begin_write()?;
        let ticket = {
            let meta = write_txn.open_table(SERVER_META)?;
            let mut nonces = write_txn.open_table(NONCES)?;
            let admin_table = write_txn.open_table(ADMIN_MEMBERS)?;
            let mut reg_table = write_txn.open_table(REGISTERED_USERS)?;
            let buckets = write_txn.open_table(LOCK_BUCKETS)?;

            // Authorize caller + replay protection
            match caller {
                TicketCallerAuth::SignedMember {
                    pubkey_hex,
                    timestamp,
                    nonce,
                    sig,
                    raw_body,
                } => {
                    if !crate::crypto::check_timestamp_window(timestamp, now_secs) {
                        return Err(DbError::http(401, "Timestamp outside allowed window"));
                    }
                    let body_hash = sha256_hex(raw_body);
                    let msg = crate::crypto::parse_member_message(
                        "POST",
                        "lock_ticket",
                        timestamp,
                        nonce,
                        &body_hash,
                    );
                    if !verify_ed25519_hex(pubkey_hex, sig, msg.as_bytes()) {
                        return Err(DbError::http(401, "Invalid request signature"));
                    }

                    // Consume request nonce
                    if let Some(exp) = nonces.get(nonce)?.map(|g| g.value()) {
                        if exp >= now_secs {
                            return Err(DbError::http(409, "Nonce already used"));
                        }
                    }
                    nonces.insert(
                        nonce,
                        now_secs.saturating_add(crate::crypto::NONCE_TTL_SECS),
                    )?;

                    let is_server_admin = !cfg.server.admin_pubkey.is_empty()
                        && pubkey_hex == cfg.server.admin_pubkey;
                    let is_lock_admin_member = cfg.mode.enable_admin_app
                        && admin_table
                            .get(format!("lock:{}", pubkey_hex).as_str())?
                            .is_some();
                    let is_active_unrestricted_registered = if cfg.mode.enable_public_registration {
                        match reg_table.get(pubkey_hex)? {
                            Some(g) => {
                                let rec: RegisteredUserRecord = serde_json::from_slice(g.value())?;
                                rec.status == AccountStatus::Active
                                    && rec.valid_until.is_none_or(|v| now_secs <= v)
                            }
                            None => false,
                        }
                    } else {
                        false
                    };

                    if !is_server_admin
                        && !is_lock_admin_member
                        && !is_active_unrestricted_registered
                    {
                        return Err(DbError::http(
                            403,
                            "Account is not authorized for lock tickets",
                        ));
                    }
                }
                TicketCallerAuth::UnauthenticatedPow => {
                    if !cfg.lock.allow_pow_tickets {
                        return Err(DbError::http(
                            401,
                            "Authentication required for lock_ticket",
                        ));
                    }
                    let pow_ts = req
                        .pow_timestamp
                        .ok_or_else(|| DbError::http(400, "Missing pow_timestamp"))?;
                    let pow_nonce = req
                        .pow_nonce
                        .ok_or_else(|| DbError::http(400, "Missing pow_nonce"))?;
                    if now_secs.abs_diff(pow_ts) > TICKET_POW_WINDOW_SECS {
                        return Err(DbError::http(
                            401,
                            "Ticket PoW timestamp outside allowed 300s window",
                        ));
                    }
                    if !humoco_proto::verify_ticket_pow(
                        &req.anchor_id,
                        req.retain_until_quarter,
                        pow_ts,
                        pow_nonce,
                        cfg.lock.ticket_pow_bits,
                    ) {
                        return Err(DbError::http(422, "Insufficient lock_ticket proof-of-work"));
                    }
                    let tuple_key = format!(
                        "ticket_pow:{}:{}:{}:{}",
                        hex::encode(req.anchor_id),
                        req.retain_until_quarter,
                        pow_ts,
                        pow_nonce
                    );
                    if let Some(exp) = nonces.get(tuple_key.as_str())?.map(|g| g.value()) {
                        if exp >= now_secs {
                            return Err(DbError::http(409, "Ticket PoW replay rejected"));
                        }
                    }
                    nonces.insert(
                        tuple_key.as_str(),
                        now_secs.saturating_add(TICKET_POW_REPLAY_TTL_SECS),
                    )?;
                }
            }

            let lock_sk = load_lock_signing_key_read(&meta)?;
            let lock_pub = lock_sk.verifying_key().to_bytes();

            let bucket = derive_bucket(&req.anchor_id, &lock_pub);
            let bucket_hex = hex::encode(bucket);
            let bucket_exists = if let Some(g) = buckets.get(bucket_hex.as_str())? {
                let b: LockBucketRecord = serde_json::from_slice(g.value())?;
                if is_quarter_retention_expired(b.retain_until_quarter, now_secs) {
                    return Err(DbError::http(410, "retention_expired"));
                }
                if (b.ticket_admitted || b.bound_root_slot.is_some())
                    && b.bound_root_slot != req.bound_root_slot
                {
                    return Err(DbError::http(
                        409,
                        "bound_root_slot mismatch with existing bucket",
                    ));
                }
                match b.freeze_state {
                    BucketFreezeState::SelfFrozen { .. } => {
                        return Err(DbError::http(409, "bucket_self_frozen"));
                    }
                    BucketFreezeState::EpochFrozen { .. } => {
                        return Err(DbError::http(409, "epoch_frozen"));
                    }
                    BucketFreezeState::PreProposal { expires_at, .. } if now_secs < expires_at => {
                        return Err(DbError::http(409, "pre_proposal_frozen"));
                    }
                    BucketFreezeState::PermanentProposal { .. } => {
                        return Err(DbError::http(409, "proposal_frozen"));
                    }
                    BucketFreezeState::Active | BucketFreezeState::PreProposal { .. } => {}
                }
                true
            } else {
                false
            };

            if !bucket_exists && buckets.len()? >= cfg.lock.max_buckets {
                return Err(DbError::http(507, "Lock bucket budget exhausted"));
            }
            let used_inodes = read_used_inodes(&meta)?;
            if used_inodes >= cfg.lock.max_inodes {
                return Err(DbError::http(507, "Lock inode budget exhausted"));
            }

            let mut ticket = GenesisTicket {
                anchor_id: req.anchor_id,
                retain_until_quarter: req.retain_until_quarter,
                issued_at: now_secs,
                lock_pub,
                bound_root_slot: req.bound_root_slot,
                sig: [0u8; 64],
            };
            ticket.sig = lock_sk.sign(&ticket.digest()).to_bytes();
            if let TicketCallerAuth::SignedMember { pubkey_hex, .. } = caller {
                Self::bump_registered_activity_in_txn(&mut reg_table, pubkey_hex, now_secs)?;
            }
            ticket
        };
        write_txn.commit()?;
        Ok(ticket)
    }

    pub fn process_lock_batch(
        &self,
        cfg: &Config,
        req: LockBatchRequest,
        now_secs: u64,
    ) -> Result<(u16, serde_json::Value), DbError> {
        if !cfg.lock.enabled {
            return Err(DbError::http(404, "Lock channel is disabled"));
        }
        if req.entries.is_empty() || req.entries.len() > MAX_LOCK_BATCH_ENTRIES {
            return Err(DbError::http(400, "Lock batch must contain 1..=64 entries"));
        }
        if req.recipient_nonce == [0u8; 32] {
            return Err(DbError::http(400, "recipient_nonce must be non-zero"));
        }

        let lock_pub = self.lock_pubkey_bytes()?;
        let expected_bucket = derive_bucket(&req.anchor_id, &lock_pub);
        if req.bucket != expected_bucket {
            return Err(DbError::http(
                400,
                "bucket does not match derive_bucket(anchor_id, lock_pub)",
            ));
        }

        let mut parsed_entries = Vec::with_capacity(req.entries.len());
        for raw_hex in &req.entries {
            if raw_hex.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(DbError::http(400, "Entry hex must be lowercase"));
            }
            let entry = LockEntry::from_wire_hex(raw_hex)
                .map_err(|e| DbError::http(400, format!("Invalid LockEntry wire bytes: {}", e)))?;
            parsed_entries.push(entry);
        }

        // Verify known_head_receipt BEFORE touching bucket freeze state (SPEC §6.6.4 step 1).
        if let Some(ref kr) = req.known_head_receipt {
            if kr.lock_pub != lock_pub || kr.bucket != req.bucket {
                return Err(DbError::http(
                    400,
                    "known_head_receipt lock_pub or bucket mismatch",
                ));
            }
            if decode_quarter(kr.retain_until_quarter).is_err()
                || kr.manifest_revision == 0
                || !kr.verify_signature()
            {
                return Err(DbError::http(
                    401,
                    "Invalid signature on known_head_receipt",
                ));
            }
        }

        let bucket_hex = hex::encode(req.bucket);
        let write_txn = self.raw_db().begin_write()?;
        let outcome = Self::execute_lock_batch_in_txn(
            &write_txn,
            cfg,
            &req,
            &parsed_entries,
            lock_pub,
            &bucket_hex,
            now_secs,
        )?;

        match outcome {
            LockBatchTxOutcome::Frozen { status_code, body } => {
                write_txn.commit()?;
                Ok((status_code, body))
            }
            LockBatchTxOutcome::OutputBranchClaimed {
                parent_slot,
                output_branch,
            } => {
                drop(write_txn);
                Ok((
                    409,
                    serde_json::json!({
                        "error": "output_branch_already_claimed",
                        "parent_slot": parent_slot,
                        "output_branch": output_branch,
                    }),
                ))
            }
            LockBatchTxOutcome::BucketEntryLimitReached => {
                drop(write_txn);
                Ok((
                    507,
                    serde_json::json!({
                        "error": humoco_proto::LOCK_ERR_BUCKET_ENTRY_LIMIT_REACHED,
                    }),
                ))
            }
            LockBatchTxOutcome::MissingParent => {
                drop(write_txn);
                Ok((
                    422,
                    serde_json::json!({
                        "error": humoco_proto::LOCK_ERR_MISSING_PARENT,
                        "detail": "Missing causal parent lock entry for spend depth >= 1",
                    }),
                ))
            }
            LockBatchTxOutcome::Committed {
                retain_until_quarter,
                manifest_revision,
                pending_receipts,
                conflict,
            } => {
                // Commit before signing receipts, and NEVER commit on OutputBranchClaimed abort.
                write_txn.commit()?;
                // Sign receipts ONLY AFTER write_txn.commit() succeeded!
                let read_txn = self.raw_db().begin_read()?;
                let meta = read_txn.open_table(SERVER_META)?;
                let lock_sk = load_lock_signing_key_read(&meta)?;

                let signed_receipts: Vec<LockReceipt> = pending_receipts
                    .into_iter()
                    .map(|p| {
                        sign_lock_receipt(
                            &lock_sk,
                            req.bucket,
                            retain_until_quarter,
                            manifest_revision,
                            req.recipient_nonce,
                            p,
                        )
                    })
                    .collect();

                let (status, conflict_dto) = if let Some(pc) = conflict {
                    let c_receipt = sign_lock_receipt(
                        &lock_sk,
                        req.bucket,
                        retain_until_quarter,
                        manifest_revision,
                        req.recipient_nonce,
                        pc.receipt,
                    );
                    (
                        "conflict".to_string(),
                        Some(LockBatchConflict {
                            entry_index: pc.idx,
                            slot: hex::encode(pc.slot),
                            receipt: c_receipt,
                            competing_entry: pc.stored_hex,
                        }),
                    )
                } else {
                    ("ok".to_string(), None)
                };

                let resp = LockBatchResponse {
                    status,
                    bucket: bucket_hex,
                    retain_until_quarter,
                    receipts: signed_receipts,
                    conflict: conflict_dto,
                };
                Ok((200, serde_json::to_value(resp)?))
            }
        }
    }

    fn execute_lock_batch_in_txn(
        write_txn: &WriteTransaction,
        cfg: &Config,
        req: &LockBatchRequest,
        parsed_entries: &[LockEntry],
        lock_pub: LockPubKey,
        bucket_hex: &str,
        now_secs: u64,
    ) -> Result<LockBatchTxOutcome, DbError> {
        let mut meta = write_txn.open_table(SERVER_META)?;
        let mut buckets = write_txn.open_table(LOCK_BUCKETS)?;
        let mut entries_tbl = write_txn.open_table(LOCK_ENTRIES)?;
        let mut conflicts_tbl = write_txn.open_table(LOCK_CONFLICTS)?;
        let mut claims_tbl = write_txn.open_table(LOCK_OUTPUT_CLAIMS)?;
        let mut file_idx = write_txn.open_table(LOCK_FILE_INDEX)?;
        let mut quarter_idx = write_txn.open_table(LOCK_QUARTER_INDEX)?;
        let mut rotations_tbl = write_txn.open_table(LOCK_ROTATIONS)?;
        let mut anchors_tbl = write_txn.open_table(LOCK_ANCHORS)?;

        let mut existing_bucket: Option<LockBucketRecord> = match buckets.get(bucket_hex)? {
            Some(g) => Some(serde_json::from_slice(g.value())?),
            None => None,
        };

        // Step 1: Retention check BEFORE rollback tombstone + Rollback Self-Freeze Check (SPEC §6.6.4 step 1)
        if let Some(ref kr) = req.known_head_receipt {
            if is_quarter_retention_expired(kr.retain_until_quarter, now_secs) {
                return Ok(LockBatchTxOutcome::Frozen {
                    status_code: 410,
                    body: serde_json::json!({
                        "error": "retention_expired",
                    }),
                });
            }
            match existing_bucket {
                None => {
                    let tomb = LockBucketRecord {
                        anchor_id: req.anchor_id,
                        retain_until_quarter: kr.retain_until_quarter,
                        creator_mig_pub: [0u8; 32],
                        write_seq: kr.write_seq,
                        bucket_head: kr.bucket_head,
                        bound_root_slot: None,
                        ticket_admitted: false,
                        entry_count: 0,
                        freeze_state: BucketFreezeState::SelfFrozen {
                            frozen_at: now_secs,
                            reason: "Rollback detected: client presented valid signed receipt for missing bucket".to_string(),
                        },
                    };
                    let bytes = serde_json::to_vec(&tomb)?;
                    buckets.insert(bucket_hex, bytes.as_slice())?;
                    quarter_idx.insert(
                        quarter_index_key(kr.retain_until_quarter, bucket_hex).as_str(),
                        &[] as &[u8],
                    )?;
                    return Ok(LockBatchTxOutcome::Frozen {
                        status_code: 409,
                        body: serde_json::json!({
                            "error": "bucket_self_frozen",
                            "bucket": bucket_hex,
                        }),
                    });
                }
                Some(ref mut b) => {
                    if kr.write_seq > b.write_seq
                        || (kr.write_seq == b.write_seq && kr.bucket_head != b.bucket_head)
                    {
                        b.freeze_state = BucketFreezeState::SelfFrozen {
                            frozen_at: now_secs,
                            reason: "Rollback detected: client head exceeds local bucket state"
                                .to_string(),
                        };
                        let bytes = serde_json::to_vec(&b)?;
                        buckets.insert(bucket_hex, bytes.as_slice())?;
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "bucket_self_frozen",
                                "bucket": bucket_hex,
                            }),
                        });
                    }
                }
            }
        }

        let anchor_hex = hex::encode(req.anchor_id);

        // Step 2: Retention expiry & Frozen check (incl. pre-proposal TTL expiration & 409 epoch_frozen chain)
        let mut bucket = match existing_bucket {
            Some(mut b) => {
                if is_quarter_retention_expired(b.retain_until_quarter, now_secs) {
                    return Ok(LockBatchTxOutcome::Frozen {
                        status_code: 410,
                        body: serde_json::json!({
                            "error": humoco_proto::LOCK_ERR_RETENTION_EXPIRED,
                        }),
                    });
                }
                if let BucketFreezeState::PreProposal { expires_at, .. } = b.freeze_state {
                    if now_secs >= expires_at {
                        b.freeze_state = BucketFreezeState::Active;
                    }
                }
                match &b.freeze_state {
                    BucketFreezeState::SelfFrozen { .. } => {
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "bucket_self_frozen",
                                "bucket": bucket_hex,
                            }),
                        });
                    }
                    BucketFreezeState::PreProposal { expires_at, .. } => {
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "pre_proposal_frozen",
                                "bucket": bucket_hex,
                                "expires_at": *expires_at,
                            }),
                        });
                    }
                    BucketFreezeState::PermanentProposal {
                        from_rev,
                        proposal_hash,
                        effective_at,
                        ..
                    } => {
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "proposal_frozen",
                                "bucket": bucket_hex,
                                "from_rev": *from_rev,
                                "proposal_hash": hex::encode(proposal_hash),
                                "effective_at": *effective_at,
                            }),
                        });
                    }
                    BucketFreezeState::EpochFrozen { committed_rev, .. } => {
                        let latest_manifest = match anchors_tbl.get(anchor_hex.as_str())? {
                            Some(g) => Some(serde_json::from_slice::<AnchorManifest>(g.value())?),
                            None => None,
                        };
                        return Ok(LockBatchTxOutcome::Frozen {
                            status_code: 409,
                            body: serde_json::json!({
                                "error": "epoch_frozen",
                                "bucket": bucket_hex,
                                "current_revision": *committed_rev,
                                "latest_manifest": latest_manifest,
                            }),
                        });
                    }
                    BucketFreezeState::Active => {
                        if !b.ticket_admitted {
                            // Bucket was cold-bootstrapped (e.g. via ?lock_freeze) or empty-rotated
                            // before a GenesisTicket was ever presented: enforce Step 3 admission now.
                            let manifest = req.manifest.as_ref().ok_or_else(|| {
                                DbError::http(
                                    400,
                                    "Missing AnchorManifest for bucket ticket admission",
                                )
                            })?;
                            let ticket = req.genesis_ticket.as_ref().ok_or_else(|| {
                                DbError::http(
                                    400,
                                    "Missing GenesisTicket for bucket ticket admission",
                                )
                            })?;
                            let verified = manifest
                                .verify_anchor_id(&req.anchor_id)
                                .map_err(|e| DbError::http(400, e))?;
                            if let Some(rot_g) = rotations_tbl.get(anchor_hex.as_str())? {
                                let rot: AnchorRotationRecord =
                                    serde_json::from_slice(rot_g.value())?;
                                if manifest.revision != rot.active_manifest.revision
                                    || !manifests_share_chain_prefix(&rot.active_manifest, manifest)
                                {
                                    return Err(DbError::http(
                                        409,
                                        "Admission manifest conflicts with finalized rotation history on this server",
                                    ));
                                }
                            }
                            if verified
                                .historical_committees
                                .last()
                                .is_none_or(|c| !c.contains(&lock_pub))
                            {
                                return Err(DbError::http(
                                    400,
                                    "This server's lock_pub is not a member of manifest committee",
                                ));
                            }
                            if ticket.anchor_id != req.anchor_id
                                || ticket.lock_pub != lock_pub
                                || ticket.retain_until_quarter != b.retain_until_quarter
                                || ticket.retain_until_quarter != manifest.retain_until_quarter
                                || !ticket.verify()
                            {
                                return Err(DbError::http(
                                    401,
                                    "Invalid or mismatched GenesisTicket",
                                ));
                            }
                            if !manifest.authority.cosigner_mig_pubs.is_empty()
                                && ticket.bound_root_slot.is_none()
                            {
                                return Err(DbError::http(
                                    422,
                                    "Cosigner-anchored bucket requires bound_root_slot GenesisTicket",
                                ));
                            }
                            if let (Some(existing_brs), Some(ticket_brs)) =
                                (b.bound_root_slot, ticket.bound_root_slot)
                            {
                                if existing_brs != ticket_brs {
                                    return Err(DbError::http(
                                        401,
                                        "Invalid or mismatched GenesisTicket",
                                    ));
                                }
                            } else if b.bound_root_slot.is_none() {
                                b.bound_root_slot = ticket.bound_root_slot;
                            }
                            b.ticket_admitted = true;
                        } else if let Some(ref m) = req.manifest {
                            let aid = m.effective_anchor_id().map_err(|e| DbError::http(400, e))?;
                            if aid != b.anchor_id {
                                return Err(DbError::http(400, "Manifest anchor_id mismatch"));
                            }
                        }
                        b
                    }
                }
            }
            None => {
                // Step 3: Bucket Creation
                let manifest = req.manifest.as_ref().ok_or_else(|| {
                    DbError::http(400, "Missing AnchorManifest for initial bucket creation")
                })?;
                let ticket = req.genesis_ticket.as_ref().ok_or_else(|| {
                    DbError::http(400, "Missing GenesisTicket for initial bucket creation")
                })?;

                if manifest.revision != 1 {
                    return Err(DbError::http(
                        400,
                        "Initial bucket creation requires revision 1",
                    ));
                }
                let aid = manifest
                    .rev1_anchor_id()
                    .map_err(|e| DbError::http(400, e))?;
                if aid != req.anchor_id {
                    return Err(DbError::http(400, "Manifest rev1_anchor_id mismatch"));
                }
                let committee = manifest.committee().map_err(|e| DbError::http(400, e))?;
                if !committee.contains(&lock_pub) {
                    return Err(DbError::http(
                        400,
                        "This server's lock_pub is not a member of manifest committee",
                    ));
                }
                if ticket.anchor_id != req.anchor_id
                    || ticket.lock_pub != lock_pub
                    || ticket.retain_until_quarter != manifest.retain_until_quarter
                    || !ticket.verify()
                {
                    return Err(DbError::http(401, "Invalid or mismatched GenesisTicket"));
                }
                if is_quarter_retention_expired(manifest.retain_until_quarter, now_secs) {
                    return Ok(LockBatchTxOutcome::Frozen {
                        status_code: 410,
                        body: serde_json::json!({
                            "error": humoco_proto::LOCK_ERR_RETENTION_EXPIRED,
                        }),
                    });
                }
                if manifest.retain_until_quarter > cfg.lock.max_retention_quarter {
                    return Err(DbError::http(
                        422,
                        "Manifest retain_until_quarter exceeds server limit",
                    ));
                }
                if !manifest.authority.cosigner_mig_pubs.is_empty()
                    && ticket.bound_root_slot.is_none()
                {
                    return Err(DbError::http(
                        422,
                        "Cosigner-anchored bucket requires bound_root_slot GenesisTicket",
                    ));
                }

                if buckets.len()? >= cfg.lock.max_buckets {
                    return Err(DbError::http(507, "Lock bucket budget exhausted"));
                }
                let used_inodes = read_used_inodes(&meta)?;
                if used_inodes >= cfg.lock.max_inodes {
                    return Err(DbError::http(507, "Lock inode budget exhausted"));
                }

                if rotations_tbl.get(anchor_hex.as_str())?.is_none() {
                    let init_activity = manifest
                        .latest_creator_activity_secs()
                        .map_err(|e| DbError::http(400, e))?
                        .min(now_secs);
                    let rot = AnchorRotationRecord::new(manifest.clone(), init_activity);
                    let rot_bytes = serde_json::to_vec(&rot)?;
                    rotations_tbl.insert(anchor_hex.as_str(), rot_bytes.as_slice())?;
                    let m_bytes = serde_json::to_vec(manifest)?;
                    anchors_tbl.insert(anchor_hex.as_str(), m_bytes.as_slice())?;
                }

                let b = LockBucketRecord {
                    anchor_id: req.anchor_id,
                    retain_until_quarter: manifest.retain_until_quarter,
                    creator_mig_pub: manifest.authority.creator_mig_pub,
                    write_seq: 0,
                    bucket_head: compute_bucket_init_head(
                        &req.bucket,
                        manifest.retain_until_quarter,
                    ),
                    bound_root_slot: ticket.bound_root_slot,
                    ticket_admitted: true,
                    entry_count: 0,
                    freeze_state: BucketFreezeState::Active,
                };
                let b_bytes = serde_json::to_vec(&b)?;
                buckets.insert(bucket_hex, b_bytes.as_slice())?;
                quarter_idx.insert(
                    quarter_index_key(b.retain_until_quarter, bucket_hex).as_str(),
                    &[] as &[u8],
                )?;
                b
            }
        };

        let quarter_str = format_quarter(bucket.retain_until_quarter)
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let max_bucket_entries = if bucket.bound_root_slot.is_some() {
            cfg.lock.max_entries_per_bound_bucket
        } else {
            cfg.lock.max_entries_per_bucket
        };
        let (current_revision, active_committee, active_manifest): (
            u64,
            Option<LockCommittee>,
            Option<AnchorManifest>,
        ) = if let Some(rot_g) = rotations_tbl.get(anchor_hex.as_str())? {
            let rot: AnchorRotationRecord = serde_json::from_slice(rot_g.value())?;
            let comm = rot
                .active_manifest
                .committee()
                .map_err(|e| DbError::Backend(e.to_string()))?;
            (
                rot.active_manifest.revision,
                Some(comm),
                Some(rot.active_manifest),
            )
        } else if let Some(ref m) = req.manifest {
            m.verify_anchor_id(&bucket.anchor_id)
                .map_err(|e| DbError::http(400, e))?;
            let comm = m.committee().map_err(|e| DbError::http(400, e))?;
            (m.revision, Some(comm), Some(m.clone()))
        } else {
            (1, None, None)
        };
        let mut used_inodes = read_used_inodes(&meta)?;
        let mut batch_accepted: HashMap<[u8; 32], LockEntry> =
            HashMap::with_capacity(parsed_entries.len());
        let mut batch_promoted_from_conflict: std::collections::HashSet<[u8; 32]> =
            std::collections::HashSet::new();
        let mut batch_claims: HashMap<([u8; 32], u8), [u8; 32]> =
            HashMap::with_capacity(parsed_entries.len());
        let mut pending_receipts = Vec::with_capacity(parsed_entries.len());
        let mut conflict = None;

        // Step 4: Sequential Entry Processing
        for (idx, entry) in parsed_entries.iter().enumerate() {
            let slot_hex = hex::encode(entry.slot);

            // Check PoW against configured flat baseline
            let req_bits = required_lock_pow_bits(cfg.lock.pow_base_bits, entry.depth);
            if !humoco_proto::verify_lock_pow(
                &entry.slot,
                &entry.child_lock,
                entry.depth,
                entry.pow_nonce,
                req_bits,
            ) {
                return Err(DbError::http(422, "Insufficient lock entry proof-of-work"));
            }

            if entry.depth == 0 {
                if let Some(allowed_root) = bucket.bound_root_slot {
                    if entry.slot != allowed_root {
                        return Err(DbError::http(403, "Bucket restricted to bound_root_slot"));
                    }
                }
            }

            // Load parent if depth >= 1 (batch prefix, LOCK_ENTRIES, or surviving LOCK_CONFLICTS)
            type ConflictWinnerUpdate = (
                String,
                u64,
                ConflictProvenance,
                Option<[u8; 32]>,
                Vec<LockEntry>,
            );
            let mut conflicts_to_resolve: Vec<ConflictWinnerUpdate> = Vec::new();
            let mut parent_from_conflict = false;
            let parent_candidates: Vec<LockEntry> = if entry.depth == 0 {
                Vec::new()
            } else if let Some(p) = batch_accepted.get(&entry.parent_slot) {
                parent_from_conflict = batch_promoted_from_conflict.contains(&entry.parent_slot);
                vec![p.clone()]
            } else {
                let p_key = bucket_slot_key(bucket_hex, &hex::encode(entry.parent_slot));
                if let Some(g) = entries_tbl.get(p_key.as_str())? {
                    vec![LockEntry::from_wire_bytes(g.value()).map_err(|e| {
                        DbError::Backend(format!("Corrupted stored parent lock entry: {}", e))
                    })?]
                } else if let Some(cg) = conflicts_tbl.get(p_key.as_str())? {
                    parent_from_conflict = true;
                    let decoded = LockEntryStorageExt::decode_conflict_group(cg.value())?;
                    let direct_candidates: Vec<(LockEntry, Option<ConflictWinnerUpdate>)> =
                        if decoded.provenance == ConflictProvenance::DualQcLocked {
                            Vec::new()
                        } else if let Some(win_eh) = decoded.resolved_winner {
                            decoded
                                .entries
                                .into_iter()
                                .filter(|p| p.entry_hash().ok() == Some(win_eh))
                                .map(|p| (p, None))
                                .collect()
                        } else if !req.quorum_certificates.is_empty() {
                            let scope = ConflictQcScope {
                                active_manifest: active_manifest.as_ref(),
                                anchor_id: &bucket.anchor_id,
                                retain_until_quarter: bucket.retain_until_quarter,
                                origin_rev: decoded.origin_rev,
                                current_revision,
                            };
                            match resolve_strict_qc_winner(
                                &decoded.entries,
                                &req.quorum_certificates,
                                &scope,
                            ) {
                                GroupQcResolution::StrictWinner(cand) => {
                                    let win_eh = cand
                                        .entry_hash()
                                        .map_err(|e| DbError::Backend(e.to_string()))?;
                                    vec![(
                                        *cand,
                                        Some((
                                            p_key,
                                            decoded.origin_rev,
                                            decoded.provenance,
                                            Some(win_eh),
                                            decoded.entries,
                                        )),
                                    )]
                                }
                                GroupQcResolution::EqualRevTie | GroupQcResolution::NoQc => {
                                    Vec::new()
                                }
                            }
                        } else {
                            Vec::new()
                        };
                    // R1-F5: Never heal or use a LOCK_CONFLICTS parent unless every ancestor conflict
                    // up to a clean LOCK_ENTRIES / depth-0 node is already resolved or QC-resolved here.
                    let mut verified = Vec::new();
                    for (cand, own_res) in direct_candidates {
                        if let Some(item) = own_res {
                            conflicts_to_resolve.push(item);
                        }
                        let mut cur = cand.clone();
                        let mut chain_ok = true;
                        for _ in 0..=256 {
                            if cur.depth == 0 {
                                break;
                            }
                            if let Some(anc) = batch_accepted.get(&cur.parent_slot) {
                                chain_ok = cur
                                    .verify_entry(
                                        &bucket.anchor_id,
                                        &bucket.creator_mig_pub,
                                        cfg.lock.pow_base_bits,
                                        Some(anc),
                                    )
                                    .is_ok();
                                break;
                            }
                            let a_key = bucket_slot_key(bucket_hex, &hex::encode(cur.parent_slot));
                            if let Some(ag) = entries_tbl.get(a_key.as_str())? {
                                let anc = LockEntry::from_wire_bytes(ag.value()).map_err(|e| {
                                    DbError::Backend(format!(
                                        "Corrupted stored parent lock entry: {}",
                                        e
                                    ))
                                })?;
                                chain_ok = cur
                                    .verify_entry(
                                        &bucket.anchor_id,
                                        &bucket.creator_mig_pub,
                                        cfg.lock.pow_base_bits,
                                        Some(&anc),
                                    )
                                    .is_ok();
                                break;
                            } else if let Some(acg) = conflicts_tbl.get(a_key.as_str())? {
                                let adec = LockEntryStorageExt::decode_conflict_group(acg.value())?;
                                if adec.provenance == ConflictProvenance::DualQcLocked {
                                    chain_ok = false;
                                    break;
                                } else if let Some(anc_win_eh) = adec.resolved_winner {
                                    let Some(anc) = adec
                                        .entries
                                        .into_iter()
                                        .find(|p| p.entry_hash().ok() == Some(anc_win_eh))
                                    else {
                                        chain_ok = false;
                                        break;
                                    };
                                    if cur
                                        .verify_entry(
                                            &bucket.anchor_id,
                                            &bucket.creator_mig_pub,
                                            cfg.lock.pow_base_bits,
                                            Some(&anc),
                                        )
                                        .is_err()
                                    {
                                        chain_ok = false;
                                        break;
                                    }
                                    cur = anc;
                                } else if !req.quorum_certificates.is_empty() {
                                    let ascope = ConflictQcScope {
                                        active_manifest: active_manifest.as_ref(),
                                        anchor_id: &bucket.anchor_id,
                                        retain_until_quarter: bucket.retain_until_quarter,
                                        origin_rev: adec.origin_rev,
                                        current_revision,
                                    };
                                    let anc = match resolve_strict_qc_winner(
                                        &adec.entries,
                                        &req.quorum_certificates,
                                        &ascope,
                                    ) {
                                        GroupQcResolution::StrictWinner(anc) => *anc,
                                        GroupQcResolution::EqualRevTie
                                        | GroupQcResolution::NoQc => {
                                            chain_ok = false;
                                            break;
                                        }
                                    };
                                    if cur
                                        .verify_entry(
                                            &bucket.anchor_id,
                                            &bucket.creator_mig_pub,
                                            cfg.lock.pow_base_bits,
                                            Some(&anc),
                                        )
                                        .is_err()
                                    {
                                        chain_ok = false;
                                        break;
                                    }
                                    let anc_eh = anc
                                        .entry_hash()
                                        .map_err(|e| DbError::Backend(e.to_string()))?;
                                    conflicts_to_resolve.push((
                                        a_key,
                                        adec.origin_rev,
                                        adec.provenance,
                                        Some(anc_eh),
                                        adec.entries,
                                    ));
                                    cur = anc;
                                } else {
                                    chain_ok = false;
                                    break;
                                }
                            } else {
                                chain_ok = false;
                                break;
                            }
                        }
                        if chain_ok {
                            verified.push(cand);
                        } else {
                            conflicts_to_resolve.clear();
                        }
                    }
                    verified
                } else {
                    return Ok(LockBatchTxOutcome::MissingParent);
                }
            };

            let (matched_parent_hash, matched_parent_opt): (Option<[u8; 32]>, Option<LockEntry>) =
                if entry.depth == 0 {
                    entry
                        .verify_entry(
                            &bucket.anchor_id,
                            &bucket.creator_mig_pub,
                            cfg.lock.pow_base_bits,
                            None,
                        )
                        .map_err(|e| {
                            DbError::http(422, format!("Causal validation failed: {}", e))
                        })?;
                    (None, None)
                } else {
                    let Some(matched_parent) = parent_candidates.iter().find(|p| {
                        entry
                            .verify_entry(
                                &bucket.anchor_id,
                                &bucket.creator_mig_pub,
                                cfg.lock.pow_base_bits,
                                Some(p),
                            )
                            .is_ok()
                    }) else {
                        return Err(DbError::http(
                            422,
                            "Causal validation failed against parent",
                        ));
                    };
                    let parent_eh = matched_parent
                        .entry_hash()
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    for (c_key, c_orig_rev, c_prov, c_win_eh, c_entries) in
                        conflicts_to_resolve.drain(..)
                    {
                        let encoded = LockEntryStorageExt::encode_conflict_group(
                            c_orig_rev, c_prov, c_win_eh, &c_entries,
                        )?;
                        conflicts_tbl.insert(c_key.as_str(), encoded.as_slice())?;
                    }
                    (Some(parent_eh), Some(matched_parent.clone()))
                };

            // Check max-1-child-slot per (parent_entry_hash, output_branch) for depth >= 1
            // (Skip rejection if this entry's slot already exists on this server — e.g. via
            // idempotent retry or FirstWrite/ConflictSeen on a preserved pre-rotation slot.)
            let e_key = bucket_slot_key(bucket_hex, &slot_hex);
            let slot_already_exists = entries_tbl.get(e_key.as_str())?.is_some()
                || conflicts_tbl.get(e_key.as_str())?.is_some();
            let parent_slot_hex = hex::encode(entry.parent_slot);
            let mut rival_slot_in_entries = false;
            if let Some(parent_entry_hash) = matched_parent_hash {
                let claimed_slot_opt: Option<[u8; 32]> =
                    if let Some(s) = batch_claims.get(&(parent_entry_hash, entry.output_branch)) {
                        Some(*s)
                    } else {
                        let claim_k = output_claim_key(
                            bucket_hex,
                            &hex::encode(parent_entry_hash),
                            entry.output_branch,
                        );
                        if let Some(g) = claims_tbl.get(claim_k.as_str())? {
                            let bytes: [u8; 32] = g.value().try_into().map_err(|_| {
                                DbError::Backend("Corrupted output claim length".to_string())
                            })?;
                            Some(bytes)
                        } else {
                            None
                        }
                    };
                if let Some(claimed_slot) = claimed_slot_opt {
                    if claimed_slot != entry.slot {
                        if !slot_already_exists {
                            return Ok(LockBatchTxOutcome::OutputBranchClaimed {
                                parent_slot: parent_slot_hex,
                                output_branch: entry.output_branch,
                            });
                        }
                        let c_key = bucket_slot_key(bucket_hex, &hex::encode(claimed_slot));
                        let claimed_in_resolved_conflict =
                            match conflicts_tbl.get(c_key.as_str())? {
                                Some(cg) => LockEntryStorageExt::decode_conflict_group(cg.value())?
                                    .resolved_winner
                                    .is_some(),
                                None => false,
                            };
                        if batch_accepted.contains_key(&claimed_slot)
                            || entries_tbl.get(c_key.as_str())?.is_some()
                            || claimed_in_resolved_conflict
                        {
                            rival_slot_in_entries = true;
                        }
                    }
                }
            }
            if rival_slot_in_entries {
                return Ok(LockBatchTxOutcome::OutputBranchClaimed {
                    parent_slot: parent_slot_hex,
                    output_branch: entry.output_branch,
                });
            }

            let incoming_wire = entry.to_wire_bytes().map_err(|e| DbError::http(400, e))?;
            let incoming_entry_hash = entry.entry_hash().map_err(|e| DbError::http(400, e))?;

            // Scan LOCK_CONFLICTS for distinct-slot rivals sharing (matched_parent_eh, output_branch).
            let mut distinct_rival_blocks = false;
            if let (Some(_), Some(matched_parent)) =
                (matched_parent_hash, matched_parent_opt.as_ref())
            {
                let prefix = bucket_entry_prefix(bucket_hex);
                let mut distinct_rivals = Vec::new();
                for item in conflicts_tbl.range(prefix.as_str()..)? {
                    let (k, v) = item?;
                    if !k.value().starts_with(&prefix) {
                        break;
                    }
                    if k.value() == e_key {
                        continue;
                    }
                    let dec = LockEntryStorageExt::decode_conflict_group(v.value())?;
                    if let Some(re) = dec.entries.iter().find(|re| {
                        re.depth >= 1
                            && re.parent_slot == entry.parent_slot
                            && re.output_branch == entry.output_branch
                            && re
                                .verify_entry(
                                    &bucket.anchor_id,
                                    &bucket.creator_mig_pub,
                                    cfg.lock.pow_base_bits,
                                    Some(matched_parent),
                                )
                                .is_ok()
                    }) {
                        distinct_rivals.push((
                            k.value().to_string(),
                            dec.origin_rev,
                            dec.provenance,
                            dec.resolved_winner,
                            re.clone(),
                            dec.entries,
                        ));
                    }
                }
                if !distinct_rivals.is_empty() {
                    if distinct_rivals
                        .iter()
                        .any(|(_, _, _, r_win, _, _)| r_win.is_some())
                    {
                        return Ok(LockBatchTxOutcome::OutputBranchClaimed {
                            parent_slot: parent_slot_hex,
                            output_branch: entry.output_branch,
                        });
                    }
                    let make_rival_pending = |re: &LockEntry| -> Result<PendingConflict, DbError> {
                        let re_wire = re
                            .to_wire_bytes()
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let re_hash = re
                            .entry_hash()
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        Ok(PendingConflict {
                            idx,
                            slot: entry.slot,
                            receipt: PendingReceipt {
                                kind: LockReceiptKind::ConflictSeen,
                                slot: re.slot,
                                child_lock: re.child_lock,
                                entry_hash: re_hash,
                                write_seq: bucket.write_seq,
                                bucket_head: bucket.bucket_head,
                            },
                            stored_hex: hex::encode(re_wire),
                        })
                    };
                    if let Some((_, _, _, _, dual_re, _)) = distinct_rivals
                        .iter()
                        .find(|(_, _, r_prov, _, _, _)| *r_prov == ConflictProvenance::DualQcLocked)
                    {
                        conflict = Some(Box::new(make_rival_pending(dual_re)?));
                        break;
                    }
                    let e_origin_rev = match conflicts_tbl.get(e_key.as_str())? {
                        Some(cg) => {
                            LockEntryStorageExt::decode_conflict_group(cg.value())?.origin_rev
                        }
                        None => current_revision,
                    };
                    let e_scope = ConflictQcScope {
                        active_manifest: active_manifest.as_ref(),
                        anchor_id: &bucket.anchor_id,
                        retain_until_quarter: bucket.retain_until_quarter,
                        origin_rev: e_origin_rev,
                        current_revision,
                    };
                    let inc_qc_rev = max_valid_qc_rev_for_conflict(
                        entry,
                        incoming_entry_hash,
                        &req.quorum_certificates,
                        &e_scope,
                    );
                    let mut max_riv_qc_rev: Option<u64> = None;
                    let mut max_rival_indices: Vec<usize> = Vec::new();
                    for (ri, (_, r_orig_rev, _, _, re, _)) in distinct_rivals.iter().enumerate() {
                        let re_hash = re
                            .entry_hash()
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let r_scope = ConflictQcScope {
                            active_manifest: active_manifest.as_ref(),
                            anchor_id: &bucket.anchor_id,
                            retain_until_quarter: bucket.retain_until_quarter,
                            origin_rev: *r_orig_rev,
                            current_revision,
                        };
                        if let Some(rr) = max_valid_qc_rev_for_conflict(
                            re,
                            re_hash,
                            &req.quorum_certificates,
                            &r_scope,
                        ) {
                            match max_riv_qc_rev {
                                None => {
                                    max_riv_qc_rev = Some(rr);
                                    max_rival_indices.push(ri);
                                }
                                Some(best) if rr > best => {
                                    max_riv_qc_rev = Some(rr);
                                    max_rival_indices.clear();
                                    max_rival_indices.push(ri);
                                }
                                Some(best) if rr == best => {
                                    max_rival_indices.push(ri);
                                }
                                Some(_) => {}
                            }
                        }
                    }
                    if let Some(max_rr) = max_riv_qc_rev {
                        let lead_re = distinct_rivals[max_rival_indices[0]].4.clone();
                        if inc_qc_rev == Some(max_rr) {
                            for &ri in &max_rival_indices {
                                let (ref rk, r_orig_rev, _, _, _, ref r_entries) =
                                    distinct_rivals[ri];
                                let rk_encoded = LockEntryStorageExt::encode_conflict_group(
                                    r_orig_rev,
                                    ConflictProvenance::DualQcLocked,
                                    None,
                                    r_entries,
                                )?;
                                conflicts_tbl.insert(rk.as_str(), rk_encoded.as_slice())?;
                            }
                            let existing_e_opt = conflicts_tbl
                                .get(e_key.as_str())?
                                .map(|g| g.value().to_vec());
                            if let Some(existing_e) = existing_e_opt {
                                let mut edec =
                                    LockEntryStorageExt::decode_conflict_group(&existing_e)?;
                                if !edec.entries.iter().any(|st| {
                                    st.to_wire_bytes()
                                        .map(|w| {
                                            w[..LOCK_ENTRY_IDENTITY_LEN]
                                                == incoming_wire[..LOCK_ENTRY_IDENTITY_LEN]
                                        })
                                        .unwrap_or(false)
                                }) {
                                    edec.entries.push(entry.clone());
                                    edec.entries
                                        .sort_by_key(|e| e.entry_hash().unwrap_or([0; 32]));
                                }
                                let ek_encoded = LockEntryStorageExt::encode_conflict_group(
                                    edec.origin_rev,
                                    ConflictProvenance::DualQcLocked,
                                    None,
                                    &edec.entries,
                                )?;
                                conflicts_tbl.insert(e_key.as_str(), ek_encoded.as_slice())?;
                            } else if entries_tbl.get(e_key.as_str())?.is_none()
                                && bucket.entry_count < max_bucket_entries
                            {
                                let ek_encoded = LockEntryStorageExt::encode_conflict_group(
                                    current_revision,
                                    ConflictProvenance::DualQcLocked,
                                    None,
                                    std::slice::from_ref(entry),
                                )?;
                                conflicts_tbl.insert(e_key.as_str(), ek_encoded.as_slice())?;
                                let file_hex =
                                    hex::encode(derive_slot_file_id(&entry.slot, &lock_pub));
                                let f_key = file_index_key(&quarter_str, bucket_hex, &file_hex);
                                file_idx.insert(f_key.as_str(), e_key.as_bytes())?;
                                used_inodes = used_inodes.saturating_add(1);
                                bucket.entry_count = bucket.entry_count.saturating_add(1);
                            }
                            conflict = Some(Box::new(make_rival_pending(&lead_re)?));
                            break;
                        }
                        if inc_qc_rev.is_none_or(|ir| max_rr > ir) {
                            conflict = Some(Box::new(make_rival_pending(&lead_re)?));
                            break;
                        }
                    } else if inc_qc_rev.is_none() {
                        if !slot_already_exists {
                            return Ok(LockBatchTxOutcome::OutputBranchClaimed {
                                parent_slot: parent_slot_hex,
                                output_branch: entry.output_branch,
                            });
                        }
                        distinct_rival_blocks = true;
                    }
                }
            }

            // Write-Once check on entry.slot (check LOCK_CONFLICTS first!)
            let existing_conflict = conflicts_tbl
                .get(e_key.as_str())?
                .map(|cg| cg.value().to_vec());
            if let Some(cg_bytes) = existing_conflict {
                let decoded = LockEntryStorageExt::decode_conflict_group(&cg_bytes)?;
                let origin_rev = decoded.origin_rev;
                let provenance = decoded.provenance;
                let resolved_winner = decoded.resolved_winner;
                let mut group = decoded.entries;
                let already_present = group.iter().any(|stored| {
                    stored
                        .to_wire_bytes()
                        .map(|w| {
                            w[..LOCK_ENTRY_IDENTITY_LEN] == incoming_wire[..LOCK_ENTRY_IDENTITY_LEN]
                        })
                        .unwrap_or(false)
                });
                let competing = group
                    .iter()
                    .find(|stored| {
                        stored
                            .to_wire_bytes()
                            .map(|w| {
                                w[..LOCK_ENTRY_IDENTITY_LEN]
                                    != incoming_wire[..LOCK_ENTRY_IDENTITY_LEN]
                            })
                            .unwrap_or(false)
                    })
                    .or_else(|| group.first())
                    .ok_or_else(|| DbError::Backend("Empty LOCK_CONFLICTS entry".to_string()))?
                    .clone();
                let stored_wire = competing
                    .to_wire_bytes()
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                let stored_hash = competing
                    .entry_hash()
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                let c_pending = PendingReceipt {
                    kind: LockReceiptKind::ConflictSeen,
                    slot: competing.slot,
                    child_lock: competing.child_lock,
                    entry_hash: stored_hash,
                    write_seq: bucket.write_seq,
                    bucket_head: bucket.bucket_head,
                };
                if provenance == ConflictProvenance::DualQcLocked {
                    conflict = Some(Box::new(PendingConflict {
                        idx,
                        slot: entry.slot,
                        receipt: c_pending,
                        stored_hex: hex::encode(stored_wire),
                    }));
                    break;
                }
                let scope = ConflictQcScope {
                    active_manifest: active_manifest.as_ref(),
                    anchor_id: &bucket.anchor_id,
                    retain_until_quarter: bucket.retain_until_quarter,
                    origin_rev,
                    current_revision,
                };
                let inc_qc_rev = max_valid_qc_rev_for_conflict(
                    entry,
                    incoming_entry_hash,
                    &req.quorum_certificates,
                    &scope,
                );
                let best_rival_qc_rev = group
                    .iter()
                    .filter_map(|stored| {
                        stored.entry_hash().ok().and_then(|sh| {
                            if sh == incoming_entry_hash {
                                None
                            } else {
                                max_valid_qc_rev_for_conflict(
                                    stored,
                                    sh,
                                    &req.quorum_certificates,
                                    &scope,
                                )
                            }
                        })
                    })
                    .max();
                if matches!((inc_qc_rev, best_rival_qc_rev), (Some(a), Some(b)) if a == b) {
                    if !already_present {
                        group.push(entry.clone());
                        group.sort_by_key(|e| e.entry_hash().unwrap_or([0; 32]));
                    }
                    let encoded = LockEntryStorageExt::encode_conflict_group(
                        origin_rev,
                        ConflictProvenance::DualQcLocked,
                        None,
                        &group,
                    )?;
                    conflicts_tbl.insert(e_key.as_str(), encoded.as_slice())?;
                    conflict = Some(Box::new(PendingConflict {
                        idx,
                        slot: entry.slot,
                        receipt: c_pending,
                        stored_hex: hex::encode(stored_wire),
                    }));
                    break;
                }
                let strict_qc_win = resolved_winner
                    .is_none_or(|win_eh| win_eh == incoming_entry_hash)
                    && inc_qc_rev.is_some()
                    && best_rival_qc_rev.is_none_or(|riv_rev| inc_qc_rev.unwrap() > riv_rev)
                    && !distinct_rival_blocks;
                let can_promote_single = resolved_winner
                    .is_none_or(|win_eh| win_eh == incoming_entry_hash)
                    && group.len() == 1
                    && already_present
                    && !distinct_rival_blocks
                    && match provenance {
                        ConflictProvenance::DescendantQuarantine => {
                            (matched_parent_hash.is_some() && parent_from_conflict) || strict_qc_win
                        }
                        ConflictProvenance::RootConflict => strict_qc_win,
                        ConflictProvenance::DualQcLocked => false,
                    };
                if can_promote_single {
                    conflicts_tbl.remove(e_key.as_str())?;
                    entries_tbl.insert(e_key.as_str(), incoming_wire.as_slice())?;
                    if let Some(parent_entry_hash) = matched_parent_hash {
                        let claim_k = output_claim_key(
                            bucket_hex,
                            &hex::encode(parent_entry_hash),
                            entry.output_branch,
                        );
                        claims_tbl.insert(claim_k.as_str(), entry.slot.as_slice())?;
                        batch_claims.insert((parent_entry_hash, entry.output_branch), entry.slot);
                    }
                    bucket.write_seq = bucket.write_seq.saturating_add(1);
                    bucket.bucket_head = compute_bucket_step_head(
                        &bucket.bucket_head,
                        bucket.write_seq,
                        &entry.slot,
                        &incoming_entry_hash,
                    );
                    pending_receipts.push(PendingReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        slot: entry.slot,
                        child_lock: entry.child_lock,
                        entry_hash: incoming_entry_hash,
                        write_seq: bucket.write_seq,
                        bucket_head: bucket.bucket_head,
                    });
                    batch_accepted.insert(entry.slot, entry.clone());
                    batch_promoted_from_conflict.insert(entry.slot);
                    continue;
                }
                if strict_qc_win {
                    if !already_present {
                        group.push(entry.clone());
                        group.sort_by_key(|e| e.entry_hash().unwrap_or([0; 32]));
                    }
                    if !already_present || resolved_winner.is_none() {
                        let encoded = LockEntryStorageExt::encode_conflict_group(
                            origin_rev,
                            provenance,
                            Some(incoming_entry_hash),
                            &group,
                        )?;
                        conflicts_tbl.insert(e_key.as_str(), encoded.as_slice())?;
                    }
                    if let Some(parent_entry_hash) = matched_parent_hash {
                        let claim_k = output_claim_key(
                            bucket_hex,
                            &hex::encode(parent_entry_hash),
                            entry.output_branch,
                        );
                        claims_tbl.insert(claim_k.as_str(), entry.slot.as_slice())?;
                        if idx + 1 < parsed_entries.len() {
                            batch_claims
                                .insert((parent_entry_hash, entry.output_branch), entry.slot);
                        }
                    }
                    if idx + 1 < parsed_entries.len() {
                        pending_receipts.push(c_pending);
                        batch_accepted.insert(entry.slot, entry.clone());
                        batch_promoted_from_conflict.insert(entry.slot);
                        continue;
                    }
                }
                conflict = Some(Box::new(PendingConflict {
                    idx,
                    slot: entry.slot,
                    receipt: c_pending,
                    stored_hex: hex::encode(stored_wire),
                }));
                break;
            }

            let existing_raw = entries_tbl.get(e_key.as_str())?.map(|g| g.value().to_vec());
            match existing_raw {
                None => {
                    if bucket.entry_count >= max_bucket_entries {
                        return Ok(LockBatchTxOutcome::BucketEntryLimitReached);
                    }
                    entries_tbl.insert(e_key.as_str(), incoming_wire.as_slice())?;
                    if let Some(parent_entry_hash) = matched_parent_hash {
                        let claim_k = output_claim_key(
                            bucket_hex,
                            &hex::encode(parent_entry_hash),
                            entry.output_branch,
                        );
                        claims_tbl.insert(claim_k.as_str(), entry.slot.as_slice())?;
                    }
                    let file_hex = hex::encode(derive_slot_file_id(&entry.slot, &lock_pub));
                    let f_key = file_index_key(&quarter_str, bucket_hex, &file_hex);
                    file_idx.insert(f_key.as_str(), e_key.as_bytes())?;

                    used_inodes = used_inodes.saturating_add(1);
                    bucket.entry_count = bucket.entry_count.saturating_add(1);
                    bucket.write_seq = bucket.write_seq.saturating_add(1);
                    bucket.bucket_head = compute_bucket_step_head(
                        &bucket.bucket_head,
                        bucket.write_seq,
                        &entry.slot,
                        &incoming_entry_hash,
                    );

                    pending_receipts.push(PendingReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        slot: entry.slot,
                        child_lock: entry.child_lock,
                        entry_hash: incoming_entry_hash,
                        write_seq: bucket.write_seq,
                        bucket_head: bucket.bucket_head,
                    });
                    if let Some(parent_entry_hash) = matched_parent_hash {
                        batch_claims.insert((parent_entry_hash, entry.output_branch), entry.slot);
                    }
                    batch_accepted.insert(entry.slot, entry.clone());
                }
                Some(stored_bytes) => {
                    if stored_bytes.len() != LOCK_ENTRY_WIRE_LEN {
                        return Err(DbError::Backend(
                            "Corrupted stored LockEntry length".to_string(),
                        ));
                    }
                    if stored_bytes[..LOCK_ENTRY_IDENTITY_LEN]
                        == incoming_wire[..LOCK_ENTRY_IDENTITY_LEN]
                    {
                        // Idempotent retry: preserve state, sign FirstWrite with current head
                        let stored_entry = LockEntry::from_wire_bytes(&stored_bytes)
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        pending_receipts.push(PendingReceipt {
                            kind: LockReceiptKind::FirstWrite,
                            slot: stored_entry.slot,
                            child_lock: stored_entry.child_lock,
                            entry_hash: incoming_entry_hash,
                            write_seq: bucket.write_seq,
                            bucket_head: bucket.bucket_head,
                        });
                        if let Some(parent_entry_hash) = matched_parent_hash {
                            batch_claims.insert(
                                (parent_entry_hash, stored_entry.output_branch),
                                stored_entry.slot,
                            );
                        }
                        batch_accepted.insert(stored_entry.slot, stored_entry);
                    } else {
                        let stored_entry = LockEntry::from_wire_bytes(&stored_bytes)
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let stored_hash = stored_entry
                            .entry_hash()
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let stored_hex = hex::encode(&stored_bytes);
                        let c_pending = PendingReceipt {
                            kind: LockReceiptKind::ConflictSeen,
                            slot: stored_entry.slot,
                            child_lock: stored_entry.child_lock,
                            entry_hash: stored_hash,
                            write_seq: bucket.write_seq,
                            bucket_head: bucket.bucket_head,
                        };
                        let stored_has_qc = has_valid_qc_for_entry(
                            &stored_entry,
                            stored_hash,
                            &req.quorum_certificates,
                            active_committee.as_ref(),
                            &bucket.anchor_id,
                            bucket.retain_until_quarter,
                            current_revision,
                        );
                        let incoming_has_qc = !stored_has_qc
                            && has_valid_qc_for_entry(
                                entry,
                                incoming_entry_hash,
                                &req.quorum_certificates,
                                active_committee.as_ref(),
                                &bucket.anchor_id,
                                bucket.retain_until_quarter,
                                current_revision,
                            );
                        if incoming_has_qc {
                            // Promote to LOCK_CONFLICTS preserving A and B without altering
                            // write_seq/bucket_head and NEVER signing FirstWrite for B.
                            entries_tbl.remove(e_key.as_str())?;
                            let file_hex = hex::encode(derive_slot_file_id(&entry.slot, &lock_pub));
                            let f_key = file_index_key(&quarter_str, bucket_hex, &file_hex);
                            file_idx.insert(f_key.as_str(), e_key.as_bytes())?;

                            let mut group = vec![stored_entry, entry.clone()];
                            group.sort_by_key(|e| e.entry_hash().unwrap_or([0; 32]));
                            let encoded = LockEntryStorageExt::encode_conflict_group(
                                current_revision,
                                ConflictProvenance::RootConflict,
                                Some(incoming_entry_hash),
                                &group,
                            )?;
                            conflicts_tbl.insert(e_key.as_str(), encoded.as_slice())?;

                            if let Some(parent_entry_hash) = matched_parent_hash {
                                let claim_k = output_claim_key(
                                    bucket_hex,
                                    &hex::encode(parent_entry_hash),
                                    entry.output_branch,
                                );
                                claims_tbl.insert(claim_k.as_str(), entry.slot.as_slice())?;
                                if idx + 1 < parsed_entries.len() {
                                    batch_claims.insert(
                                        (parent_entry_hash, entry.output_branch),
                                        entry.slot,
                                    );
                                }
                            }
                            if idx + 1 < parsed_entries.len() {
                                pending_receipts.push(c_pending);
                                batch_accepted.insert(entry.slot, entry.clone());
                                continue;
                            }
                        }
                        conflict = Some(Box::new(PendingConflict {
                            idx,
                            slot: entry.slot,
                            receipt: c_pending,
                            stored_hex,
                        }));
                        break;
                    }
                }
            }
        }

        // Persist updated bucket & inode counter
        let b_bytes = serde_json::to_vec(&bucket)?;
        buckets.insert(bucket_hex, b_bytes.as_slice())?;
        meta.insert(LOCK_USED_INODES_META, used_inodes.to_le_bytes().as_slice())?;

        Ok(LockBatchTxOutcome::Committed {
            retain_until_quarter: bucket.retain_until_quarter,
            manifest_revision: current_revision,
            pending_receipts,
            conflict,
        })
    }

    pub fn get_static_lock_entry(
        &self,
        quarter_str: &str,
        bucket_hex: &str,
        file_hex: &str,
    ) -> Result<Option<Vec<u8>>, DbError> {
        if !quarter_str.is_ascii() || parse_quarter(quarter_str).is_err() {
            return Ok(None);
        }
        if decode_hex_fixed::<32>(bucket_hex).is_err() || decode_hex_fixed::<32>(file_hex).is_err()
        {
            return Ok(None);
        }

        let read_txn = self.raw_db().begin_read()?;
        let file_idx = read_txn.open_table(LOCK_FILE_INDEX)?;
        let entries_tbl = read_txn.open_table(LOCK_ENTRIES)?;

        let f_key = file_index_key(quarter_str, bucket_hex, file_hex);
        let Some(slot_key_guard) = file_idx.get(f_key.as_str())? else {
            return Ok(None);
        };
        let slot_key = std::str::from_utf8(slot_key_guard.value())
            .map_err(|_| DbError::Backend("Corrupted LOCK_FILE_INDEX UTF-8".to_string()))?;
        if let Some(g) = entries_tbl.get(slot_key)? {
            return Ok(Some(g.value().to_vec()));
        }
        let conflicts_tbl = read_txn.open_table(LOCK_CONFLICTS)?;
        match conflicts_tbl.get(slot_key)? {
            Some(g) => {
                let decoded = LockEntryStorageExt::decode_conflict_group(g.value())?;
                let first = decoded
                    .entries
                    .first()
                    .ok_or_else(|| DbError::Backend("Empty LOCK_CONFLICTS entry".to_string()))?;
                Ok(Some(
                    first
                        .to_wire_bytes()
                        .map_err(|e| DbError::Backend(e.to_string()))?
                        .to_vec(),
                ))
            }
            None => Ok(None),
        }
    }

    /// Purges ONLY entire lock buckets whose immutable retention window + 30-day grace
    /// has strictly elapsed (`now_secs >= bucket_purge_after_secs(retain_until_quarter)`).
    pub fn run_lock_gc(&self, now_secs: u64) -> Result<(usize, u64), DbError> {
        let write_txn = self.raw_db().begin_write()?;
        let (purged_buckets, purged_entries) = {
            let mut meta = write_txn.open_table(SERVER_META)?;
            let mut buckets = write_txn.open_table(LOCK_BUCKETS)?;
            let mut entries_tbl = write_txn.open_table(LOCK_ENTRIES)?;
            let mut conflicts_tbl = write_txn.open_table(LOCK_CONFLICTS)?;
            let mut claims_tbl = write_txn.open_table(LOCK_OUTPUT_CLAIMS)?;
            let mut file_idx = write_txn.open_table(LOCK_FILE_INDEX)?;
            let mut quarter_idx = write_txn.open_table(LOCK_QUARTER_INDEX)?;
            let mut rotations_tbl = write_txn.open_table(LOCK_ROTATIONS)?;
            let mut anchors_tbl = write_txn.open_table(LOCK_ANCHORS)?;

            let mut expired: Vec<(String, u16, String)> = Vec::new();
            for entry in quarter_idx.iter()? {
                let (k, _) = entry?;
                let ks = k.value();
                if let Some((q_str, bucket_hex)) = ks.split_once(':') {
                    if let Ok(q) = q_str.parse::<u16>() {
                        if let Ok(threshold) = bucket_purge_after_secs(q) {
                            if now_secs >= threshold {
                                expired.push((ks.to_string(), q, bucket_hex.to_string()));
                            }
                        }
                    }
                }
            }

            let mut removed_buckets = 0usize;
            let mut removed_entries = 0u64;
            let mut used_inodes = read_used_inodes(&meta)?;

            for (q_key, quarter, bucket_hex) in expired {
                let expired_anchor_hex = match buckets.get(bucket_hex.as_str())? {
                    Some(g) => serde_json::from_slice::<LockBucketRecord>(g.value())
                        .ok()
                        .map(|b| hex::encode(b.anchor_id)),
                    None => None,
                };

                let prefix = bucket_entry_prefix(&bucket_hex);
                let deleted_slots = remove_keys_with_prefix(&mut entries_tbl, &prefix)?;
                let deleted_conflicts = remove_keys_with_prefix(&mut conflicts_tbl, &prefix)?;
                let total_removed_inodes = (deleted_slots.len() + deleted_conflicts.len()) as u64;
                removed_entries = removed_entries.saturating_add(total_removed_inodes);
                let _ = remove_keys_with_prefix(&mut claims_tbl, &prefix)?;

                if let Ok(quarter_label) = format_quarter(quarter) {
                    let f_prefix = format!("{}/{}/", quarter_label, bucket_hex);
                    let _ = remove_keys_with_prefix(&mut file_idx, &f_prefix)?;
                }

                let _ = buckets.remove(bucket_hex.as_str())?;
                let _ = quarter_idx.remove(q_key.as_str())?;
                if let Some(ah) = expired_anchor_hex {
                    let _ = rotations_tbl.remove(ah.as_str())?;
                    let _ = anchors_tbl.remove(ah.as_str())?;
                }
                used_inodes = used_inodes.saturating_sub(total_removed_inodes);
                removed_buckets += 1;
            }

            meta.insert(LOCK_USED_INODES_META, used_inodes.to_le_bytes().as_slice())?;
            (removed_buckets, removed_entries)
        };
        write_txn.commit()?;
        Ok((purged_buckets, purged_entries))
    }

    pub fn lock_bucket_count_and_inodes(&self) -> Result<(usize, u64), DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let buckets = read_txn.open_table(LOCK_BUCKETS)?;
        let meta = read_txn.open_table(SERVER_META)?;
        let mut count = 0usize;
        for _ in buckets.iter()? {
            count += 1;
        }
        Ok((count, read_used_inodes(&meta)?))
    }

    /// Lists active slot wire hexes for diagnostics/testing without exposing private storage internals.
    pub fn lock_entries_in_bucket(
        &self,
        bucket_hex: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, DbError> {
        let read_txn = self.raw_db().begin_read()?;
        let entries_tbl = read_txn.open_table(LOCK_ENTRIES)?;
        let prefix = bucket_entry_prefix(bucket_hex);
        let mut out = BTreeMap::new();
        for entry in entries_tbl.iter()? {
            let (k, v) = entry?;
            if let Some(slot_hex) = k.value().strip_prefix(&prefix) {
                out.insert(slot_hex.to_string(), v.value().to_vec());
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use humoco_proto::derive_slot;
    use tempfile::TempDir;

    #[test]
    fn test_anti_amnesia_fails_when_lock_key_deleted_with_active_buckets() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("sync.redb");
        {
            let db = SyncDb::open(&db_path, "").unwrap();
            let write_txn = db.raw_db().begin_write().unwrap();
            {
                let mut buckets = write_txn.open_table(LOCK_BUCKETS).unwrap();
                buckets
                    .insert("aa".repeat(32).as_str(), b"dummy".as_slice())
                    .unwrap();
                let mut meta = write_txn.open_table(SERVER_META).unwrap();
                meta.remove(LOCK_KEY_META).unwrap();
            }
            write_txn.commit().unwrap();
        }
        let err = match SyncDb::open(&db_path, "") {
            Ok(_) => panic!("expected anti-amnesia open failure"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("Anti-amnesia halt"));
    }

    #[test]
    fn test_s01_ticket_pow_extreme_timestamp_no_panic_or_bypass() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let mut cfg = Config::default();
        cfg.lock.allow_pow_tickets = true;
        cfg.lock.ticket_pow_bits = 8;

        let anchor_id = [0x44; 32];
        let quarter = humoco_proto::encode_quarter(2031, 2).unwrap();
        let now = 1_795_000_000u64;

        for extreme_ts in [1u64 << 63, now.wrapping_add(1u64 << 63), u64::MAX] {
            let err = db
                .issue_genesis_ticket(
                    &cfg,
                    TicketCallerAuth::UnauthenticatedPow,
                    LockTicketRequest {
                        anchor_id,
                        retain_until_quarter: quarter,
                        pow_timestamp: Some(extreme_ts),
                        pow_nonce: Some(0),
                        bound_root_slot: None,
                    },
                    now,
                )
                .unwrap_err();
            assert!(matches!(err, DbError::Http { status: 401, .. }));
        }
    }

    #[test]
    fn test_s01_max_buckets_does_not_suppress_rollback_self_freeze_tombstone() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let mut cfg = Config::default();
        cfg.lock.max_buckets = 1;

        let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();
        let now = 1_795_000_000u64;

        // Fill max_buckets = 1 with Bucket 1
        {
            let write_txn = db.raw_db().begin_write().unwrap();
            {
                let mut buckets = write_txn.open_table(LOCK_BUCKETS).unwrap();
                let b1 = LockBucketRecord {
                    anchor_id: [0x11; 32],
                    retain_until_quarter: quarter,
                    creator_mig_pub: [0x22; 32],
                    write_seq: 1,
                    bucket_head: [0x33; 32],
                    bound_root_slot: None,
                    ticket_admitted: true,
                    entry_count: 0,
                    freeze_state: BucketFreezeState::Active,
                };
                buckets
                    .insert(
                        "aa".repeat(32).as_str(),
                        serde_json::to_vec(&b1).unwrap().as_slice(),
                    )
                    .unwrap();
            }
            write_txn.commit().unwrap();
        }

        // Valid signed receipt from this server for a missing Bucket 2 (simulated DB rollback)
        let lock_sk = {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let aid2 = [0x44; 32];
        let b2 = derive_bucket(&aid2, &lock_pub);
        let mut kr = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub,
            bucket: b2,
            slot: [0x55; 32],
            child_lock: [0x66; 32],
            entry_hash: [0x77; 32],
            retain_until_quarter: quarter,
            manifest_revision: 1,
            write_seq: 1,
            bucket_head: [0x88; 32],
            recipient_nonce: [0x99; 32],
            sig: [0u8; 64],
        };
        kr.sig = lock_sk.sign(&kr.digest()).to_bytes();

        let dummy_sk = SigningKey::from_bytes(&[99u8; 32]);
        let slot = humoco_proto::derive_slot(&aid2, &[0x01; 32]);
        let pow = humoco_proto::solve_lock_pow(&slot, &[0x02; 32], 0, 8, 0, 100_000).unwrap();
        let entry = LockEntry {
            slot,
            parent_slot: [0u8; 32],
            output_branch: 0,
            depth: 0,
            child_lock: [0x02; 32],
            sender_pubkey: dummy_sk.verifying_key().to_bytes(),
            receiver_pubkey_hash: [0x03; 32],
            change_pubkey_hash: None,
            causal_sig: [0u8; 64],
            root_mig_sig: Some([0u8; 64]),
            encrypted_payload: [0u8; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce: pow,
        };

        let (code, body) = db
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid2,
                    bucket: b2,
                    recipient_nonce: [0xAB; 32],
                    entries: vec![entry.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: Some(kr),
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(code, 409);
        assert_eq!(body["error"], "bucket_self_frozen");
    }

    #[test]
    fn test_s09_f2_get_static_lock_entry_non_ascii_quarter_no_panic() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let dummy_hex = "00".repeat(32);

        // "aäää" has 7 UTF-8 bytes, placing byte indices 4 and 6 inside multi-byte UTF-8 characters.
        let res = db.get_static_lock_entry("aäää", &dummy_hex, &dummy_hex);
        assert!(matches!(res, Ok(None)));

        let res2 = db.get_static_lock_entry("äääa", &dummy_hex, &dummy_hex);
        assert!(matches!(res2, Ok(None)));
    }

    #[test]
    fn test_s09_f2_conflict_seen_write_seq_zero_triggers_rollback_tombstone() {
        let dir = TempDir::new().unwrap();
        let db = SyncDb::open(&dir.path().join("sync.redb"), "").unwrap();
        let cfg = Config::default();
        let quarter = humoco_proto::encode_quarter(2031, 3).unwrap();
        let now = 1_795_000_000u64;

        let lock_sk = {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let lock_pub = lock_sk.verifying_key().to_bytes();
        let aid = [0x61; 32];
        let bkt = derive_bucket(&aid, &lock_pub);
        let mut kr = LockReceipt {
            kind: LockReceiptKind::ConflictSeen,
            lock_pub,
            bucket: bkt,
            slot: [0x62; 32],
            child_lock: [0x63; 32],
            entry_hash: [0x64; 32],
            retain_until_quarter: quarter,
            manifest_revision: 1,
            write_seq: 0,
            bucket_head: compute_bucket_init_head(&bkt, quarter),
            recipient_nonce: [0x65; 32],
            sig: [0u8; 64],
        };
        kr.sig = lock_sk.sign(&kr.digest()).to_bytes();

        let dummy_sk = SigningKey::from_bytes(&[77u8; 32]);
        let slot = humoco_proto::derive_slot(&aid, &[0x66; 32]);
        let pow = humoco_proto::solve_lock_pow(&slot, &[0x67; 32], 0, 8, 0, 100_000).unwrap();
        let entry = LockEntry {
            slot,
            parent_slot: [0u8; 32],
            output_branch: 0,
            depth: 0,
            child_lock: [0x67; 32],
            sender_pubkey: dummy_sk.verifying_key().to_bytes(),
            receiver_pubkey_hash: [0x68; 32],
            change_pubkey_hash: None,
            causal_sig: [0u8; 64],
            root_mig_sig: Some([0u8; 64]),
            encrypted_payload: [0u8; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce: pow,
        };

        let (code, body) = db
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt,
                    recipient_nonce: [0xCD; 32],
                    entries: vec![entry.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: Some(kr),
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(code, 409);
        assert_eq!(body["error"], "bucket_self_frozen");
    }

    #[test]
    fn test_plan04_live_qc_healing_rejects_stale_manifest_revision_and_allows_active_revision() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let dir3 = TempDir::new().unwrap();
        let db1 = SyncDb::open(&dir1.path().join("sync.redb"), "").unwrap();
        let db2 = SyncDb::open(&dir2.path().join("sync.redb"), "").unwrap();
        let db3 = SyncDb::open(&dir3.path().join("sync.redb"), "").unwrap();
        let cfg = Config::default();
        let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
        let now = 1_795_000_000u64;

        let load_sk = |db: &SyncDb| {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let sk1 = load_sk(&db1);
        let sk2 = load_sk(&db2);
        let sk3 = load_sk(&db3);

        let mk_entry = |admin_seed: u8, lock_sk: &SigningKey, port: u16| {
            let adm_sk = SigningKey::from_bytes(&[admin_seed; 32]);
            let adm_pub = adm_sk.verifying_key().to_bytes();
            let lp = lock_sk.verifying_key().to_bytes();
            let wu = format!("https://sync{port}.example/sync.php");
            let ru = format!("https://sync{port}.example/locks");
            let msg = format_lock_delegate_signature_message(
                &hex::encode(adm_pub),
                &hex::encode(lp),
                &wu,
                &ru,
                now,
            );
            humoco_proto::ServerEntry {
                write_url: wu,
                read_url: ru,
                admin_pub: adm_pub,
                lock_pub: lp,
                nominated_by: humoco_proto::NominatedBy::Creator,
                locator_issued_at: now,
                locator_sig: adm_sk.sign(msg.as_bytes()).to_bytes(),
            }
        };
        let se1 = mk_entry(101, &sk1, 1);
        let se2 = mk_entry(102, &sk2, 2);
        let se3 = mk_entry(103, &sk3, 3);

        let creator_mig_sk = SigningKey::from_bytes(&[104u8; 32]);
        let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
        let r0_sk = SigningKey::from_bytes(&[105u8; 32]);
        let bob_sk = SigningKey::from_bytes(&[106u8; 32]);

        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 1,
            servers: vec![se1.clone()],
            authority: humoco_proto::AnchorAuthority {
                creator_mig_pub,
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: now * 1_000,
            retain_until_quarter: quarter,
        };
        let aid = rev1.rev1_anchor_id().unwrap();

        let mut prop = humoco_proto::MigrationProposal {
            anchor_id: aid,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![se1.clone(), se2.clone(), se3.clone()],
            retain_until_quarter: quarter,
            proposed_at: now + 1,
            initiator: humoco_proto::ProposalInitiator::Creator,
            proposer_sig: [0u8; 64],
            cosigner_cosigs: Vec::new(),
        };
        let pd = prop.core_digest().unwrap();
        prop.proposer_sig = creator_mig_sk.sign(&pd).to_bytes();
        let prop_hash = prop.core_digest().unwrap();
        let imp_state = humoco_proto::rotation::compute_import_union_state_hash(
            &aid,
            2,
            None,
            &std::collections::BTreeMap::new(),
        )
        .unwrap();
        let acks = [&sk1, &sk2, &sk3]
            .into_iter()
            .map(|sk| {
                let mut a = humoco_proto::ImportAck {
                    anchor_id: aid,
                    proposal_hash: prop_hash,
                    to_rev: 2,
                    imported_state_hash: imp_state,
                    retain_until_quarter: quarter,
                    lock_pub: sk.verifying_key().to_bytes(),
                    acked_at: now + 2,
                    sig: [0; 64],
                };
                a.sig = sk.sign(&a.digest()).to_bytes();
                a
            })
            .collect();
        let cd = humoco_proto::MigrationCert::commit_digest(&aid, &prop_hash, 2, &imp_state);
        let cert = humoco_proto::MigrationCert {
            anchor_id: aid,
            genesis_manifest: Some(Box::new(rev1.clone())),
            proposal: prop,
            imported_state_hash: imp_state,
            import_acks: acks,
            commit_sigs: vec![humoco_proto::CommitteeSignature {
                lock_pub: se1.lock_pub,
                committed_at: now + 3,
                sig: sk1.sign(&cd).to_bytes(),
            }],
        };
        let (rev2, _) = cert.verify_step(&aid, &rev1).unwrap();

        let sign_entry = |tag_b: u8,
                          p_slot: [u8; 32],
                          depth: u32,
                          cl_b: u8,
                          s_sk: &SigningKey,
                          r_hash: [u8; 32],
                          is_root: bool| {
            let slot = humoco_proto::derive_slot(&aid, &[tag_b; 32]);
            let cl = [cl_b; 32];
            let sp = s_sk.verifying_key().to_bytes();
            let enc = [0x11; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN];
            let causal = humoco_proto::CausalOutputProof {
                anchor_id: aid,
                slot,
                parent_slot: p_slot,
                output_branch: 0,
                depth,
                child_lock: cl,
                sender_pubkey: sp,
                receiver_pubkey_hash: r_hash,
                change_pubkey_hash: None,
                encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc),
                causal_sig: [0u8; 64],
            };
            let rm_digest = humoco_proto::compute_root_mig_auth_digest(&aid, &slot, &sp);
            let mut e = LockEntry {
                slot,
                parent_slot: p_slot,
                output_branch: 0,
                depth,
                child_lock: cl,
                sender_pubkey: sp,
                receiver_pubkey_hash: r_hash,
                change_pubkey_hash: None,
                causal_sig: s_sk.sign(&causal.digest().unwrap()).to_bytes(),
                root_mig_sig: is_root.then(|| creator_mig_sk.sign(&rm_digest).to_bytes()),
                encrypted_payload: enc,
                pow_nonce: 0,
            };
            e.pow_nonce = humoco_proto::solve_lock_pow(
                &e.slot,
                &e.child_lock,
                e.depth,
                cfg.lock.pow_base_bits,
                0,
                100_000,
            )
            .unwrap();
            e
        };

        let root_a = sign_entry(0x81, [0; 32], 0, 0xA1, &r0_sk, [0x91; 32], true);
        let root_b = sign_entry(
            0x81,
            [0; 32],
            0,
            0xB1,
            &r0_sk,
            humoco_proto::hash_pubkey_sha3(bob_sk.verifying_key().as_bytes()),
            true,
        );
        let child_b = sign_entry(0x82, root_b.slot, 1, 0xB2, &bob_sk, [0x92; 32], false);

        // Install rev2 active state & buckets across db1, db2, db3
        for (db, se) in [(&db1, &se1), (&db2, &se2), (&db3, &se3)] {
            let bkt = derive_bucket(&aid, &se.lock_pub);
            let wtxn = db.raw_db().begin_write().unwrap();
            {
                let mut rots = wtxn.open_table(LOCK_ROTATIONS).unwrap();
                let mut bkts = wtxn.open_table(LOCK_BUCKETS).unwrap();
                let rec = AnchorRotationRecord::new(rev2.clone(), now);
                rots.insert(
                    hex::encode(aid).as_str(),
                    serde_json::to_vec(&rec).unwrap().as_slice(),
                )
                .unwrap();
                let brec = LockBucketRecord {
                    anchor_id: aid,
                    retain_until_quarter: quarter,
                    creator_mig_pub,
                    write_seq: 0,
                    bucket_head: compute_bucket_init_head(&bkt, quarter),
                    bound_root_slot: None,
                    ticket_admitted: true,
                    entry_count: 0,
                    freeze_state: BucketFreezeState::Active,
                };
                bkts.insert(
                    hex::encode(bkt).as_str(),
                    serde_json::to_vec(&brec).unwrap().as_slice(),
                )
                .unwrap();
            }
            wtxn.commit().unwrap();
        }

        // Compromised Genesis S1 signs a rogue rev=1 receipt for root_b
        let bkt1 = derive_bucket(&aid, &se1.lock_pub);
        let mut rogue_r1_rev1 = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub: se1.lock_pub,
            bucket: bkt1,
            slot: root_b.slot,
            child_lock: root_b.child_lock,
            entry_hash: root_b.entry_hash().unwrap(),
            retain_until_quarter: quarter,
            manifest_revision: 1,
            write_seq: 1,
            bucket_head: [0x55; 32],
            recipient_nonce: [0x44; 32],
            sig: [0u8; 64],
        };
        rogue_r1_rev1.sig = sk1.sign(&rogue_r1_rev1.digest()).to_bytes();
        let rogue_qc_rev1 = QuorumCertificate {
            slot: root_b.slot,
            child_lock: root_b.child_lock,
            receipts: vec![rogue_r1_rev1],
        };

        // S3 already holds conflicting root_a
        let bkt3 = derive_bucket(&aid, &se3.lock_pub);
        assert_eq!(
            db3.process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt3,
                    recipient_nonce: [0x11; 32],
                    entries: vec![root_a.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap()
            .0,
            200
        );

        // 1. Rogue rev=1 1/1 QC MUST NOT heal S3 at rev=2!
        let (c_rogue, v_rogue) = db3
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt3,
                    recipient_nonce: [0x12; 32],
                    entries: vec![
                        root_b.to_wire_hex().unwrap(),
                        child_b.to_wire_hex().unwrap(),
                    ],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: vec![rogue_qc_rev1],
                },
                now,
            )
            .unwrap();
        assert_eq!(c_rogue, 200);
        assert_eq!(v_rogue["status"], "conflict");
        assert_eq!(v_rogue["conflict"]["receipt"]["manifest_revision"], 2);

        // 2. Positive baseline: real rev=2 2/3 QC from db1 + db2 DOES heal S3 cleanly!
        let mut r2_list = Vec::new();
        for (db, se) in [(&db1, &se1), (&db2, &se2)] {
            let bkt = derive_bucket(&aid, &se.lock_pub);
            let (c, v) = db
                .process_lock_batch(
                    &cfg,
                    LockBatchRequest {
                        anchor_id: aid,
                        bucket: bkt,
                        recipient_nonce: [0x13; 32],
                        entries: vec![root_b.to_wire_hex().unwrap()],
                        manifest: None,
                        genesis_ticket: None,
                        known_head_receipt: None,
                        quorum_certificates: Vec::new(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(c, 200);
            let r: LockReceipt = serde_json::from_value(v["receipts"][0].clone()).unwrap();
            assert_eq!(r.manifest_revision, 2);
            r2_list.push(r);
        }
        let valid_qc_rev2 = QuorumCertificate {
            slot: root_b.slot,
            child_lock: root_b.child_lock,
            receipts: r2_list,
        };
        let (c_ok, v_ok) = db3
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt3,
                    recipient_nonce: [0x14; 32],
                    entries: vec![
                        root_b.to_wire_hex().unwrap(),
                        child_b.to_wire_hex().unwrap(),
                    ],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: vec![valid_qc_rev2],
                },
                now,
            )
            .unwrap();
        assert_eq!(c_ok, 200);
        assert_eq!(v_ok["status"], "ok");
        assert_eq!(v_ok["receipts"][1]["kind"], "first_write");
        assert_eq!(v_ok["receipts"][1]["manifest_revision"], 2);
    }

    #[test]
    fn test_10a_static_lock_entry_serves_group0_after_qc_conflict_healing() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let dir3 = TempDir::new().unwrap();
        let db1 = SyncDb::open(&dir1.path().join("sync.redb"), "").unwrap();
        let db2 = SyncDb::open(&dir2.path().join("sync.redb"), "").unwrap();
        let db3 = SyncDb::open(&dir3.path().join("sync.redb"), "").unwrap();
        let cfg = Config::default();
        let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
        let q_str = humoco_proto::format_quarter(quarter).unwrap();
        let now = 1_795_000_000u64;
        let load_sk = |db: &SyncDb| {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let (sk1, sk2, sk3) = (load_sk(&db1), load_sk(&db2), load_sk(&db3));
        let mk_entry = |seed: u8, lock_sk: &SigningKey, port: u16| {
            let adm_sk = SigningKey::from_bytes(&[seed; 32]);
            let adm_pub = adm_sk.verifying_key().to_bytes();
            let lp = lock_sk.verifying_key().to_bytes();
            let wu = format!("https://sync{port}.example/sync.php");
            let ru = format!("https://sync{port}.example/locks");
            let msg = format_lock_delegate_signature_message(
                &hex::encode(adm_pub),
                &hex::encode(lp),
                &wu,
                &ru,
                now,
            );
            humoco_proto::ServerEntry {
                write_url: wu,
                read_url: ru,
                admin_pub: adm_pub,
                lock_pub: lp,
                nominated_by: humoco_proto::NominatedBy::Creator,
                locator_issued_at: now,
                locator_sig: adm_sk.sign(msg.as_bytes()).to_bytes(),
            }
        };
        let (se1, se2, se3) = (
            mk_entry(111, &sk1, 1),
            mk_entry(112, &sk2, 2),
            mk_entry(113, &sk3, 3),
        );
        let creator_mig_sk = SigningKey::from_bytes(&[114u8; 32]);
        let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
        let r0_sk = SigningKey::from_bytes(&[115u8; 32]);
        let bob_sk = SigningKey::from_bytes(&[116u8; 32]);
        let manifest = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![se1.clone(), se2.clone(), se3.clone()],
            authority: humoco_proto::AnchorAuthority {
                creator_mig_pub,
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: now * 1_000,
            retain_until_quarter: quarter,
        };
        let aid = manifest.rev1_anchor_id().unwrap();
        let mk_root = |child_b: u8, r_hash: [u8; 32]| {
            let slot = derive_slot(&aid, &[0x91; 32]);
            let enc = [0x11; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN];
            let causal = humoco_proto::CausalOutputProof {
                anchor_id: aid,
                slot,
                parent_slot: [0; 32],
                output_branch: 0,
                depth: 0,
                child_lock: [child_b; 32],
                sender_pubkey: r0_sk.verifying_key().to_bytes(),
                receiver_pubkey_hash: r_hash,
                change_pubkey_hash: None,
                encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc),
                causal_sig: [0; 64],
            };
            let rm_dig = humoco_proto::compute_root_mig_auth_digest(
                &aid,
                &slot,
                &r0_sk.verifying_key().to_bytes(),
            );
            humoco_proto::LockEntry {
                slot,
                parent_slot: [0; 32],
                output_branch: 0,
                depth: 0,
                child_lock: [child_b; 32],
                sender_pubkey: r0_sk.verifying_key().to_bytes(),
                receiver_pubkey_hash: r_hash,
                change_pubkey_hash: None,
                causal_sig: r0_sk.sign(&causal.digest().unwrap()).to_bytes(),
                root_mig_sig: Some(creator_mig_sk.sign(&rm_dig).to_bytes()),
                encrypted_payload: enc,
                pow_nonce: 0,
            }
        };
        let alice_sk = SigningKey::from_bytes(&[117u8; 32]);
        let root_a = mk_root(
            0xA1,
            humoco_proto::hash_pubkey_sha3(alice_sk.verifying_key().as_bytes()),
        );
        let root_b = mk_root(
            0xB1,
            humoco_proto::hash_pubkey_sha3(bob_sk.verifying_key().as_bytes()),
        );
        let mk_child = |tag_b: u8, parent_slot: [u8; 32], child_b: u8, sk: &SigningKey| {
            let slot = derive_slot(&aid, &[tag_b; 32]);
            let enc = [0x12; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN];
            let causal = humoco_proto::CausalOutputProof {
                anchor_id: aid,
                slot,
                parent_slot,
                output_branch: 0,
                depth: 1,
                child_lock: [child_b; 32],
                sender_pubkey: sk.verifying_key().to_bytes(),
                receiver_pubkey_hash: [0x94; 32],
                change_pubkey_hash: None,
                encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc),
                causal_sig: [0; 64],
            };
            humoco_proto::LockEntry {
                slot,
                parent_slot,
                output_branch: 0,
                depth: 1,
                child_lock: [child_b; 32],
                sender_pubkey: sk.verifying_key().to_bytes(),
                receiver_pubkey_hash: [0x94; 32],
                change_pubkey_hash: None,
                causal_sig: sk.sign(&causal.digest().unwrap()).to_bytes(),
                root_mig_sig: None,
                encrypted_payload: enc,
                pow_nonce: 0,
            }
        };
        let child_a = mk_child(0x93, root_a.slot, 0xA2, &alice_sk);
        let child_b = mk_child(0x95, root_b.slot, 0xB2, &bob_sk);
        let (larger_root, smaller_root, smaller_child) =
            if root_a.entry_hash().unwrap() > root_b.entry_hash().unwrap() {
                (root_a, root_b, child_b)
            } else {
                (root_b, root_a, child_a)
            };
        let ticket_for = |db: &SyncDb| {
            let sk = load_sk(db);
            let mut t = humoco_proto::GenesisTicket {
                anchor_id: aid,
                retain_until_quarter: quarter,
                issued_at: now,
                lock_pub: sk.verifying_key().to_bytes(),
                bound_root_slot: None,
                sig: [0; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        };
        let bkt3 = derive_bucket(&aid, &se3.lock_pub);
        let (c3a, _) = db3
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt3,
                    recipient_nonce: [0x21; 32],
                    entries: vec![larger_root.to_wire_hex().unwrap()],
                    manifest: Some(manifest.clone()),
                    genesis_ticket: Some(ticket_for(&db3)),
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert_eq!(c3a, 200);
        let file3_hex = hex::encode(derive_slot_file_id(&larger_root.slot, &se3.lock_pub));
        let pre_static = db3
            .get_static_lock_entry(&q_str, &hex::encode(bkt3), &file3_hex)
            .unwrap();
        assert_eq!(
            pre_static,
            Some(larger_root.to_wire_bytes().unwrap().to_vec())
        );

        let mut qc_recs = Vec::new();
        for (db, se) in [(&db1, &se1), (&db2, &se2)] {
            let bkt = derive_bucket(&aid, &se.lock_pub);
            let (c, v) = db
                .process_lock_batch(
                    &cfg,
                    LockBatchRequest {
                        anchor_id: aid,
                        bucket: bkt,
                        recipient_nonce: [0x22; 32],
                        entries: vec![smaller_root.to_wire_hex().unwrap()],
                        manifest: Some(manifest.clone()),
                        genesis_ticket: Some(ticket_for(db)),
                        known_head_receipt: None,
                        quorum_certificates: Vec::new(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(c, 200);
            qc_recs.push(serde_json::from_value::<LockReceipt>(v["receipts"][0].clone()).unwrap());
        }
        let qc = QuorumCertificate {
            slot: smaller_root.slot,
            child_lock: smaller_root.child_lock,
            receipts: qc_recs,
        };
        let (c_heal, v_heal) = db3
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt3,
                    recipient_nonce: [0x23; 32],
                    entries: vec![
                        smaller_root.to_wire_hex().unwrap(),
                        smaller_child.to_wire_hex().unwrap(),
                    ],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: vec![qc],
                },
                now,
            )
            .unwrap();
        assert_eq!(c_heal, 200);
        assert_eq!(v_heal["status"], "ok");

        let post_static = db3
            .get_static_lock_entry(&q_str, &hex::encode(bkt3), &file3_hex)
            .unwrap();
        assert_ne!(
            post_static.as_deref(),
            Some(larger_root.to_wire_bytes().unwrap().as_slice()),
            "#10a: static lock endpoint must switch from larger stored entry to smaller group[0]"
        );
        assert_eq!(
            post_static.as_deref(),
            Some(smaller_root.to_wire_bytes().unwrap().as_slice()),
            "#10a: static lock endpoint must serve canonical 701B group[0] after QC conflict promotion"
        );
    }

    #[allow(clippy::type_complexity)]
    fn build_two_rev_outage_fixture(
        now: u64,
        quarter: u16,
    ) -> (
        TempDir,
        TempDir,
        TempDir,
        SyncDb,
        SyncDb,
        SyncDb,
        [u8; 32],
        AnchorManifest,
        AnchorManifest,
        SigningKey,
        SigningKey,
        SigningKey,
        SigningKey,
        SigningKey,
        Vec<u8>,
    ) {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let dir3 = TempDir::new().unwrap();
        let db1 = SyncDb::open(&dir1.path().join("sync.redb"), "").unwrap();
        let db2 = SyncDb::open(&dir2.path().join("sync.redb"), "").unwrap();
        let db3 = SyncDb::open(&dir3.path().join("sync.redb"), "").unwrap();
        let load_sk = |db: &SyncDb| {
            let rt = db.raw_db().begin_read().unwrap();
            let meta = rt.open_table(SERVER_META).unwrap();
            load_lock_signing_key_read(&meta).unwrap()
        };
        let (sk1, sk2, sk3) = (load_sk(&db1), load_sk(&db2), load_sk(&db3));
        let mk_entry = |seed: u8, lock_sk: &SigningKey, port: u16| {
            let adm_sk = SigningKey::from_bytes(&[seed; 32]);
            let adm_pub = adm_sk.verifying_key().to_bytes();
            let lp = lock_sk.verifying_key().to_bytes();
            let wu = format!("https://sync{port}.example/sync.php");
            let ru = format!("https://sync{port}.example/locks");
            let msg = format_lock_delegate_signature_message(
                &hex::encode(adm_pub),
                &hex::encode(lp),
                &wu,
                &ru,
                now,
            );
            humoco_proto::ServerEntry {
                write_url: wu,
                read_url: ru,
                admin_pub: adm_pub,
                lock_pub: lp,
                nominated_by: humoco_proto::NominatedBy::Creator,
                locator_issued_at: now,
                locator_sig: adm_sk.sign(msg.as_bytes()).to_bytes(),
            }
        };
        let (se1, se2, se3) = (
            mk_entry(121, &sk1, 1),
            mk_entry(122, &sk2, 2),
            mk_entry(123, &sk3, 3),
        );
        let creator_mig_sk = SigningKey::from_bytes(&[124u8; 32]);
        let r0_sk = SigningKey::from_bytes(&[125u8; 32]);
        let rev1 = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![se1.clone(), se2.clone(), se3.clone()],
            authority: humoco_proto::AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: Vec::new(),
            },
            migration_chain: Vec::new(),
            issued_at_ms: (now - 10) * 1_000,
            retain_until_quarter: quarter,
        };
        let aid = rev1.rev1_anchor_id().unwrap();
        let mut cfg = Config::default();
        cfg.lock.ticket_pow_bits = 0;
        cfg.lock.proposal_timelock_secs = 0;
        let mk_root = |tag: u8, cb: u8, recv: &SigningKey| -> humoco_proto::LockEntry {
            let slot = derive_slot(&aid, &[tag; 32]);
            let enc = [0x21; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN];
            let mut causal = humoco_proto::CausalOutputProof {
                anchor_id: aid,
                slot,
                parent_slot: [0; 32],
                output_branch: 0,
                depth: 0,
                child_lock: [cb; 32],
                sender_pubkey: r0_sk.verifying_key().to_bytes(),
                receiver_pubkey_hash: humoco_proto::hash_pubkey_sha3(
                    &recv.verifying_key().to_bytes(),
                ),
                change_pubkey_hash: None,
                encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc),
                causal_sig: [0; 64],
            };
            let rm_dig = humoco_proto::compute_root_mig_auth_digest(
                &aid,
                &slot,
                &r0_sk.verifying_key().to_bytes(),
            );
            causal.causal_sig = r0_sk.sign(&causal.digest().unwrap()).to_bytes();
            let pow_nonce = humoco_proto::solve_lock_pow(
                &slot,
                &causal.child_lock,
                0,
                cfg.lock.pow_base_bits,
                0,
                500_000,
            )
            .unwrap();
            humoco_proto::LockEntry {
                slot,
                parent_slot: [0; 32],
                output_branch: 0,
                depth: 0,
                child_lock: causal.child_lock,
                sender_pubkey: causal.sender_pubkey,
                receiver_pubkey_hash: causal.receiver_pubkey_hash,
                change_pubkey_hash: None,
                causal_sig: causal.causal_sig,
                root_mig_sig: Some(creator_mig_sk.sign(&rm_dig).to_bytes()),
                encrypted_payload: enc,
                pow_nonce,
            }
        };
        let alice_sk = SigningKey::from_bytes(&[126u8; 32]);
        let mallory_sk = SigningKey::from_bytes(&[127u8; 32]);
        let entry_a = mk_root(0xA1, 0x11, &alice_sk);
        let entry_b = mk_root(0xA1, 0x22, &mallory_sk);
        let entry_clean = mk_root(0xB1, 0x31, &alice_sk);

        let issue_and_write = |db: &SyncDb, lp: [u8; 32], entries: Vec<humoco_proto::LockEntry>| {
            let sk = load_sk(db);
            let mut tkt = humoco_proto::GenesisTicket {
                anchor_id: aid,
                retain_until_quarter: quarter,
                issued_at: now,
                lock_pub: sk.verifying_key().to_bytes(),
                bound_root_slot: None,
                sig: [0; 64],
            };
            tkt.sig = sk.sign(&tkt.digest()).to_bytes();
            let bkt = derive_bucket(&aid, &lp);
            let (_, val) = db
                .process_lock_batch(
                    &cfg,
                    LockBatchRequest {
                        anchor_id: aid,
                        bucket: bkt,
                        recipient_nonce: [0x44; 32],
                        entries: entries
                            .into_iter()
                            .map(|e| e.to_wire_hex().unwrap())
                            .collect(),
                        manifest: Some(rev1.clone()),
                        genesis_ticket: Some(tkt),
                        known_head_receipt: None,
                        quorum_certificates: Vec::new(),
                    },
                    now,
                )
                .unwrap();
            serde_json::from_value::<Vec<LockReceipt>>(val["receipts"].clone()).unwrap()
        };

        let r1 = issue_and_write(
            &db1,
            se1.lock_pub,
            vec![entry_a.clone(), entry_clean.clone()],
        );
        let r2 = issue_and_write(
            &db2,
            se2.lock_pub,
            vec![entry_a.clone(), entry_clean.clone()],
        );
        let _r3 = issue_and_write(&db3, se3.lock_pub, vec![entry_b.clone(), entry_clean]);
        let qc_rev1_a = QuorumCertificate {
            slot: entry_a.slot,
            child_lock: entry_a.child_lock,
            receipts: vec![r1[0].clone(), r2[0].clone()],
        };

        // Rotate Rev 1 -> Rev 2 WITHOUT QC so [entry_a, entry_b] lands in LOCK_CONFLICTS (origin_rev=1)
        let mut prop = humoco_proto::MigrationProposal {
            anchor_id: aid,
            from_rev: 1,
            to_rev: 2,
            new_threshold: 2,
            new_servers: vec![se1.clone(), se2.clone(), se3.clone()],
            retain_until_quarter: quarter,
            proposed_at: now - 1,
            initiator: humoco_proto::ProposalInitiator::Creator,
            proposer_sig: [0u8; 64],
            cosigner_cosigs: Vec::new(),
        };
        prop.proposer_sig = creator_mig_sk.sign(&prop.core_digest().unwrap()).to_bytes();
        let mut snaps = Vec::new();
        for db in [&db1, &db2, &db3] {
            let (code, v) = db
                .process_lock_freeze(
                    &cfg,
                    crate::lock_rotation::LockFreezeRequest::Propose {
                        proposal: prop.clone(),
                        current_manifest: Some(rev1.clone()),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(code, 200);
            snaps.push(
                serde_json::from_value::<humoco_proto::SnapshotExport>(
                    v["snapshot_export"].clone(),
                )
                .unwrap(),
            );
        }
        let mut acks = Vec::new();
        let mut ish = [0u8; 32];
        for db in [&db1, &db2, &db3] {
            let (code, v) = db
                .process_lock_import(
                    &cfg,
                    crate::lock_rotation::LockImportRequest {
                        anchor_id: aid,
                        active_manifest: rev1.clone(),
                        proposal: prop.clone(),
                        snapshots: snaps.clone(),
                        quorum_certificates: Vec::new(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(code, 200);
            let ack: humoco_proto::ImportAck =
                serde_json::from_value(v["import_ack"].clone()).unwrap();
            ish = ack.imported_state_hash;
            acks.push(ack);
        }
        let mut csigs = Vec::new();
        for db in [&db1, &db2] {
            let (code, v) = db
                .process_lock_commit(
                    &cfg,
                    crate::lock_rotation::LockCommitRequest::SignCommit {
                        anchor_id: aid,
                        proposal: prop.clone(),
                        imported_state_hash: ish,
                        import_acks: acks.clone(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(code, 200);
            csigs.push(
                serde_json::from_value::<humoco_proto::CommitteeSignature>(
                    v["committee_signature"].clone(),
                )
                .unwrap(),
            );
        }
        let cert = humoco_proto::MigrationCert {
            anchor_id: aid,
            genesis_manifest: Some(Box::new(rev1.clone())),
            proposal: prop.clone(),
            imported_state_hash: ish,
            import_acks: acks,
            commit_sigs: csigs,
        };
        let rev2 = AnchorManifest {
            revision: 2,
            threshold: 2,
            servers: vec![se1, se2, se3],
            authority: rev1.authority.clone(),
            migration_chain: vec![cert],
            issued_at_ms: prop.proposed_at * 1_000,
            retain_until_quarter: quarter,
        };
        for db in [&db1, &db2, &db3] {
            let (code, _) = db
                .process_lock_commit(
                    &cfg,
                    crate::lock_rotation::LockCommitRequest::Finalize {
                        anchor_id: aid,
                        new_manifest: rev2.clone(),
                        import_snapshots: snaps.clone(),
                        import_quorum_certificates: Vec::new(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(code, 200);
        }
        (
            dir1,
            dir2,
            dir3,
            db1,
            db2,
            db3,
            aid,
            rev1,
            rev2,
            creator_mig_sk,
            alice_sk,
            mallory_sk,
            sk1,
            sk2,
            serde_json::to_vec(&qc_rev1_a).unwrap(),
        )
    }

    #[test]
    fn test_outage_healing_blocks_mallory_child_b_and_heals_origin_rev1_with_qc_rev1() {
        let now = 1_795_000_000u64;
        let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
        let cfg = Config::default();
        let (
            _d1,
            _d2,
            _d3,
            db1,
            _db2,
            _db3,
            aid,
            _rev1,
            rev2,
            _cmig,
            alice_sk,
            mallory_sk,
            _sk1,
            _sk2,
            qc_bytes,
        ) = build_two_rev_outage_fixture(now, quarter);
        let qc_rev1_a: QuorumCertificate = serde_json::from_slice(&qc_bytes).unwrap();
        let leaf_sk = SigningKey::from_bytes(&[129u8; 32]);
        let bkt1 = derive_bucket(&aid, &rev2.servers[0].lock_pub);

        let rt = db1.raw_db().begin_read().unwrap();
        let ctbl = rt.open_table(LOCK_CONFLICTS).unwrap();
        let slot_a1 = derive_slot(&aid, &[0xA1; 32]);
        let key_a1 = bucket_slot_key(&hex::encode(bkt1), &hex::encode(slot_a1));
        let decoded = crate::lock_rotation::LockEntryStorageExt::decode_conflict_group(
            ctbl.get(key_a1.as_str()).unwrap().unwrap().value(),
        )
        .unwrap();
        assert_eq!(decoded.origin_rev, 1);
        assert_eq!(decoded.resolved_winner, None);
        let grp = decoded.entries;
        drop(ctbl);
        drop(rt);
        let (entry_a, entry_b) = if grp[0].child_lock == [0x11; 32] {
            (grp[0].clone(), grp[1].clone())
        } else {
            (grp[1].clone(), grp[0].clone())
        };

        let mk_child = |tag: u8, cb: u8, sender: &SigningKey| -> humoco_proto::LockEntry {
            let slot = derive_slot(&aid, &[tag; 32]);
            let enc = [0x22; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN];
            let mut causal = humoco_proto::CausalOutputProof {
                anchor_id: aid,
                slot,
                parent_slot: entry_a.slot,
                output_branch: 0,
                depth: 1,
                child_lock: [cb; 32],
                sender_pubkey: sender.verifying_key().to_bytes(),
                receiver_pubkey_hash: humoco_proto::hash_pubkey_sha3(
                    &leaf_sk.verifying_key().to_bytes(),
                ),
                change_pubkey_hash: None,
                encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc),
                causal_sig: [0; 64],
            };
            causal.causal_sig = sender.sign(&causal.digest().unwrap()).to_bytes();
            let pow_nonce = humoco_proto::solve_lock_pow(
                &slot,
                &causal.child_lock,
                1,
                cfg.lock.pow_base_bits,
                0,
                500_000,
            )
            .unwrap();
            humoco_proto::LockEntry {
                slot,
                parent_slot: entry_a.slot,
                output_branch: 0,
                depth: 1,
                child_lock: causal.child_lock,
                sender_pubkey: causal.sender_pubkey,
                receiver_pubkey_hash: causal.receiver_pubkey_hash,
                change_pubkey_hash: None,
                causal_sig: causal.causal_sig,
                root_mig_sig: None,
                encrypted_payload: enc,
                pow_nonce,
            }
        };
        let child_a = mk_child(0xC1, 0x51, &alice_sk);
        let child_b = mk_child(0xC2, 0x52, &mallory_sk);

        // 1. Mallory tries to launder unhealed LOCK_CONFLICTS [child_B] without any QC -> MUST FAIL 422!
        let err_pre = db1
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt1,
                    recipient_nonce: [0x51; 32],
                    entries: vec![child_b.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap_err();
        assert!(matches!(err_pre, DbError::Http { status: 422, .. }));

        // 2. Honest outage recovery submits [entry_a, child_a] + QC_rev1(entry_a) -> MUST HEAL (200 ok)
        let (code_heal, val_heal) = db1
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt1,
                    recipient_nonce: [0x52; 32],
                    entries: vec![
                        entry_a.to_wire_hex().unwrap(),
                        child_a.to_wire_hex().unwrap(),
                    ],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: vec![qc_rev1_a],
                },
                now,
            )
            .unwrap();
        assert_eq!(code_heal, 200);
        assert_eq!(val_heal["status"], "ok");

        // 3. Even after healing, Mallory's losing child_b (against entry_b) MUST STILL FAIL 422!
        let _ = entry_b;
        let err_post = db1
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt1,
                    recipient_nonce: [0x53; 32],
                    entries: vec![child_b.to_wire_hex().unwrap()],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: Vec::new(),
                },
                now,
            )
            .unwrap_err();
        assert!(matches!(err_post, DbError::Http { status: 422, .. }));
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_test_entry_at_depth(
        aid: [u8; 32],
        slot: [u8; 32],
        parent_slot: [u8; 32],
        depth: u32,
        cb: u8,
        sender: &SigningKey,
        recv: &SigningKey,
        creator_mig_sk: Option<&SigningKey>,
        pow_bits: u32,
    ) -> humoco_proto::LockEntry {
        let enc = [0x22; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN];
        let mut causal = humoco_proto::CausalOutputProof {
            anchor_id: aid,
            slot,
            parent_slot,
            output_branch: 0,
            depth,
            child_lock: [cb; 32],
            sender_pubkey: sender.verifying_key().to_bytes(),
            receiver_pubkey_hash: humoco_proto::hash_pubkey_sha3(&recv.verifying_key().to_bytes()),
            change_pubkey_hash: None,
            encrypted_payload_hash: humoco_proto::hash_encrypted_payload(&enc),
            causal_sig: [0; 64],
        };
        causal.causal_sig = sender.sign(&causal.digest().unwrap()).to_bytes();
        let root_mig_sig = creator_mig_sk.map(|cm| {
            let dig = humoco_proto::compute_root_mig_auth_digest(
                &aid,
                &slot,
                &sender.verifying_key().to_bytes(),
            );
            cm.sign(&dig).to_bytes()
        });
        humoco_proto::LockEntry {
            slot,
            parent_slot,
            output_branch: 0,
            depth,
            child_lock: causal.child_lock,
            sender_pubkey: causal.sender_pubkey,
            receiver_pubkey_hash: causal.receiver_pubkey_hash,
            change_pubkey_hash: None,
            causal_sig: causal.causal_sig,
            root_mig_sig,
            encrypted_payload: enc,
            pow_nonce: humoco_proto::solve_lock_pow(
                &slot,
                &causal.child_lock,
                depth,
                pow_bits,
                0,
                500_000,
            )
            .unwrap(),
        }
    }

    #[test]
    fn test_rogue_qc_rev1_rejected_on_clean_slot_and_fresh_rev2_conflict() {
        let now = 1_795_000_000u64;
        let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
        let cfg = Config::default();
        let (
            _d1,
            _d2,
            _d3,
            db1,
            _db2,
            _db3,
            aid,
            _rev1,
            rev2,
            creator_mig_sk,
            _alice_sk,
            mallory_sk,
            sk1,
            sk2,
            _,
        ) = build_two_rev_outage_fixture(now, quarter);
        let leaf_sk = SigningKey::from_bytes(&[131u8; 32]);
        let r0_sk = SigningKey::from_bytes(&[125u8; 32]);
        let bkt1 = derive_bucket(&aid, &rev2.servers[0].lock_pub);
        let slot_clean = derive_slot(&aid, &[0xB1; 32]);

        // Clean LOCK_ENTRIES slot[0xB1]: rogue_rev1 QC MUST NOT promote/heal in Rev 2!
        let alt_clean = mk_test_entry_at_depth(
            aid,
            slot_clean,
            [0; 32],
            0,
            0x39,
            &r0_sk,
            &mallory_sk,
            Some(&creator_mig_sk),
            cfg.lock.pow_base_bits,
        );
        let child_clean = mk_test_entry_at_depth(
            aid,
            derive_slot(&aid, &[0xD1; 32]),
            slot_clean,
            1,
            0x40,
            &mallory_sk,
            &leaf_sk,
            None,
            cfg.lock.pow_base_bits,
        );
        let eh = alt_clean.entry_hash().unwrap();
        let mk_r = |sk: &SigningKey| -> LockReceipt {
            let lp = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub: lp,
                bucket: derive_bucket(&aid, &lp),
                slot: alt_clean.slot,
                child_lock: alt_clean.child_lock,
                entry_hash: eh,
                retain_until_quarter: quarter,
                manifest_revision: 1,
                write_seq: 1,
                bucket_head: [0x11; 32],
                recipient_nonce: [0x12; 32],
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        };
        let rogue_clean_qc = QuorumCertificate {
            slot: alt_clean.slot,
            child_lock: alt_clean.child_lock,
            receipts: vec![mk_r(&sk1), mk_r(&sk2)],
        };
        let (code_clean, val_clean) = db1
            .process_lock_batch(
                &cfg,
                LockBatchRequest {
                    anchor_id: aid,
                    bucket: bkt1,
                    recipient_nonce: [0x61; 32],
                    entries: vec![
                        alt_clean.to_wire_hex().unwrap(),
                        child_clean.to_wire_hex().unwrap(),
                    ],
                    manifest: None,
                    genesis_ticket: None,
                    known_head_receipt: None,
                    quorum_certificates: vec![rogue_clean_qc],
                },
                now,
            )
            .unwrap();
        assert_eq!(code_clean, 200);
        assert_eq!(val_clean["status"], "conflict");
    }

    #[test]
    fn test_fresh_rev2_conflict_origin_rev2_blocks_rogue_qc_rev1() {
        let now = 1_795_000_000u64;
        let quarter = humoco_proto::encode_quarter(2031, 4).unwrap();
        let cfg = Config::default();
        let mut cfg_fast = cfg.clone();
        cfg_fast.lock.proposal_timelock_secs = 0;
        let (
            _d1,
            _d2,
            _d3,
            db1,
            db2,
            db3,
            aid,
            _rev1,
            rev2,
            creator_mig_sk,
            alice_sk,
            mallory_sk,
            sk1,
            sk2,
            _,
        ) = build_two_rev_outage_fixture(now, quarter);
        let r0_sk = SigningKey::from_bytes(&[125u8; 32]);
        let bkt1 = derive_bucket(&aid, &rev2.servers[0].lock_pub);
        let bkt2 = derive_bucket(&aid, &rev2.servers[1].lock_pub);
        let bkt3 = derive_bucket(&aid, &rev2.servers[2].lock_pub);

        let slot_e1 = derive_slot(&aid, &[0xE1; 32]);
        let fresh_a = mk_test_entry_at_depth(
            aid,
            slot_e1,
            [0; 32],
            0,
            0x71,
            &r0_sk,
            &alice_sk,
            Some(&creator_mig_sk),
            cfg_fast.lock.pow_base_bits,
        );
        let fresh_b = mk_test_entry_at_depth(
            aid,
            slot_e1,
            [0; 32],
            0,
            0x72,
            &r0_sk,
            &mallory_sk,
            Some(&creator_mig_sk),
            cfg_fast.lock.pow_base_bits,
        );
        for (db, bkt, entry) in [
            (&db1, bkt1, &fresh_a),
            (&db2, bkt2, &fresh_b),
            (&db3, bkt3, &fresh_b),
        ] {
            let (code, _) = db
                .process_lock_batch(
                    &cfg_fast,
                    LockBatchRequest {
                        anchor_id: aid,
                        bucket: bkt,
                        recipient_nonce: [0x63; 32],
                        entries: vec![entry.to_wire_hex().unwrap()],
                        manifest: None,
                        genesis_ticket: None,
                        known_head_receipt: None,
                        quorum_certificates: Vec::new(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(code, 200);
        }

        let mut prop_2_3 = humoco_proto::MigrationProposal {
            anchor_id: aid,
            from_rev: 2,
            to_rev: 3,
            new_threshold: 2,
            new_servers: rev2.servers.clone(),
            retain_until_quarter: quarter,
            proposed_at: now + 1,
            initiator: humoco_proto::ProposalInitiator::Creator,
            proposer_sig: [0u8; 64],
            cosigner_cosigs: Vec::new(),
        };
        prop_2_3.proposer_sig = creator_mig_sk
            .sign(&prop_2_3.core_digest().unwrap())
            .to_bytes();
        let mut snaps = Vec::new();
        for db in [&db1, &db2, &db3] {
            let (_, v) = db
                .process_lock_freeze(
                    &cfg_fast,
                    crate::lock_rotation::LockFreezeRequest::Propose {
                        proposal: prop_2_3.clone(),
                        current_manifest: Some(rev2.clone()),
                    },
                    now + 2,
                )
                .unwrap();
            snaps.push(
                serde_json::from_value::<humoco_proto::SnapshotExport>(
                    v["snapshot_export"].clone(),
                )
                .unwrap(),
            );
        }
        let eh_a = fresh_a.entry_hash().unwrap();
        let mk_r1 = |sk: &SigningKey| -> LockReceipt {
            let lp = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub: lp,
                bucket: derive_bucket(&aid, &lp),
                slot: fresh_a.slot,
                child_lock: fresh_a.child_lock,
                entry_hash: eh_a,
                retain_until_quarter: quarter,
                manifest_revision: 1,
                write_seq: 1,
                bucket_head: [0x11; 32],
                recipient_nonce: [0x12; 32],
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        };
        let rogue_rev1_qc = QuorumCertificate {
            slot: fresh_a.slot,
            child_lock: fresh_a.child_lock,
            receipts: vec![mk_r1(&sk1), mk_r1(&sk2)],
        };
        let qcs_2_3 = vec![rogue_rev1_qc];
        let mut acks_2_3 = Vec::new();
        let mut ish_2_3 = [0u8; 32];
        for db in [&db1, &db2, &db3] {
            let (imp_code, iv) = db
                .process_lock_import(
                    &cfg_fast,
                    crate::lock_rotation::LockImportRequest {
                        anchor_id: aid,
                        active_manifest: rev2.clone(),
                        proposal: prop_2_3.clone(),
                        snapshots: snaps.clone(),
                        quorum_certificates: qcs_2_3.clone(),
                    },
                    now + 3,
                )
                .unwrap();
            assert_eq!(imp_code, 200);
            let ack: humoco_proto::ImportAck =
                serde_json::from_value(iv["import_ack"].clone()).unwrap();
            ish_2_3 = ack.imported_state_hash;
            acks_2_3.push(ack);
        }
        let mut csigs_2_3 = Vec::new();
        for db in [&db1, &db2] {
            let (sc_code, sc_v) = db
                .process_lock_commit(
                    &cfg_fast,
                    crate::lock_rotation::LockCommitRequest::SignCommit {
                        anchor_id: aid,
                        proposal: prop_2_3.clone(),
                        imported_state_hash: ish_2_3,
                        import_acks: acks_2_3.clone(),
                    },
                    now + 3,
                )
                .unwrap();
            assert_eq!(sc_code, 200);
            csigs_2_3.push(
                serde_json::from_value::<humoco_proto::CommitteeSignature>(
                    sc_v["committee_signature"].clone(),
                )
                .unwrap(),
            );
        }
        let cert_2_3 = humoco_proto::MigrationCert {
            anchor_id: aid,
            genesis_manifest: None,
            proposal: prop_2_3,
            imported_state_hash: ish_2_3,
            import_acks: acks_2_3,
            commit_sigs: csigs_2_3,
        };
        let (rev3, _) = cert_2_3.verify_step(&aid, &rev2).unwrap();
        let (fin_code, _) = db1
            .process_lock_commit(
                &cfg_fast,
                crate::lock_rotation::LockCommitRequest::Finalize {
                    anchor_id: aid,
                    new_manifest: rev3,
                    import_snapshots: snaps,
                    import_quorum_certificates: qcs_2_3,
                },
                now + 3,
            )
            .unwrap();
        assert_eq!(fin_code, 200);
        let rt = db1.raw_db().begin_read().unwrap();
        let ctbl = rt.open_table(LOCK_CONFLICTS).unwrap();
        let kf = bucket_slot_key(&hex::encode(bkt1), &hex::encode(fresh_a.slot));
        let fresh_decoded = crate::lock_rotation::LockEntryStorageExt::decode_conflict_group(
            ctbl.get(kf.as_str()).unwrap().unwrap().value(),
        )
        .unwrap();
        assert_eq!(fresh_decoded.origin_rev, 2);
        assert_eq!(fresh_decoded.resolved_winner, None);
        assert_eq!(fresh_decoded.entries.len(), 2);
    }
}
