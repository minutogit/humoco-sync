#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      SERVER_BIN="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--bin /path/to/humoco-sync-server]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if ! command -v php >/dev/null 2>&1; then
  echo "Error: 'php' (>= 8.1 + ext-sodium) is required." >&2
  exit 1
fi

PHP_OK="$(php -r 'echo (PHP_VERSION_ID >= 80100 && function_exists("sodium_crypto_sign_detached") && in_array("sha3-256", hash_algos(), true)) ? "ok" : "fail";' 2>/dev/null || echo "fail")"
if [[ "$PHP_OK" != "ok" ]]; then
  echo "Error: PHP >= 8.1 with ext-sodium and sha3-256 is required." >&2
  exit 1
fi

if [[ -z "$SERVER_BIN" ]]; then
  SERVER_BIN="${ROOT_DIR}/rust/target/debug/humoco-sync-server"
  if [[ ! -x "$SERVER_BIN" ]]; then
    cargo build --offline --manifest-path "${ROOT_DIR}/rust/Cargo.toml"
  fi
fi

PASS=0
TMP_DIR="$(mktemp -d)"
PHP_PID=""

cleanup() {
  if [[ -n "$PHP_PID" ]] && kill -0 "$PHP_PID" 2>/dev/null; then
    kill "$PHP_PID" 2>/dev/null || true
    wait "$PHP_PID" 2>/dev/null || true
  fi
  if [[ -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

ok() {
  PASS=$((PASS + 1))
  echo "  [PASS] $1"
}

fail() {
  echo "  [FAIL] $1" >&2
  exit 1
}

assert_eq() {
  if [[ "$1" == "$2" ]]; then
    ok "$3 ($1)"
  else
    fail "$3: expected '$2', got '$1'"
  fi
}

assert_contains() {
  if [[ "$1" == *"$2"* ]]; then
    ok "$3"
  else
    fail "$3: missing '$2' in '$1'"
  fi
}

pick_free_port() {
  for p in $(seq 19100 19199); do
    if ! (echo >/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
      echo "$p"
      return 0
    fi
  done
  echo "No free loopback port" >&2
  exit 1
}

rand_nonce() {
  od -tx1 -An -N16 /dev/urandom | tr -d ' \n'
}

start_php_server() {
  local docroot="$1"
  local admin_pk="$2"
  local max_inodes="$3"
  local workers="$4"
  local port="$5"
  local log_file="$6"
  local prop_tl="${7:-259200}"

  mkdir -p "$docroot"
  cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/lock_rotation.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$docroot/"
  cat > "$docroot/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${admin_pk}',
    'data_dir' => 'humoco_sync_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => [
        'card' => ['max_bytes' => 524288, 'ttl_days' => 0],
        'post' => ['max_bytes' => 131072, 'ttl_days' => 30],
    ],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8159,
        'max_inodes' => ${max_inodes},
        'pow_base_bits' => 0,
        'allow_pow_tickets' => false,
        'ticket_pow_bits' => 16,
        'proposal_timelock_secs' => ${prop_tl},
    ],
];
EOF
  PHP_CLI_SERVER_WORKERS="$workers" php -S "127.0.0.1:${port}" -t "$docroot" "$docroot/sync.php" > "$log_file" 2>&1 &
  PHP_PID=$!
  for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:${port}/sync.php?info" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  cat "$log_file" >&2 || true
  fail "PHP test server failed to start on port $port"
}

stop_php_server() {
  if [[ -n "$PHP_PID" ]] && kill -0 "$PHP_PID" 2>/dev/null; then
    kill "$PHP_PID" 2>/dev/null || true
    wait "$PHP_PID" 2>/dev/null || true
  fi
  PHP_PID=""
}

issue_ticket() {
  local base_url="$1"
  local admin_sk="$2"
  local admin_pk="$3"
  local anchor_id="$4"
  local quarter="$5"
  local out_file="$6"
  local brs="${7:-}"
  local req_file="${out_file}.req"

  if [[ -n "$brs" ]]; then
    printf '{"anchor_id":"%s","retain_until_quarter":%s,"bound_root_slot":"%s","pow_timestamp":null,"pow_nonce":null}' "$anchor_id" "$quarter" "$brs" > "$req_file"
  else
    printf '{"anchor_id":"%s","retain_until_quarter":%s,"pow_timestamp":null,"pow_nonce":null}' "$anchor_id" "$quarter" > "$req_file"
  fi
  local ts nonce sig code
  ts="$(date +%s)"
  nonce="$(rand_nonce)"
  sig="$("$SERVER_BIN" sign-test sign-member --sk "$admin_sk" --method POST --channel lock_ticket --ts "$ts" --nonce "$nonce" --body-file "$req_file")"
  code="$(curl -s -o "$out_file" -w '%{http_code}' -X POST \
    -H "X-Drop-Pubkey: $admin_pk" \
    -H "X-Drop-Timestamp: $ts" \
    -H "X-Drop-Nonce: $nonce" \
    -H "X-Drop-Signature: $sig" \
    -H 'Content-Type: application/json' \
    --data-binary "@$req_file" \
    "${base_url}/sync.php?lock_ticket")"
  echo "$code"
}

echo "=== PHP Lock Channel Concurrency, Abort, Rollback, Quota & GC Tests ==="
read -r ADMIN_SK ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
PORT1="$(pick_free_port)"
DOC1="$TMP_DIR/doc1"
start_php_server "$DOC1" "$ADMIN_PK" 50000 8 "$PORT1" "$TMP_DIR/php1.log"
URL1="http://127.0.0.1:${PORT1}"
DATA1="${URL1}/humoco_sync_data"
LOCK_PUB="$(curl -sf "${URL1}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
[[ ${#LOCK_PUB} -eq 64 ]] || fail "Invalid lock_pub from PHP ?lock_selftest"
QTR=8125

echo "--- Test 1: 16-way parallel writer race on identical slot (link() + mkdir lock) ---"
ANCHOR_RACE="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "race" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL1" "$ADMIN_SK" "$ADMIN_PK" "$ANCHOR_RACE" "$QTR" "$TMP_DIR/race_ticket.json")" "200" "Issued GenesisTicket for race test"

mkdir -p "$TMP_DIR/race"
for i in $(seq 0 15); do
  "$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/race_ticket.json" --anchor-tag "race" --variant "race:${i}" > "$TMP_DIR/race/req_${i}.json"
done

pids=()
for i in $(seq 0 15); do
  (
    curl -s -o "$TMP_DIR/race/resp_${i}.json" -w '%{http_code}' -X POST \
      -H 'Content-Type: application/json' \
      --data-binary "@$TMP_DIR/race/req_${i}.json" \
      "${URL1}/sync.php?lock" > "$TMP_DIR/race/code_${i}.txt"
  ) &
  pids+=("$!")
done
for pid in "${pids[@]}"; do
  wait "$pid"
done

ok_cnt=0
conf_cnt=0
for i in $(seq 0 15); do
  c="$(cat "$TMP_DIR/race/code_${i}.txt")"
  [[ "$c" == "200" ]] || fail "Race request $i returned HTTP $c: $(cat "$TMP_DIR/race/resp_${i}.json")"
  r="$(cat "$TMP_DIR/race/resp_${i}.json")"
  if [[ "$r" == *'"status":"ok"'* ]]; then
    ok_cnt=$((ok_cnt + 1))
  elif [[ "$r" == *'"status":"conflict"'* ]]; then
    conf_cnt=$((conf_cnt + 1))
  else
    fail "Unexpected race response $i: $r"
  fi
done
assert_eq "$ok_cnt" "1" "Exactly 1 parallel writer wins FirstWrite"
assert_eq "$conf_cnt" "15" "Remaining 15 parallel writers receive ConflictSeen"
RACE_REL="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "race" --variant read_path)"
assert_eq "$(curl -sf "${DATA1}/${RACE_REL}" | wc -c | tr -d ' ')" "701" "Winning static .lock file is intact (701B)"

echo "--- Test 2: Aborted client retry (ignore_user_abort(true) + idempotency) ---"
ANCHOR_ABT="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "abort" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL1" "$ADMIN_SK" "$ADMIN_PK" "$ANCHOR_ABT" "$QTR" "$TMP_DIR/abt_ticket.json")" "200" "Issued ticket for abort test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/abt_ticket.json" --anchor-tag "abort" --variant "seq:0" > "$TMP_DIR/abt_req.json"
curl --max-time 0.002 -s -o /dev/null -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/abt_req.json" "${URL1}/sync.php?lock" || true
sleep 0.25
ABT_RETRY="$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/abt_req.json" "${URL1}/sync.php?lock")"
assert_contains "$ABT_RETRY" '"status":"ok"' "Retry after aborted connection succeeds cleanly"
assert_contains "$ABT_RETRY" '"kind":"first_write"' "Retry receives FirstWrite (never treated as conflict)"

echo "--- Test 3: Simulated hoster snapshot rollback triggers Self-Freeze ---"
ANCHOR_RB="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --anchor-tag "rollback" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL1" "$ADMIN_SK" "$ADMIN_PK" "$ANCHOR_RB" "$QTR" "$TMP_DIR/rb_ticket.json")" "200" "Issued ticket for rollback test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --anchor-tag "rollback" --variant "seq:0" > "$TMP_DIR/rb_b0.json"
assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_b0.json" "${URL1}/sync.php?lock")" '"write_seq":1' "Committed write_seq=1 before backup snapshot"

cp -a "${DOC1}/humoco_sync_data" "${TMP_DIR}/rollback_snapshot"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --anchor-tag "rollback" --variant "seq:1" > "$TMP_DIR/rb_b1.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_b1.json" "${URL1}/sync.php?lock" > "$TMP_DIR/rb_head2.json"
assert_contains "$(cat "$TMP_DIR/rb_head2.json")" '"write_seq":2' "Captured server-signed receipt at write_seq=2"

rm -rf "${DOC1}/humoco_sync_data"
cp -a "${TMP_DIR}/rollback_snapshot" "${DOC1}/humoco_sync_data"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --receipt-json "$TMP_DIR/rb_head2.json" --anchor-tag "rollback" --variant "seq:2" > "$TMP_DIR/rb_detect.json"
RB_CODE="$(curl -s -o "$TMP_DIR/rb_detect_resp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_detect.json" "${URL1}/sync.php?lock")"
assert_eq "$RB_CODE" "409" "Client presenting write_seq=2 receipt after rollback triggers 409"
assert_contains "$(cat "$TMP_DIR/rb_detect_resp.json")" '"bucket_self_frozen"' "Bucket enters Self-Frozen state"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LOCK_PUB" --admin-pub "$ADMIN_PK" --admin-sk "$ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/rb_ticket.json" --anchor-tag "rollback" --variant "seq:3" > "$TMP_DIR/rb_after.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/rb_after.json" "${URL1}/sync.php?lock")" "409" "Self-frozen bucket rejects subsequent writes (409)"

stop_php_server

echo "--- Test 4: Inode budget (80%/100%), DELETE ?account immunity & simulated-clock GC ---"
read -r ADMIN2_SK ADMIN2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r FRIEND2_SK FRIEND2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
PORT2="$(pick_free_port)"
DOC2="$TMP_DIR/doc2"
start_php_server "$DOC2" "$ADMIN2_PK" 5 2 "$PORT2" "$TMP_DIR/php2.log"
URL2="http://127.0.0.1:${PORT2}"
DATA2="${URL2}/humoco_sync_data"
LP2="$(curl -sf "${URL2}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

# Authorize friend2 in 'lock' and 'card'
printf '{"pubkeys":["%s"]}' "$FRIEND2_PK" > "$TMP_DIR/f2.json"
for ch in lock card; do
  ts="$(date +%s)"; nonce="$(rand_nonce)"
  sig="$("$SERVER_BIN" sign-test sign-admin --sk "$ADMIN2_SK" --action PUT_MEMBERS --channel "$ch" --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/f2.json")"
  assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $ADMIN2_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" --data-binary "@$TMP_DIR/f2.json" "${URL2}/sync.php?members&channel=${ch}")" "200" "Authorized friend2 in channel $ch"
done

ANCHOR_Q="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --anchor-tag "quota" --variant anchor_id)"
printf '{"anchor_id":"%s","retain_until_quarter":%s,"pow_timestamp":null,"pow_nonce":null}' "$ANCHOR_Q" "$QTR" > "$TMP_DIR/qt_req.json"
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-member --sk "$FRIEND2_SK" --method POST --channel lock_ticket --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/qt_req.json")"
curl -sf -X POST -H "X-Drop-Pubkey: $FRIEND2_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/qt_req.json" "${URL2}/sync.php?lock_ticket" > "$TMP_DIR/qt_resp.json"

for i in 0 1 2 3; do
  "$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/qt_resp.json" --anchor-tag "quota" --variant "seq:${i}" > "$TMP_DIR/q_s${i}.json"
  assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/q_s${i}.json" "${URL2}/sync.php?lock")" '"status":"ok"' "Committed quota slot $i (4/5 = 80%)"
done
assert_contains "$(curl -sf "${URL2}/sync.php?info")" '"inode_warning":true' "GET ?info flags inode_warning=true at 80% budget"

"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/qt_resp.json" --anchor-tag "quota" --variant "seq:4" > "$TMP_DIR/q_s4.json"
assert_contains "$(curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/q_s4.json" "${URL2}/sync.php?lock")" '"status":"ok"' "Committed 5th slot (100% budget)"

ANCHOR_Q2="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --anchor-tag "quota-full" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL2" "$ADMIN2_SK" "$ADMIN2_PK" "$ANCHOR_Q2" "$QTR" "$TMP_DIR/qt_full.json")" "507" "New POST ?lock_ticket rejected with 507 at 100% inode budget"

# Friend deletes own account -> active locks MUST survive!
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-member --sk "$FRIEND2_SK" --method DELETE_ACCOUNT --ts "$ts" --nonce "$nonce")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "X-Drop-Pubkey: $FRIEND2_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" "${URL2}/sync.php?account")" "200" "DELETE ?account succeeds for friend2"

Q_REL0="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP2" --admin-pub "$ADMIN2_PK" --admin-sk "$ADMIN2_SK" --quarter "$QTR" --anchor-tag "quota" --variant read_path_seq:0)"
assert_eq "$(curl -sf "${DATA2}/${Q_REL0}" | wc -c | tr -d ' ')" "701" "Active 701B lock survives DELETE ?account & full inode budget"

PURGE_AT="$(php -r "require '${DOC2}/lock_handler.php'; echo lock_purge_after_secs(${QTR});")"
GC_BEFORE="$(php "${DOC2}/lock_handler.php" --gc --config="${DOC2}/config.php" --now="$((PURGE_AT - 1))")"
assert_contains "$GC_BEFORE" "purged_buckets=0 purged_inodes=0" "GC 1s before retention deadline keeps bucket intact"
assert_eq "$(curl -sf "${DATA2}/${Q_REL0}" | wc -c | tr -d ' ')" "701" "Lock remains readable 1s before retention expiry"

GC_AFTER="$(php "${DOC2}/lock_handler.php" --gc --config="${DOC2}/config.php" --now="${PURGE_AT}")"
assert_contains "$GC_AFTER" "purged_buckets=1 purged_inodes=5" "GC at Quartalsende + 30d purges expired bucket & 5 inodes"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${DATA2}/${Q_REL0}")" "404" "Expired lock returns 404 after retention GC"
assert_contains "$(curl -sf "${URL2}/sync.php?info")" '"used_inodes":0' "GET ?info reports used_inodes=0 after GC"

stop_php_server

echo "--- Test 5 (SYNC-S07-01/02): Atomic partial-batch abort, exact nonce expiry & 409 freeze code ---"
read -r ADMIN3_SK ADMIN3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
PORT3="$(pick_free_port)"
DOC3="$TMP_DIR/doc3"
start_php_server "$DOC3" "$ADMIN3_PK" 50000 4 "$PORT3" "$TMP_DIR/php3.log"
URL3="http://127.0.0.1:${PORT3}"
DATA3="${URL3}/humoco_sync_data"
LP3="$(curl -sf "${URL3}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

ANCHOR_C1="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --anchor-tag "s07-c1" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL3" "$ADMIN3_SK" "$ADMIN3_PK" "$ANCHOR_C1" "$QTR" "$TMP_DIR/c1_ticket.json")" "200" "Issued ticket for S07-C1"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/c1_ticket.json" --anchor-tag "s07-c1" --variant init > "$TMP_DIR/c1_init.json"

# Craft [entry0, entry1, entry2] where entry2 claims the exact same (entry0.slot, branch 0) -> 409 output_branch_already_claimed
php -r '
  $req = json_decode(file_get_contents($argv[1]), true);
  $a32 = hex2bin($req["anchor_id"]);
  $e0 = hex2bin($req["entries"][0]);
  $slot0 = substr($e0, 5, 32);
  $recv1SkSeed = str_repeat(chr(93), 32);
  $recv1Kp = sodium_crypto_sign_seed_keypair($recv1SkSeed);
  $recv1Sk = sodium_crypto_sign_secretkey($recv1Kp);
  $recv1Pub = sodium_crypto_sign_publickey($recv1Kp);
  $slot2 = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . str_repeat(chr(0x33), 32), true);
  $child2 = str_repeat(chr(0x33), 32);
  $recv2Hash = str_repeat(chr(0x78), 32);
  $dig = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot2 . $slot0 . "\x00" . pack("V", 1) . $child2 . $recv1Pub . $recv2Hash . "\x00" . str_repeat("\0", 32), true);
  $csig = sodium_crypto_sign_detached($dig, $recv1Sk);
  $nonce = 0;
  for (;; $nonce++) {
    $h = hash("sha256", "HUMOCO_LOCK_POW_V1" . $slot2 . $child2 . pack("V", 1) . pack("P", $nonce), true);
    if (ord($h[0]) === 0) break;
  }
  $wire2 = "HMLK\x01" . $slot2 . $slot0 . "\x00" . pack("V", 1) . $child2 . $recv1Pub . $recv2Hash . "\x00" . str_repeat("\0", 32) . $csig . "\x00" . str_repeat("\0", 64) . str_repeat("\x67", 361) . pack("P", $nonce);
  $req["entries"][] = bin2hex($wire2);
  file_put_contents($argv[2], json_encode($req, JSON_UNESCAPED_SLASHES));
' "$TMP_DIR/c1_init.json" "$TMP_DIR/c1_abort_claim.json"

ABT_CODE="$(curl -s -o "$TMP_DIR/c1_abort_resp.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/c1_abort_claim.json" "${URL3}/sync.php?lock")"
assert_eq "$ABT_CODE" "409" "SYNC-S07-01: duplicate branch claim in batch returns 409"
assert_contains "$(cat "$TMP_DIR/c1_abort_resp.json")" '"output_branch_already_claimed"' "SYNC-S07-01: 409 error is output_branch_already_claimed"
C1_REL0="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --anchor-tag "s07-c1" --variant read_path)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${DATA3}/${C1_REL0}")" "404" "SYNC-S07-01: aborted prefix entry0 MUST NOT remain readable on disk (404)"
assert_contains "$(curl -sf "${URL3}/sync.php?info")" '"used_inodes":0' "SYNC-S07-01: used_inodes stays 0 after aborted batch"

# Exact-second nonce expiry check (SYNC-S07-02)
NONCE_BOUNDARY="$(php -r '
  require $argv[1];
  $p = lock_paths($argv[2]);
  $ok1 = lock_consume_nonce($p, "req:exact120", 120, 1795000000);
  $okEq = lock_consume_nonce($p, "req:exact120", 120, 1795000120);
  $okAfter = lock_consume_nonce($p, "req:exact120", 120, 1795000121);
  echo ($ok1 ? "1" : "0") . ":" . ($okEq ? "1" : "0") . ":" . ($okAfter ? "1" : "0");
' "${DOC3}/lock_handler.php" "${DOC3}/humoco_sync_data")"
assert_eq "$NONCE_BOUNDARY" "1:0:1" "SYNC-S07-02: lock_consume_nonce rejects replay at exact exp == now"

# Self-frozen bucket ticket returns canonical bucket_self_frozen (SYNC-S07-02)
ANCHOR_SF="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --anchor-tag "s07-sf" --variant anchor_id)"
assert_eq "$(issue_ticket "$URL3" "$ADMIN3_SK" "$ADMIN3_PK" "$ANCHOR_SF" "$QTR" "$TMP_DIR/sf_ticket.json")" "200" "Issued ticket for S07-SF"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/sf_ticket.json" --anchor-tag "s07-sf" --variant seq:0 > "$TMP_DIR/sf_b0.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sf_b0.json" "${URL3}/sync.php?lock" > "$TMP_DIR/sf_rec0.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/sf_ticket.json" --anchor-tag "s07-sf" --variant seq:1 > "$TMP_DIR/sf_b1.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sf_b1.json" "${URL3}/sync.php?lock" > "$TMP_DIR/sf_rec1.json"
# Force bucket tombstone rollback check by deleting bucket metadata & presenting rec1
rm -rf "${DOC3}/humoco_sync_data/.locks_meta/buckets/"*.json
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$LP3" --admin-pub "$ADMIN3_PK" --admin-sk "$ADMIN3_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/sf_ticket.json" --receipt-json "$TMP_DIR/sf_rec1.json" --anchor-tag "s07-sf" --variant seq:2 > "$TMP_DIR/sf_rb.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sf_rb.json" "${URL3}/sync.php?lock")" "409" "Triggered self_frozen on s07-sf"
assert_eq "$(issue_ticket "$URL3" "$ADMIN3_SK" "$ADMIN3_PK" "$ANCHOR_SF" "$QTR" "$TMP_DIR/sf_ticket_after.json")" "409" "POST ?lock_ticket on self_frozen returns 409"
assert_contains "$(cat "$TMP_DIR/sf_ticket_after.json")" '"error":"bucket_self_frozen"' "SYNC-S07-02: POST ?lock_ticket reports canonical bucket_self_frozen"

stop_php_server

echo "--- Test 6 (SYNC-S07-03/04): Sticky SelfFrozen & Monotonic Rotation Guards ---"
read -r R1_ADMIN_SK R1_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r R2_ADMIN_SK R2_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r R3_ADMIN_SK R3_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
R1_PORT="$(pick_free_port)"
R1_DOC="$TMP_DIR/rot_s1"
start_php_server "$R1_DOC" "$R1_ADMIN_PK" 50000 2 "$R1_PORT" "$TMP_DIR/r1.log"
R1_PID="$PHP_PID"
PHP_PID=""
R1_URL="http://127.0.0.1:${R1_PORT}"
R1_LP="$(curl -sf "${R1_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

R2_PORT=$((R1_PORT + 1))
while (echo >/dev/tcp/127.0.0.1/"$R2_PORT") 2>/dev/null; do R2_PORT=$((R2_PORT + 1)); done
R2_DOC="$TMP_DIR/rot_s2"
start_php_server "$R2_DOC" "$R2_ADMIN_PK" 50000 2 "$R2_PORT" "$TMP_DIR/r2.log" 0
R2_PID="$PHP_PID"
PHP_PID=""
R2_URL="http://127.0.0.1:${R2_PORT}"
R2_LP="$(curl -sf "${R2_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

R3_PORT=$((R2_PORT + 1))
while (echo >/dev/tcp/127.0.0.1/"$R3_PORT") 2>/dev/null; do R3_PORT=$((R3_PORT + 1)); done
R3_DOC="$TMP_DIR/rot_s3"
start_php_server "$R3_DOC" "$R3_ADMIN_PK" 50000 2 "$R3_PORT" "$TMP_DIR/r3.log" 0
R3_PID="$PHP_PID"
PHP_PID=""
R3_URL="http://127.0.0.1:${R3_PORT}"
R3_LP="$(curl -sf "${R3_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

# Clean up extra PHP servers on exit too
cleanup_with_rot() {
  for xp in "${R1_PID:-}" "${R2_PID:-}" "${R3_PID:-}"; do
    if [[ -n "$xp" ]] && kill -0 "$xp" 2>/dev/null; then
      kill "$xp" 2>/dev/null || true
      wait "$xp" 2>/dev/null || true
    fi
  done
  cleanup
}
trap cleanup_with_rot EXIT

# 6a) SelfFrozen must persist across propose -> veto (with guarantor 72h timelock)
"$SERVER_BIN" sign-test rotation make-manifest \
  --s1-lock-pub "$R1_LP" --s1-admin-pub "$R1_ADMIN_PK" --s1-admin-sk "$R1_ADMIN_SK" --s1-url "$R1_URL" \
  --s2-lock-pub "$R2_LP" --s2-admin-pub "$R2_ADMIN_PK" --s2-admin-sk "$R2_ADMIN_SK" --s2-url "$R2_URL" \
  --quarter "$QTR" --anchor-tag "sf-veto" > "$TMP_DIR/sfv_m.json"
SFV_ANCHOR="$(sed -n 's/.*"anchor_id":"\([0-9a-f]\{64\}\)".*/\1/p' "$TMP_DIR/sfv_m.json")"
SFV_ROOT="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$R1_LP" --admin-pub "$R1_ADMIN_PK" --quarter "$QTR" --manifest-json "$TMP_DIR/sfv_m.json" --variant root_slot_seq:0)"
issue_ticket "$R1_URL" "$R1_ADMIN_SK" "$R1_ADMIN_PK" "$SFV_ANCHOR" "$QTR" "$TMP_DIR/sfv_t.json" "$SFV_ROOT" >/dev/null
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$R1_LP" --admin-pub "$R1_ADMIN_PK" --quarter "$QTR" --manifest-json "$TMP_DIR/sfv_m.json" --ticket-json "$TMP_DIR/sfv_t.json" --anchor-tag "sf-veto" --variant seq:0 > "$TMP_DIR/sfv_b0.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sfv_b0.json" "${R1_URL}/sync.php?lock" > "$TMP_DIR/sfv_r0.json"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$R1_LP" --admin-pub "$R1_ADMIN_PK" --quarter "$QTR" --manifest-json "$TMP_DIR/sfv_m.json" --ticket-json "$TMP_DIR/sfv_t.json" --anchor-tag "sf-veto" --variant child_of_seq:0 > "$TMP_DIR/sfv_b1.json"
curl -sf -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sfv_b1.json" "${R1_URL}/sync.php?lock" > "$TMP_DIR/sfv_r1.json"
# Roll back R1 bucket to write_seq=1 by removing sfv_b1 metadata & presenting sfv_r1
php -r '
  $d = $argv[1]; $a = $argv[2]; $lp = hex2bin($argv[3]);
  $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($a) . $lp);
  $bf = "$d/humoco_sync_data/.locks_meta/buckets/$bHex.json";
  $b = json_decode(file_get_contents($bf), true);
  $b["write_seq"] = 0;
  file_put_contents($bf, json_encode($b));
' "$R1_DOC" "$SFV_ANCHOR" "$R1_LP"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$R1_LP" --admin-pub "$R1_ADMIN_PK" --quarter "$QTR" --manifest-json "$TMP_DIR/sfv_m.json" --ticket-json "$TMP_DIR/sfv_t.json" --receipt-json "$TMP_DIR/sfv_r1.json" --anchor-tag "sf-veto" --variant seq:2 > "$TMP_DIR/sfv_rb.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sfv_rb.json" "${R1_URL}/sync.php?lock")" "409" "6a: R1 enters self_frozen"

"$SERVER_BIN" sign-test rotation make-propose --manifest-json "$TMP_DIR/sfv_m.json" --ts "$(date +%s)" > "$TMP_DIR/sfv_prop.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sfv_prop.json" "${R1_URL}/sync.php?lock_freeze")" "200" "6a: propose accepted on self_frozen bucket"
"$SERVER_BIN" sign-test rotation make-veto --manifest-json "$TMP_DIR/sfv_m.json" --propose-json "$TMP_DIR/sfv_prop.json" --ts "$(date +%s)" > "$TMP_DIR/sfv_veto.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sfv_veto.json" "${R1_URL}/sync.php?lock_freeze")" "200" "6a: veto accepted"
SFV_AFTER_CODE="$(curl -s -o "$TMP_DIR/sfv_after.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/sfv_b0.json" "${R1_URL}/sync.php?lock")"
assert_eq "$SFV_AFTER_CODE" "409" "SYNC-S07-03: SelfFrozen persists after propose -> veto (409)"
assert_contains "$(cat "$TMP_DIR/sfv_after.json")" '"bucket_self_frozen"' "SYNC-S07-03: freeze error remains bucket_self_frozen after veto"

# 6b) Pure growth (0s timelock, no guarantors) + Sticky SelfFrozen on remaining member R1 across finalize, plus monotonic guards (SYNC-S07-04)
php -r '
  $r1Url = $argv[1]; $r1Ap = $argv[2]; $r1Lp = $argv[3];
  $r2Url = $argv[4]; $r2Ap = $argv[5]; $r2Lp = $argv[6];
  $r3Url = $argv[7]; $r3Ap = $argv[8]; $r3Lp = $argv[9];
  $q = (int)$argv[10]; $outDir = $argv[11];
  $r1Ask = $argv[12]; $r2Ask = $argv[13]; $r3Ask = $argv[14];
  $cSeed = hash("sha256", "S07_C2_CREATOR", true);
  $cKp = sodium_crypto_sign_seed_keypair($cSeed);
  $cSk = sodium_crypto_sign_secretkey($cKp);
  $cPk = bin2hex(sodium_crypto_sign_publickey($cKp));
  $encSrv = fn($s) => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
  $signSrv = static function (string $u, string $ask, string $ap, string $lp): array {
    $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($ap)));
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $ap, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => "creator"];
  };
  $s1 = $signSrv($r1Url, $r1Ask, $r1Ap, $r1Lp);
  $s2 = $signSrv($r2Url, $r2Ask, $r2Ap, $r2Lp);
  $s3 = $signSrv($r3Url, $r3Ask, $r3Ap, $r3Lp);
  $mkRev1 = function($srvs, $tsMs) use ($cPk, $q, $encSrv) {
    $m = ["revision" => 1, "threshold" => count($srvs) === 1 ? 1 : 2, "servers" => $srvs, "successors" => [], "authority" => ["creator_mig_pub" => $cPk, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $tsMs, "retain_until_quarter" => $q];
    $sBin = ""; foreach ($srvs as $s) $sBin .= $encSrv($s);
    $aid = hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\0" . pack("P", 1) . chr($m["threshold"]) . chr(count($srvs)) . $sBin . pack("v", 0) . hex2bin($cPk) . chr(0) . pack("P", $tsMs) . pack("v", $q), true);
    return [bin2hex($aid), $m];
  };
  $mkProp = function($aHex, $from, $to, $thr, $srvs, $ts) use ($cSk, $encSrv) {
    $sBin = ""; foreach ($srvs as $s) $sBin .= $encSrv($s);
    $dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aHex) . pack("P", $from) . pack("P", $to) . chr($thr) . chr(count($srvs)) . $sBin . pack("v", 0) . pack("v", $GLOBALS["q"]) . pack("P", $ts) . "\x00", true);
    return ["anchor_id" => $aHex, "from_rev" => $from, "to_rev" => $to, "new_threshold" => $thr, "new_servers" => $srvs, "new_successors" => [], "retain_until_quarter" => $GLOBALS["q"], "proposed_at" => $ts, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($dig, $cSk)), "cosigner_cosigs" => []];
  };
  $GLOBALS["q"] = $q;
  $now = time();
  [$aSfHex, $mSf1] = $mkRev1([$s1], 1794916800000);
  $propSf = $mkProp($aSfHex, 1, 2, 2, [$s1, $s2], $now);
  [$aRotHex, $mRot1] = $mkRev1([$s1], 1794916900000);
  $propRot12 = $mkProp($aRotHex, 1, 2, 2, [$s1, $s2], $now);
  // Make Rev2->Rev3 pure growth ([s1,s2] -> [s1,s2,s3]) so R1 has 0s timelock too, AND also check Rev3->Rev4 replacement on timelock=0 servers R2/R3!
  $propRot23 = $mkProp($aRotHex, 2, 3, 2, [$s1, $s2, $s3], $now);
  $propRot34 = $mkProp($aRotHex, 3, 4, 2, [$s2, $s3], $now);
  [$aUnrelHex, $mUnrel] = $mkRev1([$s3], 1794917000000);
  $propUnrel = $mkProp($aUnrelHex, 1, 2, 2, [$s3, $s2], $now);
  // Write a signed root entry helper data
  $genKp = sodium_crypto_sign_seed_keypair(str_repeat(chr(71), 32));
  $genSk = sodium_crypto_sign_secretkey($genKp); $genPk = sodium_crypto_sign_publickey($genKp);
  $mkRootEntry = function($aHex) use ($cSk, $genSk, $genPk) {
    $a32 = hex2bin($aHex);
    $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . str_repeat(chr(0x51), 32), true);
    $cl = str_repeat(chr(0x52), 32); $rh = hash("sha3-256", str_repeat(chr(0x53), 32), true);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . str_repeat("\0", 32) . "\x00" . pack("V", 0) . $cl . $genPk . $rh . "\x00" . str_repeat("\0", 32), true);
    $csig = sodium_crypto_sign_detached($cd, $genSk);
    $rmd = hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . $genPk, true);
    $rsig = sodium_crypto_sign_detached($rmd, $cSk);
    for ($n = 0;; $n++) { $h = hash("sha256", "HUMOCO_LOCK_POW_V1" . $slot . $cl . pack("V", 0) . pack("P", $n), true); if (ord($h[0]) === 0) break; }
    return bin2hex("HMLK\x01" . $slot . str_repeat("\0", 32) . "\x00" . pack("V", 0) . $cl . $genPk . $rh . "\x00" . str_repeat("\0", 32) . $csig . "\x01" . $rsig . str_repeat("\x44", 361) . pack("P", $n));
  };
  file_put_contents("$outDir/s07_rot_plan.json", json_encode([
    "sf_anchor" => $aSfHex, "sf_m1" => $mSf1, "sf_prop" => $propSf, "sf_entry" => $mkRootEntry($aSfHex),
    "rot_anchor" => $aRotHex, "rot_m1" => $mRot1, "rot_prop12" => $propRot12, "rot_prop23" => $propRot23, "rot_prop34" => $propRot34, "rot_entry" => $mkRootEntry($aRotHex),
    "unrel_anchor" => $aUnrelHex, "unrel_m1" => $mUnrel, "unrel_prop" => $propUnrel,
  ]));
' "$R1_URL" "$R1_ADMIN_PK" "$R1_LP" "$R2_URL" "$R2_ADMIN_PK" "$R2_LP" "$R3_URL" "$R3_ADMIN_PK" "$R3_LP" "$QTR" "$TMP_DIR" "$R1_ADMIN_SK" "$R2_ADMIN_SK" "$R3_ADMIN_SK"

# Run full 6b rotation + rollback + replay sequence via PHP orchestration + curl HTTP assertions
S07_6B_OUT="$(php -r '
  $plan = json_decode(file_get_contents($argv[1]), true);
  $r1 = $argv[2]; $r2 = $argv[3]; $r3 = $argv[4];
  $r1Doc = $argv[5]; $r1Sk = $argv[6]; $r1Pk = $argv[7]; $r1Lp = $argv[8];
  $r2Sk = $argv[9]; $r2Pk = $argv[10]; $r3Sk = $argv[11]; $r3Pk = $argv[12];
  $post = function($url, $body, $hdrs = []) {
    $ch = curl_init($url);
    $h = array_merge(["Content-Type: application/json"], $hdrs);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => $h, CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?? $resp];
  };
  $issueT = function($url, $skHex, $pkHex, $aHex, $q) use ($post) {
    $body = json_encode(["anchor_id" => $aHex, "retain_until_quarter" => $q, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $msg = "HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $body);
    $sig = bin2hex(sodium_crypto_sign_detached($msg, hex2bin($skHex) . hex2bin($pkHex)));
    [$c, $j] = $post("$url/sync.php?lock_ticket", $body, ["X-Drop-Pubkey: $pkHex", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $sig"]);
    if ($c !== 200) throw new RuntimeException("ticket failed $c");
    return $j["ticket"];
  };
  $doBatch = function($url, $aHex, $lpHex, $entryHex, $m, $t, $kr = null) use ($post) {
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aHex) . hex2bin($lpHex));
    return $post("$url/sync.php?lock", json_encode(["anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$entryHex], "manifest" => $m, "genesis_ticket" => $t, "known_head_receipt" => $kr]));
  };
  // 1) SelfFrozen across pure-growth finalize where R1 remains in new_servers
  $tSf = $issueT($r1, $r1Sk, $r1Pk, $plan["sf_anchor"], $plan["sf_m1"]["retain_until_quarter"]);
  [$c, $bRes] = $doBatch($r1, $plan["sf_anchor"], $r1Lp, $plan["sf_entry"], $plan["sf_m1"], $tSf);
  if ($c !== 200) throw new RuntimeException("sf init batch failed");
  $rec = $bRes["receipts"][0];
  $bHexSf = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($plan["sf_anchor"]) . hex2bin($r1Lp));
  unlink("$r1Doc/humoco_sync_data/.locks_meta/buckets/$bHexSf.json");
  [$cRb, ] = $doBatch($r1, $plan["sf_anchor"], $r1Lp, $plan["sf_entry"], $plan["sf_m1"], $tSf, $rec);
  if ($cRb !== 409) throw new RuntimeException("sf trigger failed: $cRb");
  [$cPr, $prRes] = $post("$r1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $plan["sf_prop"], "current_manifest" => $plan["sf_m1"]]));
  if ($cPr !== 200) throw new RuntimeException("sf propose failed: $cPr");
  $impReq = json_encode(["anchor_id" => $plan["sf_anchor"], "active_manifest" => $plan["sf_m1"], "proposal" => $plan["sf_prop"], "snapshots" => [$prRes["snapshot_export"]], "quorum_certificates" => []]);
  [$cI1, $i1] = $post("$r1/sync.php?lock_import", $impReq);
  [$cI2, $i2] = $post("$r2/sync.php?lock_import", $impReq);
  if ($cI1 !== 200 || $cI2 !== 200) throw new RuntimeException("sf import failed $cI1/$cI2");
  $scReq = json_encode(["action" => "sign_commit", "anchor_id" => $plan["sf_anchor"], "proposal" => $plan["sf_prop"], "imported_state_hash" => $i1["import_ack"]["imported_state_hash"], "import_acks" => [$i1["import_ack"], $i2["import_ack"]]]);
  [$cSc, $sc] = $post("$r1/sync.php?lock_commit", $scReq);
  if ($cSc !== 200) throw new RuntimeException("sf sign_commit failed $cSc");
  $sfM2 = ["revision" => 2, "threshold" => 2, "servers" => $plan["sf_prop"]["new_servers"], "successors" => [], "authority" => $plan["sf_m1"]["authority"], "migration_chain" => [["anchor_id" => $plan["sf_anchor"], "genesis_manifest" => $plan["sf_m1"], "proposal" => $plan["sf_prop"], "imported_state_hash" => $i1["import_ack"]["imported_state_hash"], "import_acks" => [$i1["import_ack"], $i2["import_ack"]], "commit_sigs" => [$sc["committee_signature"]]]], "issued_at_ms" => $plan["sf_prop"]["proposed_at"] * 1000, "retain_until_quarter" => $plan["sf_m1"]["retain_until_quarter"]];
  [$cFin, $finRes] = $post("$r1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $plan["sf_anchor"], "new_manifest" => $sfM2, "import_snapshots" => [$prRes["snapshot_export"]], "import_quorum_certificates" => []]));
  [$cAfterFin, $afterFin] = $doBatch($r1, $plan["sf_anchor"], $r1Lp, $plan["sf_entry"], $sfM2, $tSf);

  // 2) Full Rev1->Rev2->Rev3 rotation on rot_anchor to test SYNC-S07-04 guards
  $tR = $issueT($r1, $r1Sk, $r1Pk, $plan["rot_anchor"], $plan["rot_m1"]["retain_until_quarter"]);
  [$c, ] = $doBatch($r1, $plan["rot_anchor"], $r1Lp, $plan["rot_entry"], $plan["rot_m1"], $tR);
  if ($c !== 200) throw new RuntimeException("rot init failed");
  [, $pr12] = $post("$r1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $plan["rot_prop12"], "current_manifest" => $plan["rot_m1"]]));
  $imp12Req = json_encode(["anchor_id" => $plan["rot_anchor"], "active_manifest" => $plan["rot_m1"], "proposal" => $plan["rot_prop12"], "snapshots" => [$pr12["snapshot_export"]], "quorum_certificates" => []]);
  [$c12a, $r1Imp12] = $post("$r1/sync.php?lock_import", $imp12Req);
  [$c12b, $r2Imp12] = $post("$r2/sync.php?lock_import", $imp12Req);
  if ($c12a !== 200 || $c12b !== 200) throw new RuntimeException("rot12 import failed");
  [, $sc12] = $post("$r1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $plan["rot_anchor"], "proposal" => $plan["rot_prop12"], "imported_state_hash" => $r1Imp12["import_ack"]["imported_state_hash"], "import_acks" => [$r1Imp12["import_ack"], $r2Imp12["import_ack"]]]));
  $rotM2 = ["revision" => 2, "threshold" => 2, "servers" => $plan["rot_prop12"]["new_servers"], "successors" => [], "authority" => $plan["rot_m1"]["authority"], "migration_chain" => [["anchor_id" => $plan["rot_anchor"], "genesis_manifest" => $plan["rot_m1"], "proposal" => $plan["rot_prop12"], "imported_state_hash" => $r1Imp12["import_ack"]["imported_state_hash"], "import_acks" => [$r1Imp12["import_ack"], $r2Imp12["import_ack"]], "commit_sigs" => [$sc12["committee_signature"]]]], "issued_at_ms" => $plan["rot_prop12"]["proposed_at"] * 1000, "retain_until_quarter" => $plan["rot_m1"]["retain_until_quarter"]];
  $fin12Body = json_encode(["action" => "finalize", "anchor_id" => $plan["rot_anchor"], "new_manifest" => $rotM2, "import_snapshots" => [$pr12["snapshot_export"]], "import_quorum_certificates" => []]);
  [$cFin12a, $vFin12a] = $post("$r1/sync.php?lock_commit", $fin12Body);
  [$cFin12b, $vFin12b] = $post("$r2/sync.php?lock_commit", $fin12Body);
  if ($cFin12a !== 200 || $cFin12b !== 200) throw new RuntimeException("fin12 failed $cFin12a/$cFin12b: " . json_encode([$vFin12a, $vFin12b]));

  // Tests on Rev 2 active servers R1+R2:
  [$cIdemFin, ] = $post("$r2/sync.php?lock_commit", $fin12Body); // idempotent finalize retry
  [$cStaleProp, ] = $post("$r1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $plan["rot_prop12"]])); // stale rev1 propose on active rev2 R1
  [$cStaleImp, ] = $post("$r2/sync.php?lock_import", $imp12Req); // stale rev1->2 import replay on active rev2 R2
  // Test valid unrelated Rev 2 manifest finalize on R1 (unrel_anchor only includes R3, R2)
  [, $prUnrel] = $post("$r3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $plan["unrel_prop"], "current_manifest" => $plan["unrel_m1"]]));
  $unrelImpReq = json_encode(["anchor_id" => $plan["unrel_anchor"], "active_manifest" => $plan["unrel_m1"], "proposal" => $plan["unrel_prop"], "snapshots" => [$prUnrel["snapshot_export"]], "quorum_certificates" => []]);
  [$cU1, $uImp3] = $post("$r3/sync.php?lock_import", $unrelImpReq);
  [$cU2, $uImp2] = $post("$r2/sync.php?lock_import", $unrelImpReq);
  if ($cU1 !== 200 || $cU2 !== 200) throw new RuntimeException("unrel import failed $cU1/$cU2");
  [$cUSc, $uSc] = $post("$r3/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $plan["unrel_anchor"], "proposal" => $plan["unrel_prop"], "imported_state_hash" => $uImp3["import_ack"]["imported_state_hash"], "import_acks" => [$uImp3["import_ack"], $uImp2["import_ack"]]]));
  if ($cUSc !== 200) throw new RuntimeException("unrel sc failed $cUSc");
  $unrelM2 = ["revision" => 2, "threshold" => 2, "servers" => $plan["unrel_prop"]["new_servers"], "successors" => [], "authority" => $plan["unrel_m1"]["authority"], "migration_chain" => [["anchor_id" => $plan["unrel_anchor"], "genesis_manifest" => $plan["unrel_m1"], "proposal" => $plan["unrel_prop"], "imported_state_hash" => $uImp3["import_ack"]["imported_state_hash"], "import_acks" => [$uImp3["import_ack"], $uImp2["import_ack"]], "commit_sigs" => [$uSc["committee_signature"]]]], "issued_at_ms" => $plan["unrel_prop"]["proposed_at"] * 1000, "retain_until_quarter" => $plan["unrel_m1"]["retain_until_quarter"]];
  [$cUnrelFin, ] = $post("$r1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $plan["unrel_anchor"], "new_manifest" => $unrelM2]));

  // Rotate rot_anchor Rev 2 -> Rev 3 ([R1, R2] -> [R1, R2, R3], pure growth -> 0s timelock even on R1!)
  [$cP23_1, $pr123_1] = $post("$r1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $plan["rot_prop23"]]));
  [$cP23_2, $pr123_2] = $post("$r2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $plan["rot_prop23"]]));
  if ($cP23_1 !== 200 || $cP23_2 !== 200) throw new RuntimeException("rot23 propose failed $cP23_1/$cP23_2: " . json_encode([$pr123_1, $pr123_2]));
  $imp23Req = json_encode(["anchor_id" => $plan["rot_anchor"], "active_manifest" => $rotM2, "proposal" => $plan["rot_prop23"], "snapshots" => [$pr123_1["snapshot_export"], $pr123_2["snapshot_export"]], "quorum_certificates" => []]);
  [$c23a, $r1Imp23] = $post("$r1/sync.php?lock_import", $imp23Req);
  [$c23b, $r2Imp23] = $post("$r2/sync.php?lock_import", $imp23Req);
  [$c23c, $r3Imp23] = $post("$r3/sync.php?lock_import", $imp23Req);
  if ($c23a !== 200 || $c23b !== 200 || $c23c !== 200) throw new RuntimeException("rot23 import failed $c23a/$c23b/$c23c");
  [, $sc23_1] = $post("$r1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $plan["rot_anchor"], "proposal" => $plan["rot_prop23"], "imported_state_hash" => $r2Imp23["import_ack"]["imported_state_hash"], "import_acks" => [$r1Imp23["import_ack"], $r2Imp23["import_ack"], $r3Imp23["import_ack"]]]));
  [, $sc23_2] = $post("$r2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $plan["rot_anchor"], "proposal" => $plan["rot_prop23"], "imported_state_hash" => $r2Imp23["import_ack"]["imported_state_hash"], "import_acks" => [$r1Imp23["import_ack"], $r2Imp23["import_ack"], $r3Imp23["import_ack"]]]));
  $rotM3 = ["revision" => 3, "threshold" => 2, "servers" => $plan["rot_prop23"]["new_servers"], "successors" => [], "authority" => $plan["rot_m1"]["authority"], "migration_chain" => array_merge($rotM2["migration_chain"], [["anchor_id" => $plan["rot_anchor"], "genesis_manifest" => null, "proposal" => $plan["rot_prop23"], "imported_state_hash" => $r2Imp23["import_ack"]["imported_state_hash"], "import_acks" => [$r1Imp23["import_ack"], $r2Imp23["import_ack"], $r3Imp23["import_ack"]], "commit_sigs" => [$sc23_1["committee_signature"], $sc23_2["committee_signature"]]]]), "issued_at_ms" => $plan["rot_prop23"]["proposed_at"] * 1000, "retain_until_quarter" => $plan["rot_m1"]["retain_until_quarter"]];
  $fin23Body = json_encode(["action" => "finalize", "anchor_id" => $plan["rot_anchor"], "new_manifest" => $rotM3, "import_snapshots" => [$pr123_1["snapshot_export"], $pr123_2["snapshot_export"]], "import_quorum_certificates" => []]);
  $post("$r1/sync.php?lock_commit", $fin23Body);
  $post("$r2/sync.php?lock_commit", $fin23Body);
  $post("$r3/sync.php?lock_commit", $fin23Body);
  // Test downgrade rev 3 -> rev 2 on R1!
  [$cDowngrade, ] = $post("$r1/sync.php?lock_commit", $fin12Body);
  // Test veto with stale from_rev=1 on rev3 R1!
  $fakeVeto = ["anchor_id" => $plan["rot_anchor"], "from_rev" => 1, "proposal_hash" => str_repeat("aa", 32), "vetoer_pub" => $plan["rot_m1"]["authority"]["creator_mig_pub"], "vetoed_at" => time(), "sig" => str_repeat("00", 64)];
  [$cStaleVeto, ] = $post("$r1/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => $fakeVeto]));
  echo json_encode([
    "sf_fin_code" => $cFin,
    "sf_after_fin_code" => $cAfterFin,
    "sf_after_fin_err" => $afterFin["error"] ?? "",
    "idem_fin_code" => $cIdemFin,
    "stale_prop_code" => $cStaleProp,
    "stale_imp_code" => $cStaleImp,
    "unrel_fin_code" => $cUnrelFin,
    "downgrade_code" => $cDowngrade,
    "stale_veto_code" => $cStaleVeto,
  ]);
' "$TMP_DIR/s07_rot_plan.json" "$R1_URL" "$R2_URL" "$R3_URL" "$R1_DOC" "$R1_ADMIN_SK" "$R1_ADMIN_PK" "$R1_LP" "$R2_ADMIN_SK" "$R2_ADMIN_PK" "$R3_ADMIN_SK" "$R3_ADMIN_PK")"
assert_contains "$S07_6B_OUT" '"sf_fin_code":200' "SYNC-S07-03: pure-growth finalize on self_frozen R1 succeeds"
assert_contains "$S07_6B_OUT" '"sf_after_fin_code":409' "SYNC-S07-03: R1 stays frozen after propose -> finalize"
assert_contains "$S07_6B_OUT" '"sf_after_fin_err":"bucket_self_frozen"' "SYNC-S07-03: R1 remains bucket_self_frozen after finalize"
assert_contains "$S07_6B_OUT" '"idem_fin_code":200' "SYNC-S07-04: idempotent finalize retry on inNew server returns 200"
assert_contains "$S07_6B_OUT" '"stale_prop_code":409' "SYNC-S07-04: stale rev1 propose on active rev2 server returns 409"
assert_contains "$S07_6B_OUT" '"stale_imp_code":409' "SYNC-S07-04: stale rev1->2 import replay on rev2 server returns 409"
assert_contains "$S07_6B_OUT" '"unrel_fin_code":400' "SYNC-S07-04: unrelated manifest finalize returns 400"
assert_contains "$S07_6B_OUT" '"downgrade_code":409' "SYNC-S07-04: manifest revision downgrade finalize returns 409"
assert_contains "$S07_6B_OUT" '"stale_veto_code":409' "SYNC-S07-04: stale rev1 veto on rev3 server returns 409"

echo "--- Test 7 (SYNC-S07-05): Static If-None-Match, __anchor method/type & CLI router hardening ---"
ROT_ANCHOR_HEX="$(php -r 'echo json_decode(file_get_contents($argv[1]), true)["rot_anchor"];' "$TMP_DIR/s07_rot_plan.json")"
ANCHOR_ETAG="$(curl -sI "${R1_URL}/anchors/${ROT_ANCHOR_HEX}.bin" | tr -d '\r' | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p')"
[[ -n "$ANCHOR_ETAG" ]] || fail "Missing ETag on /anchors/<id>.bin"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: \"0000\", W/${ANCHOR_ETAG}" "${R1_URL}/sync.php?__anchor=${ROT_ANCHOR_HEX}.bin")" "304" "SYNC-S07-05: __anchor honors comma-separated weak W/ ETag list (304)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: *" "${R1_URL}/anchors/${ROT_ANCHOR_HEX}.bin")" "304" "SYNC-S07-05: static anchor honors If-None-Match: * (304)"
ANCHOR_POST_HDRS="$(curl -si -X POST "${R1_URL}/sync.php?__anchor=${ROT_ANCHOR_HEX}.bin" | tr -d '\r' | tr '[:upper:]' '[:lower:]')"
assert_contains "$ANCHOR_POST_HDRS" "405 method not allowed" "SYNC-S07-05: POST ?__anchor returns 405"
assert_contains "$ANCHOR_POST_HDRS" "allow: get, head" "SYNC-S07-05: POST ?__anchor includes Allow: GET, HEAD"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${R1_URL}/sync.php?__anchor[]=bad")" "404" "SYNC-S07-05: array __anchor[] returns 404"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${R1_URL}/sync.php?lock_selftest&extra=1")" "405" "SYNC-S07-05: extra query param on lock route returns 405"

printf 'secret-tmp' > "${R1_DOC}/humoco_sync_data/leak.tmp.1"
printf 'secret-ld' > "${R1_DOC}/humoco_sync_data/foo.lockdir"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${R1_URL}/humoco_sync_data/leak.tmp.1")" "403" "SYNC-S07-05: CLI router blocks *.tmp* artifact (403)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${R1_URL}/humoco_sync_data/foo.lockdir")" "403" "SYNC-S07-05: CLI router blocks *.lockdir artifact (403)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${R1_URL}/humoco_sync_data/%2elock_key.php")" "403" "SYNC-S07-05: CLI router blocks URL-encoded dotfile (403)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' "${R1_URL}/humoco_sync_data/.locks_meta/nonces.json")" "403" "SYNC-S07-05: CLI router blocks .locks_meta internals (403)"

echo "--- Test 8 (SYNC-S07-06): Bounded bodies, TypeError-safe JSON parsing & strict schema parity ---"
dd if=/dev/zero bs=1024 count=20 of="$TMP_DIR/s07_big_16k.bin" 2>/dev/null
dd if=/dev/zero bs=1024 count=260 of="$TMP_DIR/s07_big_256k.bin" 2>/dev/null
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/s07_big_16k.bin" "${R1_URL}/sync.php?lock_ticket")" "413" "SYNC-S07-06: POST ?lock_ticket >16KiB returns 413"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/s07_big_256k.bin" "${R1_URL}/sync.php?lock_freeze")" "413" "SYNC-S07-06: POST ?lock_freeze >256KiB returns 413"

# Scalar JSON and nested non-arrays must return 400 (not 500 TypeError)
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '"hello"' "${R1_URL}/sync.php?lock_freeze")" "400" "SYNC-S07-06: scalar JSON string on ?lock_freeze returns 400"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '"hello"' "${R1_URL}/sync.php?lock_commit")" "400" "SYNC-S07-06: scalar JSON string on ?lock_commit returns 400"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"action":"heartbeat","heartbeat":"bad"}' "${R1_URL}/sync.php?lock_freeze")" "400" "SYNC-S07-06: non-array heartbeat on ?lock_freeze returns 400"
printf '{"anchor_id":"%s","active_manifest":{"revision":1,"threshold":1,"servers":["bad"],"successors":[],"authority":{"creator_mig_pub":"%s","cosigner_mig_pubs":[]},"migration_chain":[],"issued_at_ms":1,"retain_until_quarter":8125},"proposal":{},"snapshots":[],"quorum_certificates":[]}' "$ROT_ANCHOR_HEX" "$R1_ADMIN_PK" > "$TMP_DIR/s07_bad_imp.json"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/s07_bad_imp.json" "${R1_URL}/sync.php?lock_import")" "400" "SYNC-S07-06: non-array server element on ?lock_import returns 400"

# Float timestamp rejected with 400
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "X-Drop-Pubkey: $R1_ADMIN_PK" -H "X-Drop-Timestamp: 1795000000.5" -H "X-Drop-Nonce: $(rand_nonce)" -H "X-Drop-Signature: $(printf '0%.0s' {1..128})" -H 'Content-Type: application/json' -d '{}' "${R1_URL}/sync.php?lock_ticket")" "400" "SYNC-S07-06: float X-Drop-Timestamp on ?lock_ticket returns 400"

# Scalar JSON and uppercase hex on PUT ?lock_delegate rejected with 400
printf '"hello"' > "$TMP_DIR/s07_del_scalar.json"
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-admin --sk "$R1_ADMIN_SK" --action PUT_LOCK_DELEGATE --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/s07_del_scalar.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $R1_ADMIN_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" --data-binary "@$TMP_DIR/s07_del_scalar.json" "${R1_URL}/sync.php?lock_delegate")" "400" "SYNC-S07-06: scalar JSON on PUT ?lock_delegate returns 400"

"$SERVER_BIN" sign-test sign-lock-delegate --sk "$R1_ADMIN_SK" --lock-pub "$R1_LP" --write-url "${R1_URL}/sync.php" --read-url "${R1_URL}/humoco_sync_data" --issued "$(date +%s)" > "$TMP_DIR/s07_del_upper.json"
php -r '$j = json_decode(file_get_contents($argv[1]), true); $j["admin_pub"] = strtoupper($j["admin_pub"]); file_put_contents($argv[1], json_encode($j));' "$TMP_DIR/s07_del_upper.json"
ts="$(date +%s)"; nonce="$(rand_nonce)"
sig="$("$SERVER_BIN" sign-test sign-admin --sk "$R1_ADMIN_SK" --action PUT_LOCK_DELEGATE --ts "$ts" --nonce "$nonce" --body-file "$TMP_DIR/s07_del_upper.json")"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "X-Drop-Pubkey: $R1_ADMIN_PK" -H "X-Drop-Timestamp: $ts" -H "X-Drop-Nonce: $nonce" -H "X-Drop-Signature: $sig" --data-binary "@$TMP_DIR/s07_del_upper.json" "${R1_URL}/sync.php?lock_delegate")" "400" "SYNC-S07-06: uppercase admin_pub on PUT ?lock_delegate returns 400"

# Rev-2 manifest with issued_at_ms=0 must be rejected with 400 on finalize
php -r '
  $m = json_decode(file_get_contents($argv[1]), true);
  $m["issued_at_ms"] = 0;
  file_put_contents($argv[2], json_encode(["action" => "finalize", "anchor_id" => $argv[3], "new_manifest" => $m]));
' "${R1_DOC}/humoco_sync_data/anchors/${ROT_ANCHOR_HEX}.bin" "$TMP_DIR/s07_bad_ts_fin.json" "$ROT_ANCHOR_HEX"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$TMP_DIR/s07_bad_ts_fin.json" "${R1_URL}/sync.php?lock_commit")" "400" "SYNC-S07-06: Rev-2+ finalize with issued_at_ms=0 returns 400"

stop_php_server

echo "--- Test 9 (SYNC-S07-07): Cold pre_freeze rejection, forged cold heartbeat zero-write & max_buckets=1 cap ---"
read -r B9_ADMIN_SK B9_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B9_PORT="$(pick_free_port)"
B9_DOC="$TMP_DIR/b9_doc"
start_php_server "$B9_DOC" "$B9_ADMIN_PK" 50 1 "$B9_PORT" "$TMP_DIR/b9.log"
php -r '
  $c = file_get_contents($argv[1]);
  $c = str_replace("'\''max_inodes'\'' => 50,", "'\''max_inodes'\'' => 50,\n        '\''max_buckets'\'' => 1,", $c);
  file_put_contents($argv[1], $c);
' "$B9_DOC/config.php"
B9_URL="http://127.0.0.1:${B9_PORT}"
B9_LP="$(curl -sf "${B9_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

B9_OUT="$(php -r '
  $url = $argv[1]; $doc = $argv[2]; $adminSkHex = $argv[3]; $adminPkHex = $argv[4]; $lpHex = $argv[5]; $qtr = (int)$argv[6];
  $post = static function (string $u, string $body): array {
    $ch = curl_init($u);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => ["Content-Type: application/json"], CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $migKp1 = sodium_crypto_sign_keypair();
  $migSk1 = sodium_crypto_sign_secretkey($migKp1); $migPk1 = bin2hex(sodium_crypto_sign_publickey($migKp1));
  $t0 = time() - 10;
  $mkMan = static function (int $issuedMs) use ($url, $adminSkHex, $adminPkHex, $lpHex, $migPk1, $qtr): array {
    $wu = "$url/sync.php"; $ru = "$url/humoco_sync_data"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$adminPkHex}\n{$lpHex}\n{$wu}\n{$ru}\n{$ia}", hex2bin($adminSkHex) . hex2bin($adminPkHex)));
    $srv = ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $adminPkHex, "lock_pub" => $lpHex, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => "creator"];
    $m = ["revision" => 1, "threshold" => 1, "servers" => [$srv], "successors" => [], "authority" => ["creator_mig_pub" => $migPk1, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $issuedMs, "retain_until_quarter" => $qtr];
    $pre = "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x01\x01" . hex2bin($adminPkHex) . hex2bin($lpHex) . "\x00" . pack("v", 0) . hex2bin($migPk1) . "\x00" . pack("P", $issuedMs) . pack("v", $qtr);
    return [bin2hex(hash("sha256", $pre, true)), $m];
  };
  [$aid1, $m1] = $mkMan($t0 * 1000);
  [$pfCode, ] = $post("$url/sync.php?lock_freeze", json_encode(["action" => "pre_freeze", "anchor_id" => $aid1, "current_manifest" => $m1]));
  $bucketsAfterPf = count(glob("$doc/humoco_sync_data/.locks_meta/buckets/*.json") ?: []);

  // Forged cold heartbeat -> 401 and still 0 files
  [$fHbCode, ] = $post("$url/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "heartbeat" => ["anchor_id" => $aid1, "timestamp_secs" => $t0, "sig" => str_repeat("00", 64)], "current_manifest" => $m1]));
  $bucketsAfterForgedHb = count(glob("$doc/humoco_sync_data/.locks_meta/buckets/*.json") ?: []);

  // Valid signed cold heartbeat -> 200 (consumes max_buckets=1)
  $hbDig1 = hash("sha256", "HUMOCO_CREATOR_HB_V1" . hex2bin($aid1) . pack("P", $t0), true);
  $hbSig1 = bin2hex(sodium_crypto_sign_detached($hbDig1, $migSk1));
  [$okHbCode, ] = $post("$url/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "heartbeat" => ["anchor_id" => $aid1, "timestamp_secs" => $t0, "sig" => $hbSig1], "current_manifest" => $m1]));

  // Second anchor cold heartbeat -> 507
  [$aid2, $m2] = $mkMan(($t0 + 10) * 1000);
  $hbDig2 = hash("sha256", "HUMOCO_CREATOR_HB_V1" . hex2bin($aid2) . pack("P", $t0 + 10), true);
  $hbSig2 = bin2hex(sodium_crypto_sign_detached($hbDig2, $migSk1));
  [$capHbCode, ] = $post("$url/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "heartbeat" => ["anchor_id" => $aid2, "timestamp_secs" => $t0 + 10, "sig" => $hbSig2], "current_manifest" => $m2]));

  echo json_encode([
    "pf_code" => $pfCode,
    "buckets_after_pf" => $bucketsAfterPf,
    "forged_hb_code" => $fHbCode,
    "buckets_after_forged_hb" => $bucketsAfterForgedHb,
    "ok_hb_code" => $okHbCode,
    "cap_hb_code" => $capHbCode,
  ]);
' "$B9_URL" "$B9_DOC" "$B9_ADMIN_SK" "$B9_ADMIN_PK" "$B9_LP" "$QTR")"
assert_contains "$B9_OUT" '"pf_code":404' "SYNC-S07-07: cold pre_freeze rejected with 404"
assert_contains "$B9_OUT" '"buckets_after_pf":0' "SYNC-S07-07: cold pre_freeze leaves 0 buckets on disk"
assert_contains "$B9_OUT" '"forged_hb_code":401' "SYNC-S07-07: forged cold heartbeat rejected with 401"
assert_contains "$B9_OUT" '"buckets_after_forged_hb":0' "SYNC-S07-07: forged cold heartbeat leaves 0 buckets on disk"
assert_contains "$B9_OUT" '"ok_hb_code":200' "SYNC-S07-07: valid cold heartbeat succeeds within max_buckets=1"
assert_contains "$B9_OUT" '"cap_hb_code":507' "SYNC-S07-07: second cold bucket beyond max_buckets=1 returns 507"

stop_php_server

echo "--- Test 10 (SYNC-S07-08): max_buckets cap across ticket, batch, import & finalize (tombstone exempt) ---"
read -r B10_ADMIN_SK B10_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B10T_ADMIN_SK B10T_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B10U_ADMIN_SK B10U_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B10_PORT="$(pick_free_port)"
B10_DOC="$TMP_DIR/b10_doc"
start_php_server "$B10_DOC" "$B10_ADMIN_PK" 50 1 "$B10_PORT" "$TMP_DIR/b10.log" 0
B10_PID="$PHP_PID"; PHP_PID=""
B10T_PORT=$((B10_PORT + 1))
while (echo >/dev/tcp/127.0.0.1/"$B10T_PORT") 2>/dev/null; do B10T_PORT=$((B10T_PORT + 1)); done
B10T_DOC="$TMP_DIR/b10t_doc"
start_php_server "$B10T_DOC" "$B10T_ADMIN_PK" 50 1 "$B10T_PORT" "$TMP_DIR/b10t.log" 0
B10T_PID="$PHP_PID"; PHP_PID=""
B10U_PORT=$((B10T_PORT + 1))
while (echo >/dev/tcp/127.0.0.1/"$B10U_PORT") 2>/dev/null; do B10U_PORT=$((B10U_PORT + 1)); done
B10U_DOC="$TMP_DIR/b10u_doc"
start_php_server "$B10U_DOC" "$B10U_ADMIN_PK" 50 1 "$B10U_PORT" "$TMP_DIR/b10u.log" 0
B10U_PID="$PHP_PID"; PHP_PID=""
cleanup_b10() {
  for xp in "${B10_PID:-}" "${B10T_PID:-}" "${B10U_PID:-}"; do
    if [[ -n "$xp" ]] && kill -0 "$xp" 2>/dev/null; then
      kill "$xp" 2>/dev/null || true
      wait "$xp" 2>/dev/null || true
    fi
  done
  cleanup_with_rot
}
trap cleanup_b10 EXIT

php -r '
  $c = file_get_contents($argv[1]);
  $c = str_replace("'\''max_inodes'\'' => 50,", "'\''max_inodes'\'' => 50,\n        '\''max_buckets'\'' => 1,", $c);
  file_put_contents($argv[1], $c);
' "$B10_DOC/config.php"

B10_URL="http://127.0.0.1:${B10_PORT}"
B10T_URL="http://127.0.0.1:${B10T_PORT}"
B10U_URL="http://127.0.0.1:${B10U_PORT}"
B10_LP="$(curl -sf "${B10_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B10T_LP="$(curl -sf "${B10T_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B10U_LP="$(curl -sf "${B10U_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

B10_OUT="$(php -r '
  $u1 = $argv[1]; $sk1 = $argv[2]; $pk1 = $argv[3]; $lp1 = $argv[4]; $doc1 = $argv[5];
  $u2 = $argv[6]; $pk2 = $argv[7]; $lp2 = $argv[8];
  $u3 = $argv[9]; $pk3 = $argv[10]; $lp3 = $argv[11];
  $q = (int)$argv[12]; $sk2 = $argv[13]; $sk3 = $argv[14];
  $post = static function (string $u, string $body, array $hdrs = []): array {
    $ch = curl_init($u);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => array_merge(["Content-Type: application/json"], $hdrs), CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $issueT = static function (string $u, string $sk, string $pk, string $aHex, int $q) use ($post): array {
    $body = json_encode(["anchor_id" => $aHex, "retain_until_quarter" => $q, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $msg = "HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $body);
    $sig = bin2hex(sodium_crypto_sign_detached($msg, hex2bin($sk) . hex2bin($pk)));
    return $post("$u/sync.php?lock_ticket", $body, ["X-Drop-Pubkey: $pk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $sig"]);
  };
  $cKp = sodium_crypto_sign_seed_keypair(hash("sha256", "B10_CREATOR", true));
  $cSk = sodium_crypto_sign_secretkey($cKp); $cPk = bin2hex(sodium_crypto_sign_publickey($cKp));
  $mkSrv = static function (string $u, string $ask, string $ap, string $lp): array {
    $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($ap)));
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $ap, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => "creator"];
  };
  $mkMan = static function (array $srvs, int $thr, int $ms) use ($cPk, $q): array {
    $m = ["revision" => 1, "threshold" => $thr, "servers" => $srvs, "successors" => [], "authority" => ["creator_mig_pub" => $cPk, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $ms, "retain_until_quarter" => $q];
    $sBin = ""; foreach ($srvs as $s) $sBin .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
    $pre = "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . chr($thr) . chr(count($srvs)) . $sBin . pack("v", 0) . hex2bin($cPk) . "\x00" . pack("P", $ms) . pack("v", $q);
    return [bin2hex(hash("sha256", $pre, true)), $m];
  };
  $mkProp = static function (string $aHex, int $from, int $to, int $thr, array $srvs, int $ts) use ($cSk, $q): array {
    $sBin = ""; foreach ($srvs as $s) $sBin .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
    $pDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aHex) . pack("P", $from) . pack("P", $to) . chr($thr) . chr(count($srvs)) . $sBin . pack("v", 0) . pack("v", $q) . pack("P", $ts) . "\x00", true);
    return ["anchor_id" => $aHex, "from_rev" => $from, "to_rev" => $to, "new_threshold" => $thr, "new_servers" => $srvs, "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $ts, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pDig, $cSk)), "cosigner_cosigs" => []];
  };
  $genKp = sodium_crypto_sign_seed_keypair(str_repeat(chr(41), 32));
  $genSk = sodium_crypto_sign_secretkey($genKp); $genPk = sodium_crypto_sign_publickey($genKp);
  $mkRoot = static function (string $aHex) use ($cSk, $genSk, $genPk): string {
    $a32 = hex2bin($aHex);
    $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . str_repeat(chr(0x11), 32), true);
    $cl = str_repeat(chr(0x22), 32); $rh = hash("sha3-256", str_repeat(chr(0x33), 32), true);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . str_repeat("\0", 32) . "\x00" . pack("V", 0) . $cl . $genPk . $rh . "\x00" . str_repeat("\0", 32), true);
    $csig = sodium_crypto_sign_detached($cd, $genSk);
    $rmd = hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . $genPk, true);
    $rsig = sodium_crypto_sign_detached($rmd, $cSk);
    for ($n = 0;; $n++) { $h = hash("sha256", "HUMOCO_LOCK_POW_V1" . $slot . $cl . pack("V", 0) . pack("P", $n), true); if (ord($h[0]) === 0) break; }
    return bin2hex("HMLK\x01" . $slot . str_repeat("\0", 32) . "\x00" . pack("V", 0) . $cl . $genPk . $rh . "\x00" . str_repeat("\0", 32) . $csig . "\x01" . $rsig . str_repeat("\x55", 361) . pack("P", $n));
  };

  $s1 = $mkSrv($u1, $sk1, $pk1, $lp1); $s2 = $mkSrv($u2, $sk2, $pk2, $lp2); $s3 = $mkSrv($u3, $sk3, $pk3, $lp3);
  $t0 = time() - 10;
  [$aid1, $m1] = $mkMan([$s1], 1, $t0 * 1000);
  [$aid2, $m2] = $mkMan([$s1], 1, ($t0 + 1) * 1000);
  [$aid3, $m3] = $mkMan([$s1], 1, ($t0 + 2) * 1000);
  [$aidImp, $mImp] = $mkMan([$s2], 1, ($t0 + 3) * 1000);
  [$aidFin, $mFin] = $mkMan([$s1, $s2, $s3], 2, ($t0 + 4) * 1000);

  // Pre-issue ticket for aid2 and aid3 before max_buckets=1 is reached, and capture a signed receipt for aid3 then wipe aid3 bucket to simulate rollback!
  [, $t2Res] = $issueT($u1, $sk1, $pk1, $aid2, $q);
  [, $t3Res] = $issueT($u1, $sk1, $pk1, $aid3, $q);
  $b3Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid3) . hex2bin($lp1));
  [$c3Init, $b3Res] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid3, "bucket" => $b3Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mkRoot($aid3)], "manifest" => $m3, "genesis_ticket" => $t3Res["ticket"], "known_head_receipt" => null]));
  if ($c3Init !== 200) throw new RuntimeException("aid3 init failed $c3Init");
  $kr3 = $b3Res["receipts"][0];
  // Wipe aid3 from u1 so max_buckets starts at 0 again
  @unlink("$doc1/humoco_sync_data/.locks_meta/buckets/$b3Hex.json");
  @unlink("$doc1/humoco_sync_data/.locks_meta/rotations/$aid3.json");
  @unlink("$doc1/humoco_sync_data/anchors/$aid3.bin");
  foreach (glob("$doc1/humoco_sync_data/locks/*/$b3Hex/*.lock") ?: [] as $f) @unlink($f);

  // Fill u1 max_buckets=1 with aid1
  [, $t1Res] = $issueT($u1, $sk1, $pk1, $aid1, $q);
  $b1Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid1) . hex2bin($lp1));
  [$c1, ] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid1, "bucket" => $b1Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mkRoot($aid1)], "manifest" => $m1, "genesis_ticket" => $t1Res["ticket"], "known_head_receipt" => null]));
  if ($c1 !== 200) throw new RuntimeException("fill u1 failed $c1");

  // 1) POST ?lock_ticket unseen aid2 on full u1 -> 507
  [$tCapCode, ] = $issueT($u1, $sk1, $pk1, $aid2, $q);
  // 2) POST ?lock_ticket existing aid1 on full u1 -> 200
  [$tExistCode, ] = $issueT($u1, $sk1, $pk1, $aid1, $q);
  // 3) POST ?lock unseen aid2 with pre-issued ticket on full u1 -> 507
  $b2Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid2) . hex2bin($lp1));
  [$bCapCode, ] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid2, "bucket" => $b2Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mkRoot($aid2)], "manifest" => $m2, "genesis_ticket" => $t2Res["ticket"], "known_head_receipt" => null]));
  // 4) POST ?lock known_head_receipt tombstone for missing aid3 on full u1 -> 409 bucket_self_frozen
  [$tombCode, $tombBody] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid3, "bucket" => $b3Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mkRoot($aid3)], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $kr3]));
  @unlink("$doc1/humoco_sync_data/.locks_meta/buckets/$b3Hex.json");

  // 5) POST ?lock_import for unseen aidImp ([u2] -> [u2, u1]) on full u1 -> 507
  $propImp = $mkProp($aidImp, 1, 2, 2, [$s2, $s1], $t0);
  [$cPrImp, $prImp] = $post("$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propImp, "current_manifest" => $mImp]));
  if ($cPrImp !== 200) throw new RuntimeException("propose aidImp failed $cPrImp");
  [$impCapCode, ] = $post("$u1/sync.php?lock_import", json_encode(["anchor_id" => $aidImp, "active_manifest" => $mImp, "proposal" => $propImp, "snapshots" => [$prImp["snapshot_export"]], "quorum_certificates" => []]));

  // 6) POST ?lock_commit finalize for unseen aidFin ([u1, u2, u3] -> [u2, u3], retiring u1) on full u1 -> 507 + 0 files created on u1
  $propFin = $mkProp($aidFin, 1, 2, 2, [$s2, $s3], $t0);
  [, $prFin2] = $post("$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propFin, "current_manifest" => $mFin]));
  [, $prFin3] = $post("$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propFin, "current_manifest" => $mFin]));
  $impFinReq = json_encode(["anchor_id" => $aidFin, "active_manifest" => $mFin, "proposal" => $propFin, "snapshots" => [$prFin2["snapshot_export"], $prFin3["snapshot_export"]], "quorum_certificates" => []]);
  [, $iFin2] = $post("$u2/sync.php?lock_import", $impFinReq);
  [, $iFin3] = $post("$u3/sync.php?lock_import", $impFinReq);
  $acksFin = [$iFin2["import_ack"], $iFin3["import_ack"]];
  $ishFin = $iFin2["import_ack"]["imported_state_hash"];
  [, $scFin2] = $post("$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidFin, "proposal" => $propFin, "imported_state_hash" => $ishFin, "import_acks" => $acksFin]));
  [, $scFin3] = $post("$u3/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidFin, "proposal" => $propFin, "imported_state_hash" => $ishFin, "import_acks" => $acksFin]));
  $mFin2 = ["revision" => 2, "threshold" => 2, "servers" => [$s2, $s3], "successors" => [], "authority" => $mFin["authority"], "migration_chain" => [["anchor_id" => $aidFin, "genesis_manifest" => $mFin, "proposal" => $propFin, "imported_state_hash" => $ishFin, "import_acks" => $acksFin, "commit_sigs" => [$scFin2["committee_signature"], $scFin3["committee_signature"]]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  [$finCapCode, ] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidFin, "new_manifest" => $mFin2]));
  $finRotLeak = file_exists("$doc1/humoco_sync_data/.locks_meta/rotations/$aidFin.json") ? 1 : 0;
  $finAncLeak = file_exists("$doc1/humoco_sync_data/anchors/$aidFin.bin") ? 1 : 0;

  // 7) Existing bucket aid1 rotation ([u1] -> [u1, u2]) succeeds end-to-end on full u1 -> 200
  $prop12 = $mkProp($aid1, 1, 2, 2, [$s1, $s2], $t0);
  [, $pr12] = $post("$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop12]));
  $imp12Req = json_encode(["anchor_id" => $aid1, "active_manifest" => $m1, "proposal" => $prop12, "snapshots" => [$pr12["snapshot_export"]], "quorum_certificates" => []]);
  [$impExistCode, $i1_12] = $post("$u1/sync.php?lock_import", $imp12Req);
  [, $i2_12] = $post("$u2/sync.php?lock_import", $imp12Req);
  $acks12 = [$i1_12["import_ack"], $i2_12["import_ack"]];
  $ish12 = $i1_12["import_ack"]["imported_state_hash"];
  [, $sc1_12] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid1, "proposal" => $prop12, "imported_state_hash" => $ish12, "import_acks" => $acks12]));
  $m1_2 = ["revision" => 2, "threshold" => 2, "servers" => [$s1, $s2], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [["anchor_id" => $aid1, "genesis_manifest" => $m1, "proposal" => $prop12, "imported_state_hash" => $ish12, "import_acks" => $acks12, "commit_sigs" => [$sc1_12["committee_signature"]]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  [$finExistCode, ] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid1, "new_manifest" => $m1_2, "import_snapshots" => [$pr12["snapshot_export"]], "import_quorum_certificates" => []]));
  echo json_encode([
    "t_cap" => $tCapCode,
    "t_exist" => $tExistCode,
    "b_cap" => $bCapCode,
    "tomb_code" => $tombCode,
    "tomb_err" => $tombBody["error"] ?? "",
    "imp_cap" => $impCapCode,
    "fin_cap" => $finCapCode,
    "fin_rot_leak" => $finRotLeak,
    "fin_anc_leak" => $finAncLeak,
    "imp_exist" => $impExistCode,
    "fin_exist" => $finExistCode,
  ]);
' "$B10_URL" "$B10_ADMIN_SK" "$B10_ADMIN_PK" "$B10_LP" "$B10_DOC" "$B10T_URL" "$B10T_ADMIN_PK" "$B10T_LP" "$B10U_URL" "$B10U_ADMIN_PK" "$B10U_LP" "$QTR" "$B10T_ADMIN_SK" "$B10U_ADMIN_SK")"

assert_contains "$B10_OUT" '"t_cap":507' "SYNC-S07-08: POST ?lock_ticket rejects unseen bucket past max_buckets=1 (507)"
assert_contains "$B10_OUT" '"t_exist":200' "SYNC-S07-08: POST ?lock_ticket allows existing bucket at max_buckets=1 (200)"
assert_contains "$B10_OUT" '"b_cap":507' "SYNC-S07-08: POST ?lock rejects unseen bucket creation past max_buckets=1 (507)"
assert_contains "$B10_OUT" '"tomb_code":409' "SYNC-S07-08: known_head_receipt rollback tombstone stays exempt from max_buckets=1 (409)"
assert_contains "$B10_OUT" '"tomb_err":"bucket_self_frozen"' "SYNC-S07-08: rollback tombstone returns bucket_self_frozen"
assert_contains "$B10_OUT" '"imp_cap":507' "SYNC-S07-08: POST ?lock_import rejects unseen bucket past max_buckets=1 (507)"
assert_contains "$B10_OUT" '"fin_cap":507' "SYNC-S07-08: POST ?lock_commit finalize rejects unseen bucket past max_buckets=1 (507)"
assert_contains "$B10_OUT" '"fin_rot_leak":0' "SYNC-S07-08: rejected finalize leaves 0 rotation metadata files"
assert_contains "$B10_OUT" '"fin_anc_leak":0' "SYNC-S07-08: rejected finalize leaves 0 static anchor files"
assert_contains "$B10_OUT" '"imp_exist":200' "SYNC-S07-08: POST ?lock_import allows existing bucket rotation at max_buckets=1 (200)"
assert_contains "$B10_OUT" '"fin_exist":200' "SYNC-S07-08: POST ?lock_commit finalize allows existing bucket rotation at max_buckets=1 (200)"

for xp in "${B10_PID:-}" "${B10T_PID:-}" "${B10U_PID:-}"; do
  if [[ -n "$xp" ]] && kill -0 "$xp" 2>/dev/null; then
    kill "$xp" 2>/dev/null || true
    wait "$xp" 2>/dev/null || true
  fi
done
B10_PID=""; B10T_PID=""; B10U_PID=""

echo "--- Test 11 (SYNC-S07-09): lock_import preserves monotonic (write_seq, bucket_head) against pre-rotation receipts ---"
read -r B11_1_SK B11_1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B11_2_SK B11_2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B11_3_SK B11_3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B11_1_PORT="$(pick_free_port)"
B11_1_DOC="$TMP_DIR/b11_1_doc"
start_php_server "$B11_1_DOC" "$B11_1_PK" 50000 1 "$B11_1_PORT" "$TMP_DIR/b11_1.log" 0
B11_1_PID="$PHP_PID"; PHP_PID=""
B11_2_PORT=$((B11_1_PORT + 1))
while (echo >/dev/tcp/127.0.0.1/"$B11_2_PORT") 2>/dev/null; do B11_2_PORT=$((B11_2_PORT + 1)); done
B11_2_DOC="$TMP_DIR/b11_2_doc"
start_php_server "$B11_2_DOC" "$B11_2_PK" 50000 1 "$B11_2_PORT" "$TMP_DIR/b11_2.log" 0
B11_2_PID="$PHP_PID"; PHP_PID=""
B11_3_PORT=$((B11_2_PORT + 1))
while (echo >/dev/tcp/127.0.0.1/"$B11_3_PORT") 2>/dev/null; do B11_3_PORT=$((B11_3_PORT + 1)); done
B11_3_DOC="$TMP_DIR/b11_3_doc"
start_php_server "$B11_3_DOC" "$B11_3_PK" 50000 1 "$B11_3_PORT" "$TMP_DIR/b11_3.log" 0
B11_3_PID="$PHP_PID"; PHP_PID=""
cleanup_b11() {
  for xp in "${B11_1_PID:-}" "${B11_2_PID:-}" "${B11_3_PID:-}"; do
    if [[ -n "$xp" ]] && kill -0 "$xp" 2>/dev/null; then
      kill "$xp" 2>/dev/null || true
      wait "$xp" 2>/dev/null || true
    fi
  done
  cleanup_b10
}
trap cleanup_b11 EXIT

B11_1_URL="http://127.0.0.1:${B11_1_PORT}"
B11_2_URL="http://127.0.0.1:${B11_2_PORT}"
B11_3_URL="http://127.0.0.1:${B11_3_PORT}"
B11_1_LP="$(curl -sf "${B11_1_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B11_2_LP="$(curl -sf "${B11_2_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B11_3_LP="$(curl -sf "${B11_3_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

B11_OUT="$(php -r '
  $u1 = $argv[1]; $sk1 = $argv[2]; $pk1 = $argv[3]; $lp1 = $argv[4];
  $u2 = $argv[5]; $sk2 = $argv[6]; $pk2 = $argv[7]; $lp2 = $argv[8];
  $u3 = $argv[9]; $pk3 = $argv[10]; $lp3 = $argv[11];
  $q = (int)$argv[12]; $sk3 = $argv[13];
  $post = static function (string $u, string $body, array $hdrs = []): array {
    $ch = curl_init($u);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => array_merge(["Content-Type: application/json"], $hdrs), CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $issueT = static function (string $u, string $sk, string $pk, string $aHex, int $q) use ($post): array {
    $body = json_encode(["anchor_id" => $aHex, "retain_until_quarter" => $q, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $msg = "HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $body);
    $sig = bin2hex(sodium_crypto_sign_detached($msg, hex2bin($sk) . hex2bin($pk)));
    return $post("$u/sync.php?lock_ticket", $body, ["X-Drop-Pubkey: $pk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $sig"]);
  };
  $cKp = sodium_crypto_sign_seed_keypair(hash("sha256", "B11_CREATOR", true));
  $cSk = sodium_crypto_sign_secretkey($cKp); $cPk = bin2hex(sodium_crypto_sign_publickey($cKp));
  $mkSrv = static function (string $u, string $ask, string $ap, string $lp): array {
    $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($ap)));
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $ap, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => "creator"];
  };
  $mkMan = static function (array $srvs, int $thr, int $ms) use ($cPk, $q): array {
    $m = ["revision" => 1, "threshold" => $thr, "servers" => $srvs, "successors" => [], "authority" => ["creator_mig_pub" => $cPk, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $ms, "retain_until_quarter" => $q];
    $sBin = ""; foreach ($srvs as $s) $sBin .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
    $pre = "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . chr($thr) . chr(count($srvs)) . $sBin . pack("v", 0) . hex2bin($cPk) . "\x00" . pack("P", $ms) . pack("v", $q);
    return [bin2hex(hash("sha256", $pre, true)), $m];
  };
  $mkProp = static function (string $aHex, int $from, int $to, int $thr, array $srvs, int $ts) use ($cSk, $q): array {
    $sBin = ""; foreach ($srvs as $s) $sBin .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
    $pDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aHex) . pack("P", $from) . pack("P", $to) . chr($thr) . chr(count($srvs)) . $sBin . pack("v", 0) . pack("v", $q) . pack("P", $ts) . "\x00", true);
    return ["anchor_id" => $aHex, "from_rev" => $from, "to_rev" => $to, "new_threshold" => $thr, "new_servers" => $srvs, "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $ts, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pDig, $cSk)), "cosigner_cosigs" => []];
  };
  $mkEntry = static function (string $aHex, string $dsTag32, string $pSlot32, int $ob, int $depth, string $senderSk, string $senderPk, string $recvHash, ?string $rootSk) use ($cSk): array {
    $a32 = hex2bin($aHex);
    $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . $dsTag32, true);
    $cl = $dsTag32;
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . $pSlot32 . chr($ob) . pack("V", $depth) . $cl . $senderPk . $recvHash . "\x00" . str_repeat("\0", 32), true);
    $csig = sodium_crypto_sign_detached($cd, $senderSk);
    $hasRoot = ($depth === 0) ? "\x01" : "\x00";
    $rsig = ($depth === 0) ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . $senderPk, true), $rootSk) : str_repeat("\0", 64);
    for ($n = 0;; $n++) { $h = hash("sha256", "HUMOCO_LOCK_POW_V1" . $slot . $cl . pack("V", $depth) . pack("P", $n), true); if (ord($h[0]) === 0) break; }
    $wire = "HMLK\x01" . $slot . $pSlot32 . chr($ob) . pack("V", $depth) . $cl . $senderPk . $recvHash . "\x00" . str_repeat("\0", 32) . $csig . $hasRoot . $rsig . str_repeat("\x33", 361) . pack("P", $n);
    return [$slot, bin2hex($wire)];
  };

  $s1 = $mkSrv($u1, $sk1, $pk1, $lp1); $s2 = $mkSrv($u2, $sk2, $pk2, $lp2); $s3 = $mkSrv($u3, $sk3, $pk3, $lp3);
  $t0 = time() - 10;
  [$aid, $m1] = $mkMan([$s1], 1, $t0 * 1000);
  $b1Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid) . hex2bin($lp1));
  [, $tRes] = $issueT($u1, $sk1, $pk1, $aid, $q);

  // Pick two root entries A and B where slotB < slotA, and write A first then B second!
  $k0 = sodium_crypto_sign_seed_keypair(str_repeat(chr(61), 32));
  $k1 = sodium_crypto_sign_seed_keypair(str_repeat(chr(62), 32));
  $k2 = sodium_crypto_sign_seed_keypair(str_repeat(chr(63), 32));
  $r0Sk = sodium_crypto_sign_secretkey($k0); $r0Pk = sodium_crypto_sign_publickey($k0);
  $r1Sk = sodium_crypto_sign_secretkey($k1); $r1Pk = sodium_crypto_sign_publickey($k1);
  $r2Hash = hash("sha3-256", sodium_crypto_sign_publickey($k2), true);
  $r1Hash = hash("sha3-256", $r1Pk, true);

  [$slotA, $hexA] = $mkEntry($aid, str_repeat("\x11", 32), str_repeat("\0", 32), 0, 0, $r0Sk, $r0Pk, $r1Hash, $cSk);
  [$slotB, $hexB] = $mkEntry($aid, str_repeat("\x22", 32), str_repeat("\0", 32), 0, 0, $r0Sk, $r0Pk, $r1Hash, $cSk);
  if (strcmp($slotB, $slotA) >= 0) {
    // Swap so $slotB < $slotA lexicographically
    [$slotA, $hexA, $slotB, $hexB] = [$slotB, $hexB, $slotA, $hexA];
  }
  [$cA, ] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b1Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$hexA], "manifest" => $m1, "genesis_ticket" => $tRes["ticket"], "known_head_receipt" => null]));
  [$cB, $resB] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b1Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$hexB], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]));
  if ($cA !== 200 || $cB !== 200) throw new RuntimeException("pre-rotation writes failed $cA/$cB");
  $kr2 = $resB["receipts"][0]; // write_seq=2, bucket_head from A->B order

  // Rotate [u1] -> [u1, u2] (0s pure growth)
  $prop12 = $mkProp($aid, 1, 2, 2, [$s1, $s2], $t0);
  [, $pr12] = $post("$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop12]));
  $imp12Req = json_encode(["anchor_id" => $aid, "active_manifest" => $m1, "proposal" => $prop12, "snapshots" => [$pr12["snapshot_export"]], "quorum_certificates" => []]);
  [, $i1] = $post("$u1/sync.php?lock_import", $imp12Req);
  [, $i2] = $post("$u2/sync.php?lock_import", $imp12Req);
  $acks = [$i1["import_ack"], $i2["import_ack"]]; $ish = $i1["import_ack"]["imported_state_hash"];
  [, $sc1] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $prop12, "imported_state_hash" => $ish, "import_acks" => $acks]));
  $m2 = ["revision" => 2, "threshold" => 2, "servers" => [$s1, $s2], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [["anchor_id" => $aid, "genesis_manifest" => $m1, "proposal" => $prop12, "imported_state_hash" => $ish, "import_acks" => $acks, "commit_sigs" => [$sc1["committee_signature"]]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m2, "import_snapshots" => [$pr12["snapshot_export"]], "import_quorum_certificates" => []]));
  $post("$u2/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m2, "import_snapshots" => [$pr12["snapshot_export"]], "import_quorum_certificates" => []]));

  // Submit spend entryC (child of A) to u1 presenting genuine pre-rotation receipt kr2!
  [, $hexC] = $mkEntry($aid, str_repeat("\x33", 32), $slotA, 0, 1, $r1Sk, $r1Pk, $r2Hash, null);
  [$afterCode, $afterBody] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b1Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$hexC], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $kr2]));

  // Also test missing-slot catchup on u2 in [u1, u2] -> [u1, u2, u3] when u2 has A+B (seq=2) and u1 adds C (seq=3): u2 advances 2->3 and keeps kr2 valid!
  // Let us write entryC to u2 without kr2? Wait: u2 got C? Actually u2 was active too! Let us write entryC to u2 (without writing to u1, no we already wrote C to u1; let us write D (child of B) ONLY to u2, then rotate [u1,u2]->[u1,u2,u3], and present kr2 (seq=2) to u1 where u1 imported D and advanced 3->4? Wait: after entryC, u1 is at seq=3, kr3 is receipt from entryC!).
  $kr3 = $afterBody["receipts"][0] ?? null;
  $b2Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid) . hex2bin($lp2));
  [, $hexD] = $mkEntry($aid, str_repeat("\x44", 32), $slotB, 0, 1, $r1Sk, $r1Pk, $r2Hash, null);
  $post("$u2/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b2Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$hexD], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]));
  $prop23 = $mkProp($aid, 2, 3, 2, [$s1, $s2, $s3], $t0);
  [, $pr23_1] = $post("$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop23]));
  [, $pr23_2] = $post("$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop23]));
  $imp23Req = json_encode(["anchor_id" => $aid, "active_manifest" => $m2, "proposal" => $prop23, "snapshots" => [$pr23_1["snapshot_export"], $pr23_2["snapshot_export"]], "quorum_certificates" => []]);
  [, $i23_1] = $post("$u1/sync.php?lock_import", $imp23Req);
  [, $i23_2] = $post("$u2/sync.php?lock_import", $imp23Req);
  [, $i23_3] = $post("$u3/sync.php?lock_import", $imp23Req);
  $acks23 = [$i23_1["import_ack"], $i23_2["import_ack"], $i23_3["import_ack"]]; $ish23 = $i23_1["import_ack"]["imported_state_hash"];
  [, $sc23_1] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $prop23, "imported_state_hash" => $ish23, "import_acks" => $acks23]));
  [, $sc23_2] = $post("$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $prop23, "imported_state_hash" => $ish23, "import_acks" => $acks23]));
  $m3 = ["revision" => 3, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [], "authority" => $m1["authority"], "migration_chain" => array_merge($m2["migration_chain"], [["anchor_id" => $aid, "genesis_manifest" => null, "proposal" => $prop23, "imported_state_hash" => $ish23, "import_acks" => $acks23, "commit_sigs" => [$sc23_1["committee_signature"], $sc23_2["committee_signature"]]]]), "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m3, "import_snapshots" => [$pr23_1["snapshot_export"], $pr23_2["snapshot_export"]], "import_quorum_certificates" => []]));
  // Present pre-rotation kr3 (write_seq=3) on u1 with retry of hexC (idempotent): u1 imported D so write_seq=4 >= 3 -> MUST return 200!
  [$catchupCode, $catchupBody] = $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b1Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$hexC], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $kr3]));

  echo json_encode([
    "after_code" => $afterCode,
    "after_ws" => $afterBody["receipts"][0]["write_seq"] ?? -1,
    "after_err" => $afterBody["error"] ?? "",
    "catchup_code" => $catchupCode,
    "catchup_ws" => $catchupBody["receipts"][0]["write_seq"] ?? -1,
  ]);
' "$B11_1_URL" "$B11_1_SK" "$B11_1_PK" "$B11_1_LP" "$B11_2_URL" "$B11_2_SK" "$B11_2_PK" "$B11_2_LP" "$B11_3_URL" "$B11_3_PK" "$B11_3_LP" "$QTR" "$B11_3_SK")"

assert_contains "$B11_OUT" '"after_code":200' "SYNC-S07-09: pre-rotation known_head_receipt succeeds after out-of-order slot import (200)"
assert_contains "$B11_OUT" '"after_ws":3' "SYNC-S07-09: post-rotation write_seq advances monotonically from 2 to 3"
assert_contains "$B11_OUT" '"catchup_code":200' "SYNC-S07-09: pre-rotation receipt succeeds after union catchup import (200)"
assert_contains "$B11_OUT" '"catchup_ws":4' "SYNC-S07-09: union catchup advances write_seq monotonically from 3 to 4"

echo ""
echo "=== Test 12: SYNC-S07-10 full migration_chain prefix consistency on lock_import & finalize ==="
B12_OUT="$(php -r '
  $u1 = $argv[1]; $sk1 = $argv[2]; $pk1 = $argv[3]; $lp1 = $argv[4];
  $u2 = $argv[5]; $pk2 = $argv[6]; $lp2 = $argv[7];
  $u3 = $argv[8]; $pk3 = $argv[9]; $lp3 = $argv[10];
  $q = (int)$argv[11]; $sk2 = $argv[12]; $sk3 = $argv[13];
  $post = static function (string $u, string $body, array $hdrs = []): array {
    $ch = curl_init($u);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => array_merge(["Content-Type: application/json"], $hdrs), CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $issueT = static function (string $u, string $sk, string $pk, string $aHex, int $q) use ($post): array {
    $body = json_encode(["anchor_id" => $aHex, "retain_until_quarter" => $q, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $msg = "HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $body);
    $sig = bin2hex(sodium_crypto_sign_detached($msg, hex2bin($sk) . hex2bin($pk)));
    return $post("$u/sync.php?lock_ticket", $body, ["X-Drop-Pubkey: $pk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $sig"]);
  };
  $cKp = sodium_crypto_sign_seed_keypair(hash("sha256", "B12_CREATOR", true));
  $cSk = sodium_crypto_sign_secretkey($cKp); $cPk = bin2hex(sodium_crypto_sign_publickey($cKp));
  $mkSyn = static function (string $label): array {
    $akp = sodium_crypto_sign_seed_keypair(hash("sha256", "B12_ADM_$label", true));
    $lkp = sodium_crypto_sign_seed_keypair(hash("sha256", "B12_LCK_$label", true));
    $wu = "http://127.0.0.1:9/sync.php"; $ru = "http://127.0.0.1:9/d"; $ia = 1794916800;
    $ap = bin2hex(sodium_crypto_sign_publickey($akp)); $lp = bin2hex(sodium_crypto_sign_publickey($lkp));
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", sodium_crypto_sign_secretkey($akp)));
    return [
      "srv" => ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $ap, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => "creator"],
      "sk" => sodium_crypto_sign_secretkey($lkp),
      "lp" => $lp,
    ];
  };
  $signSrv = static function (string $u, string $ask, string $ap, string $lp): array {
    $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($ap)));
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $ap, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => "creator"];
  };
  $syn4 = $mkSyn("S4"); $syn5 = $mkSyn("S5"); $syn6 = $mkSyn("S6");
  $s1 = $signSrv($u1, $sk1, $pk1, $lp1);
  $s2 = $signSrv($u2, $sk2, $pk2, $lp2);
  $s3 = $signSrv($u3, $sk3, $pk3, $lp3);
  $s4 = $syn4["srv"]; $s5 = $syn5["srv"]; $s6 = $syn6["srv"];

  $t0 = time() - 10;
  $m1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s4, $s5], "successors" => [], "authority" => ["creator_mig_pub" => $cPk, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  $sBin = ""; foreach ($m1["servers"] as $s) $sBin .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
  $aid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . chr(2) . chr(3) . $sBin . pack("v", 0) . hex2bin($cPk) . "\x00" . pack("P", $t0 * 1000) . pack("v", $q), true));
  $a32 = hex2bin($aid);

  $mkProp = static function (int $from, int $to, int $thr, array $srvs, int $ts) use ($aid, $a32, $cSk, $q): array {
    $sb = ""; foreach ($srvs as $s) $sb .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
    $dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . $a32 . pack("P", $from) . pack("P", $to) . chr($thr) . chr(count($srvs)) . $sb . pack("v", 0) . pack("v", $q) . pack("P", $ts) . "\x00", true);
    return ["anchor_id" => $aid, "from_rev" => $from, "to_rev" => $to, "new_threshold" => $thr, "new_servers" => $srvs, "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $ts, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($dig, $cSk)), "cosigner_cosigs" => []];
  };
  $propDig = static function (array $prop) use ($a32): string {
    $sb = ""; foreach ($prop["new_servers"] as $s) $sb .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
    return hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . $a32 . pack("P", $prop["from_rev"]) . pack("P", $prop["to_rev"]) . chr($prop["new_threshold"]) . chr(count($prop["new_servers"])) . $sb . pack("v", 0) . pack("v", $prop["retain_until_quarter"]) . pack("P", $prop["proposed_at"]) . "\x00", true);
  };
  $mkSnap = static function (array $syn, int $fromRev, string $pDig, int $ts) use ($aid, $a32, $q): array {
    $lp = hex2bin($syn["lp"]);
    $bk = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . $a32 . $lp, true);
    $bh = hash("sha256", "HUMOCO_BUCKET_INIT_V1" . $bk . pack("v", $q), true);
    $sh = hash("sha256", "HUMOCO_FREEZE_STATE_V1" . $a32 . pack("P", $fromRev) . pack("P", 0) . pack("P", 0), true);
    $pre = "HUMOCO_FREEZE_SNAP_V1" . $a32 . $bk . pack("P", $fromRev) . pack("v", $q) . pack("P", 0) . $bh . $sh . "\x00\x01\x01" . $pDig . pack("P", $ts) . pack("P", 0) . $lp;
    return [
      "snapshot" => ["anchor_id" => $aid, "lock_pub" => $syn["lp"], "bucket" => bin2hex($bk), "from_rev" => $fromRev, "retain_until_quarter" => $q, "write_seq" => 0, "bucket_head" => bin2hex($bh), "state_hash" => bin2hex($sh), "bound_root_slot" => null, "permanent" => true, "proposal_hash" => bin2hex($pDig), "frozen_at" => $ts, "expires_at" => null, "sig" => bin2hex(sodium_crypto_sign_detached(hash("sha256", $pre, true), $syn["sk"]))],
      "entries" => [], "conflicts" => [],
    ];
  };
  $mkAck = static function (array $syn, string $pDig, int $toRev, string $ishHex, int $ts) use ($aid, $a32, $q): array {
    $lp = hex2bin($syn["lp"]);
    $dig = hash("sha256", "HUMOCO_IMPORT_ACK_V1" . $a32 . $pDig . pack("P", $toRev) . hex2bin($ishHex) . pack("v", $q) . $lp . pack("P", $ts), true);
    return ["anchor_id" => $aid, "proposal_hash" => bin2hex($pDig), "to_rev" => $toRev, "imported_state_hash" => $ishHex, "retain_until_quarter" => $q, "lock_pub" => $syn["lp"], "acked_at" => $ts, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $syn["sk"]))];
  };
  $mkCommitSig = static function (array $syn, string $pDig, int $toRev, string $ishHex, int $ts) use ($a32): array {
    $dig = hash("sha256", "HUMOCO_MIGRATION_CERT_V1" . $a32 . $pDig . pack("P", $toRev) . hex2bin($ishHex), true);
    return ["lock_pub" => $syn["lp"], "committed_at" => $ts, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $syn["sk"]))];
  };

  // 1. Bootstrap m1 on u1 & u2, and pre-collect u1/u2 import_acks for forked branch B (m1 -> m2B with proposed_at = t0+1) before finalizing m2A.
  [, $tRes] = $issueT($u1, $sk1, $pk1, $aid, $q);
  $rkp = sodium_crypto_sign_seed_keypair(str_repeat(chr(71), 32));
  $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . str_repeat("\x12", 32), true);
  $cl = str_repeat("\x12", 32);
  $rHash = hash("sha3-256", sodium_crypto_sign_publickey($rkp), true);
  $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . str_repeat("\0", 32) . "\x00" . pack("V", 0) . $cl . sodium_crypto_sign_publickey($rkp) . $rHash . "\x00" . str_repeat("\0", 32), true);
  $rsig = sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . sodium_crypto_sign_publickey($rkp), true), $cSk);
  for ($n = 0;; $n++) { $h = hash("sha256", "HUMOCO_LOCK_POW_V1" . $slot . $cl . pack("V", 0) . pack("P", $n), true); if (ord($h[0]) === 0) break; }
  $hexE = bin2hex("HMLK\x01" . $slot . str_repeat("\0", 32) . "\x00" . pack("V", 0) . $cl . sodium_crypto_sign_publickey($rkp) . $rHash . "\x00" . str_repeat("\0", 32) . sodium_crypto_sign_detached($cd, sodium_crypto_sign_secretkey($rkp)) . "\x01" . $rsig . str_repeat("\x33", 361) . pack("P", $n));
  $b1Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . $a32 . hex2bin($lp1));
  $post("$u1/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b1Hex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$hexE], "manifest" => $m1, "genesis_ticket" => $tRes["ticket"], "known_head_receipt" => null]));

  $prop12A = $mkProp(1, 2, 3, [$s1, $s2, $s4, $s5], $t0);
  $prop12B = $mkProp(1, 2, 3, [$s1, $s2, $s4, $s5], $t0 + 1); // same committee/thr, distinct proposed_at
  $pd12A = $propDig($prop12A); $pd12B = $propDig($prop12B);
  [, $pr12A] = $post("$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop12A]));

  // Collect u1/u2 import_acks for m2B using synthetic snapshots from s4+s5 (quorum=2) while u1/u2 are still rev 1.
  $imp12BReq = json_encode(["anchor_id" => $aid, "active_manifest" => $m1, "proposal" => $prop12B, "snapshots" => [$mkSnap($syn4, 1, $pd12B, $t0), $mkSnap($syn5, 1, $pd12B, $t0)], "quorum_certificates" => []]);
  [, $i1B] = $post("$u1/sync.php?lock_import", $imp12BReq);
  [, $i2B] = $post("$u2/sync.php?lock_import", $imp12BReq);
  $ish12B = $i1B["import_ack"]["imported_state_hash"];
  $acks12B = [$i1B["import_ack"], $i2B["import_ack"], $mkAck($syn4, $pd12B, 2, $ish12B, $t0), $mkAck($syn5, $pd12B, 2, $ish12B, $t0)];
  $m2B = ["revision" => 2, "threshold" => 3, "servers" => [$s1, $s2, $s4, $s5], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [["anchor_id" => $aid, "genesis_manifest" => $m1, "proposal" => $prop12B, "imported_state_hash" => $ish12B, "import_acks" => $acks12B, "commit_sigs" => [$mkCommitSig($syn4, $pd12B, 2, $ish12B, $t0), $mkCommitSig($syn5, $pd12B, 2, $ish12B, $t0)]]], "issued_at_ms" => ($t0 + 1) * 1000, "retain_until_quarter" => $q];

  // Construct standalone forked branch B2 (m1 -> m2B_alt=[s4,s5] -> m3B_alt=[s4,s5,s6] -> m4B_alt=[s4,s5]) completely in PHP!
  $prop12BAlt = $mkProp(1, 2, 2, [$s4, $s5], $t0 + 2); $pd12BA = $propDig($prop12BAlt);
  $ish12BA = bin2hex(hash("sha256", "HUMOCO_IMPORT_STATE_V1" . $a32 . pack("P", 2) . "\x00" . pack("P", 0), true));
  $m2BAlt = ["revision" => 2, "threshold" => 2, "servers" => [$s4, $s5], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [["anchor_id" => $aid, "genesis_manifest" => $m1, "proposal" => $prop12BAlt, "imported_state_hash" => $ish12BA, "import_acks" => [$mkAck($syn4, $pd12BA, 2, $ish12BA, $t0), $mkAck($syn5, $pd12BA, 2, $ish12BA, $t0)], "commit_sigs" => [$mkCommitSig($syn4, $pd12BA, 2, $ish12BA, $t0), $mkCommitSig($syn5, $pd12BA, 2, $ish12BA, $t0)]]], "issued_at_ms" => ($t0 + 2) * 1000, "retain_until_quarter" => $q];
  $prop23BAlt = $mkProp(2, 3, 2, [$s4, $s5, $s6], $t0 + 2); $pd23BA = $propDig($prop23BAlt);
  $ish23BA = bin2hex(hash("sha256", "HUMOCO_IMPORT_STATE_V1" . $a32 . pack("P", 3) . "\x00" . pack("P", 0), true));
  $m3BAlt = ["revision" => 3, "threshold" => 2, "servers" => [$s4, $s5, $s6], "successors" => [], "authority" => $m1["authority"], "migration_chain" => array_merge($m2BAlt["migration_chain"], [["anchor_id" => $aid, "genesis_manifest" => null, "proposal" => $prop23BAlt, "imported_state_hash" => $ish23BA, "import_acks" => [$mkAck($syn4, $pd23BA, 3, $ish23BA, $t0), $mkAck($syn5, $pd23BA, 3, $ish23BA, $t0), $mkAck($syn6, $pd23BA, 3, $ish23BA, $t0)], "commit_sigs" => [$mkCommitSig($syn4, $pd23BA, 3, $ish23BA, $t0), $mkCommitSig($syn5, $pd23BA, 3, $ish23BA, $t0)]]]), "issued_at_ms" => ($t0 + 2) * 1000, "retain_until_quarter" => $q];
  $prop34BFin = $mkProp(3, 4, 2, [$s4, $s5], $t0 + 3); $pd34BF = $propDig($prop34BFin);
  $ish34BF = bin2hex(hash("sha256", "HUMOCO_IMPORT_STATE_V1" . $a32 . pack("P", 4) . "\x00" . pack("P", 0), true));
  $m4BAlt = ["revision" => 4, "threshold" => 2, "servers" => [$s4, $s5], "successors" => [], "authority" => $m1["authority"], "migration_chain" => array_merge($m3BAlt["migration_chain"], [["anchor_id" => $aid, "genesis_manifest" => null, "proposal" => $prop34BFin, "imported_state_hash" => $ish34BF, "import_acks" => [$mkAck($syn4, $pd34BF, 4, $ish34BF, $t0), $mkAck($syn5, $pd34BF, 4, $ish34BF, $t0)], "commit_sigs" => [$mkCommitSig($syn4, $pd34BF, 4, $ish34BF, $t0), $mkCommitSig($syn5, $pd34BF, 4, $ish34BF, $t0)]]]), "issued_at_ms" => ($t0 + 3) * 1000, "retain_until_quarter" => $q];
  $prop34BImp = $mkProp(3, 4, 3, [$s1, $s4, $s5, $s6], $t0 + 4); // pure growth adding s1 from m3BAlt (N=4 requires thr>=3)

  // 2. Finalize canonical m2A on u1 & u2
  $imp12AReq = json_encode(["anchor_id" => $aid, "active_manifest" => $m1, "proposal" => $prop12A, "snapshots" => [$pr12A["snapshot_export"], $mkSnap($syn4, 1, $pd12A, $t0)], "quorum_certificates" => []]);
  [, $i1A] = $post("$u1/sync.php?lock_import", $imp12AReq);
  [, $i2A] = $post("$u2/sync.php?lock_import", $imp12AReq);
  $ish12A = $i1A["import_ack"]["imported_state_hash"];
  $acks12A = [$i1A["import_ack"], $i2A["import_ack"], $mkAck($syn4, $pd12A, 2, $ish12A, $t0), $mkAck($syn5, $pd12A, 2, $ish12A, $t0)];
  [, $sc1A] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $prop12A, "imported_state_hash" => $ish12A, "import_acks" => $acks12A]));
  $m2A = ["revision" => 2, "threshold" => 3, "servers" => [$s1, $s2, $s4, $s5], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [["anchor_id" => $aid, "genesis_manifest" => $m1, "proposal" => $prop12A, "imported_state_hash" => $ish12A, "import_acks" => $acks12A, "commit_sigs" => [$sc1A["committee_signature"], $mkCommitSig($syn4, $pd12A, 2, $ish12A, $t0)]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m2A, "import_snapshots" => [$pr12A["snapshot_export"], $mkSnap($syn4, 1, $pd12A, $t0)], "import_quorum_certificates" => []]));
  $post("$u2/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m2A, "import_snapshots" => [$pr12A["snapshot_export"], $mkSnap($syn4, 1, $pd12A, $t0)], "import_quorum_certificates" => []]));

  // Test Case 1 (positive control): linear continuation m2A -> m3A MUST return 200
  $prop23A = $mkProp(2, 3, 3, [$s1, $s2, $s3, $s4, $s5], $t0); $pd23A = $propDig($prop23A);
  [, $pr23A1] = $post("$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop23A]));
  [, $pr23A2] = $post("$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop23A]));
  $imp23AReq = json_encode(["anchor_id" => $aid, "active_manifest" => $m2A, "proposal" => $prop23A, "snapshots" => [$pr23A1["snapshot_export"], $pr23A2["snapshot_export"], $mkSnap($syn4, 2, $pd23A, $t0)], "quorum_certificates" => []]);
  [, $i23A1] = $post("$u1/sync.php?lock_import", $imp23AReq);
  [, $i23A2] = $post("$u2/sync.php?lock_import", $imp23AReq);
  [, $i23A3] = $post("$u3/sync.php?lock_import", $imp23AReq);
  $ish23A = $i23A1["import_ack"]["imported_state_hash"];
  $acks23A = [$i23A1["import_ack"], $i23A2["import_ack"], $i23A3["import_ack"], $mkAck($syn4, $pd23A, 3, $ish23A, $t0), $mkAck($syn5, $pd23A, 3, $ish23A, $t0)];
  [, $sc23A1] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $prop23A, "imported_state_hash" => $ish23A, "import_acks" => $acks23A]));
  [, $sc23A2] = $post("$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $prop23A, "imported_state_hash" => $ish23A, "import_acks" => $acks23A]));
  $cert1A = ["anchor_id" => $aid, "genesis_manifest" => null, "proposal" => $prop23A, "imported_state_hash" => $ish23A, "import_acks" => $acks23A, "commit_sigs" => [$sc23A1["committee_signature"], $sc23A2["committee_signature"], $mkCommitSig($syn4, $pd23A, 3, $ish23A, $t0)]];
  $m3A = ["revision" => 3, "threshold" => 3, "servers" => [$s1, $s2, $s3, $s4, $s5], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [$m2A["migration_chain"][0], $cert1A], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  [$linCode, ] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m3A, "import_snapshots" => [$pr23A1["snapshot_export"], $pr23A2["snapshot_export"], $mkSnap($syn4, 2, $pd23A, $t0)], "import_quorum_certificates" => []]));

  // Test Case 2: finalize at rev 3 === exRev(3) where latest cert[1] matches cert1A but prefix cert[0] is cert0_B MUST return 409!
  $m3SameTailFork = ["revision" => 3, "threshold" => 3, "servers" => [$s1, $s2, $s3, $s4, $s5], "successors" => [], "authority" => $m1["authority"], "migration_chain" => [$m2B["migration_chain"][0], $cert1A], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  [$finEqTailForkCode, ] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m3SameTailFork]));

  // Test Case 3: lock_import at rev 3 -> to_rev 4 with conflicting cert[0] MUST return 409
  $pd34BI = $propDig($prop34BImp);
  [$impForkCode, ] = $post("$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid, "active_manifest" => $m3BAlt, "proposal" => $prop34BImp, "snapshots" => [$mkSnap($syn4, 3, $pd34BI, $t0), $mkSnap($syn5, 3, $pd34BI, $t0)], "quorum_certificates" => []]));

  // Test Case 4: finalize at rev 4 > exRev(3) with conflicting cert[0] MUST return 409
  [$finHigherForkCode, ] = $post("$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid, "new_manifest" => $m4BAlt]));

  echo json_encode([
    "imp_fork" => $impForkCode,
    "fin_higher_fork" => $finHigherForkCode,
    "lin_ok" => $linCode,
    "fin_eq_tail_fork" => $finEqTailForkCode,
  ]);
' "$B11_1_URL" "$B11_1_SK" "$B11_1_PK" "$B11_1_LP" "$B11_2_URL" "$B11_2_PK" "$B11_2_LP" "$B11_3_URL" "$B11_3_PK" "$B11_3_LP" "$QTR" "$B11_2_SK" "$B11_3_SK")"

assert_contains "$B12_OUT" '"imp_fork":409' "SYNC-S07-10: lock_import rejects forked migration_chain prefix (409)"
assert_contains "$B12_OUT" '"fin_higher_fork":409' "SYNC-S07-10: finalize rev > exRev rejects forked migration_chain prefix (409)"
assert_contains "$B12_OUT" '"lin_ok":200' "SYNC-S07-10: valid linear continuation m2A -> m3A succeeds (200)"
assert_contains "$B12_OUT" '"fin_eq_tail_fork":409' "SYNC-S07-10: finalize rev === exRev rejects forked prefix cert[0] even with matching latest cert[1] (409)"

echo ""
echo "=== Test 13: SYNC-S07-11 IPv4-mapped IPv6 & IPv6 /64 rate-limit normalization ==="
B13_OUT="$(php -r '
  require $argv[1];
  $base = $argv[2];
  $syncSec = static function (): void {
    $f = microtime(true) - floor(microtime(true));
    if ($f > 0.6) usleep((int)((1.02 - $f) * 1000000));
  };
  $mkPaths = static function (string $sub) use ($base): array {
    $d = "$base/$sub";
    $p = lock_paths($d);
    @mkdir($p["meta"], 0755, true);
    return $p;
  };

  // (a) IPv6 /64 prefix grouping: 60 calls across ::1..::3c exhausts 2001:db8:abcd:0001::/64; ::ffff::99 is blocked, distinct /64 is allowed
  $syncSec();
  $pA = $mkPaths("rl_a");
  for ($i = 1; $i <= 60; $i++) {
    $_SERVER["REMOTE_ADDR"] = sprintf("2001:db8:abcd:0001::%x", $i);
    if (!lock_ip_ratelimit_allow($pA, false)) throw new RuntimeException("unexpected throttle at $i");
  }
  $_SERVER["REMOTE_ADDR"] = "2001:db8:abcd:0001:ffff::99";
  $same64Allow = lock_ip_ratelimit_allow($pA, false);
  $_SERVER["REMOTE_ADDR"] = "2001:db8:abcd:0002::1";
  $other64Allow = lock_ip_ratelimit_allow($pA, false);

  // (b) IPv4-mapped IPv6 normalization: ::ffff:198.51.100.7 shares bucket with 198.51.100.7 (and uppercase ::FFFF:C633:6407 if inet_pton supports it)
  $syncSec();
  $pB = $mkPaths("rl_b");
  for ($i = 1; $i <= 60; $i++) {
    $_SERVER["REMOTE_ADDR"] = ($i % 2 === 0) ? "::ffff:198.51.100.7" : "::FFFF:c633:6407";
    if (!lock_ip_ratelimit_allow($pB, false)) throw new RuntimeException("unexpected mapped throttle at $i");
  }
  $_SERVER["REMOTE_ADDR"] = "198.51.100.7";
  $mappedV4Allow = lock_ip_ratelimit_allow($pB, false);

  // (c) ::1 loopback isolation from ::2
  $syncSec();
  $pC = $mkPaths("rl_c");
  for ($i = 1; $i <= 60; $i++) {
    $_SERVER["REMOTE_ADDR"] = "::1";
    if (!lock_ip_ratelimit_allow($pC, false)) throw new RuntimeException("unexpected ::1 throttle at $i");
  }
  $_SERVER["REMOTE_ADDR"] = "0:0:0:0:0:0:0:1";
  $loopAliasAllow = lock_ip_ratelimit_allow($pC, false);
  $_SERVER["REMOTE_ADDR"] = "::2";
  $nonLoopAllow = lock_ip_ratelimit_allow($pC, false);

  echo json_encode([
    "same64_allow" => $same64Allow,
    "other64_allow" => $other64Allow,
    "mapped_v4_allow" => $mappedV4Allow,
    "loop_alias_allow" => $loopAliasAllow,
    "non_loop_allow" => $nonLoopAllow,
  ]);
' "${ROOT_DIR}/php/lock_handler.php" "$TMP_DIR")"

assert_contains "$B13_OUT" '"same64_allow":false' "SYNC-S07-11: IPv6 addresses in same /64 share lock rate-limit bucket"
assert_contains "$B13_OUT" '"other64_allow":true' "SYNC-S07-11: IPv6 address in distinct /64 stays unthrottled"
assert_contains "$B13_OUT" '"mapped_v4_allow":false' "SYNC-S07-11: ::ffff:a.b.c.d shares lock rate-limit bucket with IPv4"
assert_contains "$B13_OUT" '"loop_alias_allow":false' "SYNC-S07-11: canonicalized ::1 shares bucket with 0:0:0:0:0:0:0:1"
assert_contains "$B13_OUT" '"non_loop_allow":true' "SYNC-S07-11: ::1 loopback stays isolated from ::2"

echo ""
echo "=== Test 14: SYNC-S09-07 & SYNC-S09-08 GC 9999-Q4, ConflictSeen write_seq=0, entries list & PUT ?lock_delegate status parity ==="
B14_GC_OUT="$(php -r '
  require $argv[1];
  $base = $argv[2] . "/b14_gc";
  $p = lock_paths($base);
  $b99 = str_repeat("aa", 32); $b20 = str_repeat("bb", 32);
  @mkdir($p["locks"] . "/9999-Q4/$b99", 0755, true);
  @mkdir($p["locks"] . "/2026-Q1/$b20", 0755, true);
  file_put_contents($p["locks"] . "/9999-Q4/$b99/" . str_repeat("11", 32) . ".lock", str_repeat("x", 701));
  file_put_contents($p["locks"] . "/2026-Q1/$b20/" . str_repeat("22", 32) . ".lock", str_repeat("y", 701));
  file_put_contents($p["meta"] . "/buckets/$b99.json", json_encode(["anchor_id" => str_repeat("01", 32), "retain_until_quarter" => 39999, "slots" => ["s1"], "conflicts" => []]));
  file_put_contents($p["meta"] . "/buckets/$b20.json", json_encode(["anchor_id" => str_repeat("02", 32), "retain_until_quarter" => 8104, "slots" => ["s2"], "conflicts" => []]));
  $purge9999 = lock_purge_after_secs(39999);
  $exp = (new DateTimeImmutable("1970-01-01 00:00:00", new DateTimeZone("UTC")))->setDate(10000, 1, 1)->setTime(0, 0, 0)->getTimestamp() + 30 * 86400;
  [$purgedB, ] = lock_run_gc($base, 1800000000);
  echo json_encode([
    "purge_match" => ($purge9999 === $exp),
    "purged_b" => $purgedB,
    "keep_9999" => is_dir($p["locks"] . "/9999-Q4/$b99"),
    "drop_2026q1" => !is_dir($p["locks"] . "/2026-Q1"),
  ]);
' "${ROOT_DIR}/php/lock_handler.php" "$TMP_DIR")"

assert_contains "$B14_GC_OUT" '"purge_match":true' "SYNC-S09-07: lock_purge_after_secs(39999) resolves 9999-Q4 without overflow exception"
assert_contains "$B14_GC_OUT" '"purged_b":1' "SYNC-S09-07: GC purges exactly the 1 expired bucket alongside 9999-Q4"
assert_contains "$B14_GC_OUT" '"keep_9999":true' "SYNC-S09-07: GC retains active 9999-Q4 directory"
assert_contains "$B14_GC_OUT" '"drop_2026q1":true' "SYNC-S09-07: GC prunes expired 2026-Q1 directory alongside 9999-Q4"

read -r B14_ADMIN_SK B14_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B14_OTHER_SK B14_OTHER_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B14_PORT="$(pick_free_port)"
B14_DOC="$TMP_DIR/b14_doc"
start_php_server "$B14_DOC" "$B14_ADMIN_PK" 500 2 "$B14_PORT" "$TMP_DIR/b14.log" 0
B14_URL="http://127.0.0.1:${B14_PORT}"
B14_LP="$(curl -sf "${B14_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B14_ANCHOR="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$B14_LP" --admin-pub "$B14_ADMIN_PK" --admin-sk "$B14_ADMIN_SK" --quarter "$QTR" --anchor-tag "b14-sync-s09" --variant anchor_id)"
[[ "$(issue_ticket "$B14_URL" "$B14_ADMIN_SK" "$B14_ADMIN_PK" "$B14_ANCHOR" "$QTR" "$TMP_DIR/b14_ticket.json")" == "200" ]] || fail "B14 ticket issue failed"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$B14_LP" --admin-pub "$B14_ADMIN_PK" --admin-sk "$B14_ADMIN_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/b14_ticket.json" --anchor-tag "b14-sync-s09" --variant "entry0" > "$TMP_DIR/b14_sample.json"

B14_HTTP_OUT="$(php -r '
  require $argv[8];
  $u = $argv[1]; $doc = $argv[2]; $ask = $argv[3]; $apk = $argv[4]; $opk = $argv[5]; $lp = $argv[6]; $q = (int)$argv[7];
  $sample = json_decode(file_get_contents($argv[9]), true);
  $req = static function (string $method, string $url, string $body, array $hdrs = []): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => array_merge(["Content-Type: application/json"], $hdrs), CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $adminReq = static function (string $method, string $channel, string $body) use ($u, $ask, $apk, $req): array {
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $domain = ($method === "PUT" && $channel === "lock_delegate") ? "HUMOCO-DROP-ADMIN-V1\nPUT_LOCK_DELEGATE" : "HUMOCO-DROP-REQ-V1\n{$method}\n{$channel}";
    $hdrs = [
      "X-Drop-Pubkey: $apk",
      "X-Drop-Timestamp: $ts",
      "X-Drop-Nonce: $nonce",
      "X-Drop-Signature: " . bin2hex(sodium_crypto_sign_detached("{$domain}\n{$ts}\n{$nonce}\n" . hash("sha256", $body), hex2bin($ask) . hex2bin($apk))),
    ];
    return $req($method, "$u/sync.php?$channel", $body, $hdrs);
  };

  $aHex = $sample["anchor_id"]; $a32 = hex2bin($aHex);
  $bHex = $sample["bucket"]; $b32 = hex2bin($bHex);
  $rnHex = $sample["recipient_nonce"]; $rn32 = hex2bin($rnHex);
  $entryHex = $sample["entries"][0];
  $parsedEntry = lock_parse_entry($entryHex);
  if ($parsedEntry === null) throw new RuntimeException("sample entry failed lock_parse_entry");
  $slot = $parsedEntry["slot"];
  $childLock = $parsedEntry["childLock"];

  // (a) Non-list entries object {"a": ...} MUST return 400 (NOT 200!)
  [$assocCode, $assocBody] = $req("POST", "$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => $rnHex,
    "entries" => ["a" => $entryHex], "manifest" => $sample["manifest"], "genesis_ticket" => $sample["genesis_ticket"], "known_head_receipt" => null,
  ]));

  // (b) Sign synthetic ConflictSeen(write_seq=0) and FirstWrite(write_seq=0) receipts using server lock key
  $lk = lock_load_or_init_keys($doc . "/humoco_sync_data");
  $lockSkBin = $lk["sk64"]; $lockPkBin = $lk["pk32"];
  $mkRcpt = static function (string $kind, int $kb, int $ws) use ($lockSkBin, $lockPkBin, $b32, $slot, $childLock, $rn32, $q): array {
    $eh = hash("sha3-256", "ENTRY", true); $bh = str_repeat("\x55", 32);
    $pre = "HUMOCO_LOCK_RECEIPT_V1" . chr($kb) . $lockPkBin . $b32 . $slot . $childLock . $eh . pack("v", $q) . pack("P", 1) . pack("P", $ws) . $bh . $rn32;
    return [
      "kind" => $kind, "lock_pub" => bin2hex($lockPkBin), "bucket" => bin2hex($b32),
      "slot" => bin2hex($slot), "child_lock" => bin2hex($childLock), "entry_hash" => bin2hex($eh),
      "retain_until_quarter" => $q, "manifest_revision" => 1, "write_seq" => $ws, "bucket_head" => bin2hex($bh),
      "recipient_nonce" => bin2hex($rn32), "sig" => bin2hex(sodium_crypto_sign_detached(hash("sha256", $pre, true), $lockSkBin)),
    ];
  };
  // Known head receipt on absent/cold bucket triggers 409 bucket_self_frozen for ConflictSeen write_seq=0,
  // while FirstWrite write_seq=0 remains 401
  $rcptFirstZero = $mkRcpt("first_write", 0, 0);
  [$fwZeroCode, $fwZeroBody] = $req("POST", "$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => $rnHex,
    "entries" => [$entryHex], "manifest" => $sample["manifest"], "genesis_ticket" => $sample["genesis_ticket"], "known_head_receipt" => $rcptFirstZero,
  ]));
  $rcptConflictZero = $mkRcpt("conflict_seen", 1, 0);
  [$csZeroCode, $csZeroBody] = $req("POST", "$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => $rnHex,
    "entries" => [$entryHex], "manifest" => $sample["manifest"], "genesis_ticket" => $sample["genesis_ticket"], "known_head_receipt" => $rcptConflictZero,
  ]));

  // (c) PUT ?lock_delegate status parity (403 mismatched admin_pub, 400 uppercase/malformed sig, 401 wrong hex sig)
  $ia = time(); $wu = "https://example.invalid/sync.php"; $ru = "https://example.invalid/humoco_sync_data";
  $delBadAdmin = json_encode([
    "admin_pub" => $opk, "lock_pub" => $lp, "write_url" => $wu, "read_url" => $ru, "issued_at" => $ia,
    "sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$opk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))),
  ]);
  [$del403Code, ] = $adminReq("PUT", "lock_delegate", $delBadAdmin);

  $validDelSig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk)));
  $delUpperSig = json_encode(["admin_pub" => $apk, "lock_pub" => $lp, "write_url" => $wu, "read_url" => $ru, "issued_at" => $ia, "sig" => strtoupper($validDelSig)]);
  [$del400Code, ] = $adminReq("PUT", "lock_delegate", $delUpperSig);

  $wrongSig = str_repeat("ab", 64);
  $delWrongSig = json_encode(["admin_pub" => $apk, "lock_pub" => $lp, "write_url" => $wu, "read_url" => $ru, "issued_at" => $ia, "sig" => $wrongSig]);
  [$del401Code, ] = $adminReq("PUT", "lock_delegate", $delWrongSig);

  echo json_encode([
    "assoc_code" => $assocCode,
    "cs_zero_code" => $csZeroCode,
    "cs_zero_err" => $csZeroBody["error"] ?? "",
    "fw_zero_code" => $fwZeroCode,
    "del_403_code" => $del403Code,
    "del_400_code" => $del400Code,
    "del_401_code" => $del401Code,
  ]);
' "$B14_URL" "$B14_DOC" "$B14_ADMIN_SK" "$B14_ADMIN_PK" "$B14_OTHER_PK" "$B14_LP" "$QTR" "${ROOT_DIR}/php/lock_handler.php" "$TMP_DIR/b14_sample.json")"

stop_php_server

assert_contains "$B14_HTTP_OUT" '"assoc_code":400' "SYNC-S09-08: POST ?lock rejects associative JSON object for entries with 400"
assert_contains "$B14_HTTP_OUT" '"cs_zero_code":409' "SYNC-S09-08: ConflictSeen receipt with write_seq=0 triggers 409 on absent bucket"
assert_contains "$B14_HTTP_OUT" '"cs_zero_err":"bucket_self_frozen"' "SYNC-S09-08: ConflictSeen write_seq=0 returns bucket_self_frozen"
assert_contains "$B14_HTTP_OUT" '"fw_zero_code":401' "SYNC-S09-08: FirstWrite receipt with write_seq=0 remains rejected with 401"
assert_contains "$B14_HTTP_OUT" '"del_403_code":403' "SYNC-S09-08: PUT ?lock_delegate returns 403 on mismatched admin_pub"
assert_contains "$B14_HTTP_OUT" '"del_400_code":400' "SYNC-S09-08: PUT ?lock_delegate returns 400 on uppercase/non-canonical sig"
assert_contains "$B14_HTTP_OUT" '"del_401_code":401' "SYNC-S09-08: PUT ?lock_delegate returns 401 on wrong valid-hex sig"

echo ""
echo "=== Test 15: SYNC-S09-09 Cryptographic ticket/receipt/chain verification, output_branch=1 split-change spend & static .lock ETag/304/405 ==="
read -r B15_ADMIN_SK B15_ADMIN_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B15_PORT="$(pick_free_port)"
B15_DOC="$TMP_DIR/b15_doc"
start_php_server "$B15_DOC" "$B15_ADMIN_PK" 500 2 "$B15_PORT" "$TMP_DIR/b15.log" 0
B15_URL="http://127.0.0.1:${B15_PORT}"
B15_LP="$(curl -sf "${B15_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

B15_OUT="$(php -r '
  require $argv[6];
  $u = $argv[1]; $ask = $argv[2]; $apk = $argv[3]; $lp = $argv[4]; $q = (int)$argv[5];
  $post = static function (string $url, string $body, array $hdrs = []): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_HTTPHEADER => array_merge(["Content-Type: application/json"], $hdrs), CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $cKp = sodium_crypto_sign_seed_keypair(hash("sha256", "B15_CREATOR", true));
  $cSk = sodium_crypto_sign_secretkey($cKp); $cPk = sodium_crypto_sign_publickey($cKp);
  $s0Kp = sodium_crypto_sign_seed_keypair(hash("sha256", "B15_S0", true));
  $s0Sk = sodium_crypto_sign_secretkey($s0Kp); $s0Pk = sodium_crypto_sign_publickey($s0Kp);
  $r1Kp = sodium_crypto_sign_seed_keypair(hash("sha256", "B15_R1", true));
  $r1Sk = sodium_crypto_sign_secretkey($r1Kp); $r1Pk = sodium_crypto_sign_publickey($r1Kp);
  $c1Kp = sodium_crypto_sign_seed_keypair(hash("sha256", "B15_C1", true));
  $c1Sk = sodium_crypto_sign_secretkey($c1Kp); $c1Pk = sodium_crypto_sign_publickey($c1Kp);

  $sBin = hex2bin($apk) . hex2bin($lp) . "\x00";
  $ms = 1794916800000;
  $wu15 = "$u/sync.php"; $ru15 = "$u/humoco_sync_data"; $ia15 = 1794916800;
  $lsig15 = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu15}\n{$ru15}\n{$ia15}", hex2bin($ask) . hex2bin($apk)));
  $manifest = [
    "revision" => 1, "threshold" => 1,
    "servers" => [["write_url" => $wu15, "read_url" => $ru15, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia15, "locator_sig" => $lsig15, "nominated_by" => "creator"]],
    "successors" => [], "authority" => ["creator_mig_pub" => bin2hex($cPk), "cosigner_mig_pubs" => []],
    "migration_chain" => [], "issued_at_ms" => $ms, "retain_until_quarter" => $q,
  ];
  $a32 = hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x01\x01" . $sBin . pack("v", 0) . $cPk . "\x00" . pack("P", $ms) . pack("v", $q), true);
  $aHex = bin2hex($a32);
  $lpBin = hex2bin($lp);
  $b32 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . $a32 . $lpBin, true);
  $bHex = bin2hex($b32);

  $tBody = json_encode(["anchor_id" => $aHex, "retain_until_quarter" => $q, "pow_timestamp" => null, "pow_nonce" => null]);
  $ts = time(); $nonce = bin2hex(random_bytes(16));
  $tSig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $tBody), hex2bin($ask) . hex2bin($apk)));
  [$tc, $tResp] = $post("$u/sync.php?lock_ticket", $tBody, ["X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $tSig"]);
  $ticket = $tResp["ticket"] ?? [];
  $tDig = hash("sha256", "HUMOCO_GENESIS_TICKET_V1" . $a32 . pack("v", (int)$ticket["retain_until_quarter"]) . pack("P", (int)$ticket["issued_at"]) . $lpBin . "\x00", true);
  $ticketSigOk = ($tc === 200) && sodium_crypto_sign_verify_detached(hex2bin($ticket["sig"]), $tDig, $lpBin);

  $mkEntry = static function (string $dsTag, string $parentSlot, int $ob, int $depth, string $childLock, string $senderSk, string $senderPk, string $recvHash, ?string $chgHash, ?string $rootSk) use ($a32): array {
    $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . $dsTag, true);
    $hasChg = $chgHash !== null ? 1 : 0; $chg32 = $chgHash ?? str_repeat("\0", 32);
    $cDig = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . $parentSlot . chr($ob) . pack("V", $depth) . $childLock . $senderPk . $recvHash . chr($hasChg) . $chg32, true);
    $cSig = sodium_crypto_sign_detached($cDig, $senderSk);
    $hasRoot = $depth === 0 ? 1 : 0;
    $rootSig = $depth === 0 ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . $senderPk, true), $rootSk) : str_repeat("\0", 64);
    $pn = 0; $powPre = "HUMOCO_LOCK_POW_V1" . $slot . $childLock . pack("V", $depth);
    while (true) {
      $pnLe = pack("P", $pn);
      if (ord(hash("sha256", $powPre . $pnLe, true)[0]) === 0) break;
      $pn++;
    }
    $wire = "HMLK\x01" . $slot . $parentSlot . chr($ob) . pack("V", $depth) . $childLock . $senderPk . $recvHash . chr($hasChg) . $chg32 . $cSig . chr($hasRoot) . $rootSig . str_repeat("\x5A", 361) . $pnLe;
    $eh = hash("sha256", "HUMOCO_LOCK_ENTRY_V1" . substr($wire, 0, 693), true);
    return ["slot" => $slot, "eh" => $eh, "hex" => bin2hex($wire), "wire" => $wire];
  };

  $sinkHash = str_repeat("\x99", 32);
  $r1Hash = hash("sha3-256", $r1Pk, true); $c1Hash = hash("sha3-256", $c1Pk, true);
  $eRoot = $mkEntry(str_repeat("\x10", 32), str_repeat("\0", 32), 0, 0, str_repeat("\xA0", 32), $s0Sk, $s0Pk, $r1Hash, $c1Hash, $cSk);
  $eB0 = $mkEntry(str_repeat("\x20", 32), $eRoot["slot"], 0, 1, str_repeat("\xB0", 32), $r1Sk, $r1Pk, $sinkHash, null, null);
  $eIllegalChg = $mkEntry(str_repeat("\x21", 32), $eB0["slot"], 1, 2, str_repeat("\xB1", 32), $c1Sk, $c1Pk, $sinkHash, null, null);
  $eB1 = $mkEntry(str_repeat("\x30", 32), $eRoot["slot"], 1, 1, str_repeat("\xC0", 32), $c1Sk, $c1Pk, $r1Hash, null, null);
  $eConflictB1 = $mkEntry(str_repeat("\x30", 32), $eRoot["slot"], 1, 1, str_repeat("\xC1", 32), $c1Sk, $c1Pk, $r1Hash, null, null);

  $rn1 = random_bytes(32);
  [$b1Code, $b1Resp] = $post("$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => bin2hex($rn1),
    "entries" => [$eRoot["hex"], $eB0["hex"]], "manifest" => $manifest, "genesis_ticket" => $ticket, "known_head_receipt" => null,
  ]));
  $head0 = hash("sha256", "HUMOCO_BUCKET_INIT_V1" . $b32 . pack("v", $q), true);
  $head1 = hash("sha256", "HUMOCO_BUCKET_STEP_V1" . $head0 . pack("P", 1) . $eRoot["slot"] . $eRoot["eh"], true);
  $head2 = hash("sha256", "HUMOCO_BUCKET_STEP_V1" . $head1 . pack("P", 2) . $eB0["slot"] . $eB0["eh"], true);
  $r1SigsOk = ($b1Code === 200) && count($b1Resp["receipts"] ?? []) === 2
    && lock_verify_receipt($b1Resp["receipts"][0], $lpBin, $b32)
    && lock_verify_receipt($b1Resp["receipts"][1], $lpBin, $b32)
    && ($b1Resp["receipts"][0]["bucket_head"] ?? "") === bin2hex($head1)
    && ($b1Resp["receipts"][1]["bucket_head"] ?? "") === bin2hex($head2);

  // output_branch=1 on child with no change_pubkey_hash -> 422
  [$illCode, ] = $post("$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)),
    "entries" => [$eIllegalChg["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $b1Resp["receipts"][1],
  ]));

  // Valid output_branch=1 change spend -> write_seq=3 + verified receipt & bucket_head
  [$b2Code, $b2Resp] = $post("$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)),
    "entries" => [$eB1["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $b1Resp["receipts"][1],
  ]));
  $head3 = hash("sha256", "HUMOCO_BUCKET_STEP_V1" . $head2 . pack("P", 3) . $eB1["slot"] . $eB1["eh"], true);
  $b1Ok = ($b2Code === 200) && count($b2Resp["receipts"] ?? []) === 1
    && lock_verify_receipt($b2Resp["receipts"][0], $lpBin, $b32)
    && ($b2Resp["receipts"][0]["write_seq"] ?? 0) === 3
    && ($b2Resp["receipts"][0]["bucket_head"] ?? "") === bin2hex($head3);

  // Double-spend on branch=1 slot -> verified ConflictSeen receipt & competing_entry
  [$cfCode, $cfResp] = $post("$u/sync.php?lock", json_encode([
    "anchor_id" => $aHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)),
    "entries" => [$eConflictB1["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $b2Resp["receipts"][0],
  ]));
  $cfOk = ($cfCode === 200) && ($cfResp["status"] ?? "") === "conflict"
    && ($cfResp["conflict"]["competing_entry"] ?? "") === $eB1["hex"]
    && ($cfResp["conflict"]["receipt"]["kind"] ?? "") === "conflict_seen"
    && lock_verify_receipt($cfResp["conflict"]["receipt"], $lpBin, $b32);

  // Static .lock ETag / Cache-Control: immutable / 304 / POST 405
  $qStr = lock_format_quarter($q);
  $fIdHex = hash("sha256", "HUMOCO_SYNC_FILE_V1" . $eB1["slot"] . $lpBin);
  $staticUrl = "$u/humoco_sync_data/locks/$qStr/$bHex/$fIdHex.lock";
  $ch = curl_init($staticUrl);
  curl_setopt_array($ch, [CURLOPT_HEADER => true, CURLOPT_RETURNTRANSFER => true]);
  $rawStatic = curl_exec($ch);
  $sCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
  $hLen = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
  curl_close($ch);
  $hdrs = strtolower(substr($rawStatic, 0, $hLen));
  $body = substr($rawStatic, $hLen);
  preg_match("/^etag:\s*(.+)$/mi", substr($rawStatic, 0, $hLen), $em);
  $etag = isset($em[1]) ? trim($em[1]) : "";
  $ch304 = curl_init($staticUrl);
  curl_setopt_array($ch304, [CURLOPT_HTTPHEADER => ["If-None-Match: $etag"], CURLOPT_RETURNTRANSFER => true]);
  curl_exec($ch304); $code304 = curl_getinfo($ch304, CURLINFO_HTTP_CODE); curl_close($ch304);
  [$code405, ] = $post($staticUrl, "");

  echo json_encode([
    "ticket_sig_ok" => $ticketSigOk,
    "r1_sigs_ok" => $r1SigsOk,
    "ill_chg_code" => $illCode,
    "b1_ok" => $b1Ok,
    "cf_ok" => $cfOk,
    "static_match" => ($sCode === 200 && $body === $eB1["wire"] && str_contains($hdrs, "immutable") && $etag !== ""),
    "static_304" => $code304,
    "static_405" => $code405,
  ]);
' "$B15_URL" "$B15_ADMIN_SK" "$B15_ADMIN_PK" "$B15_LP" "$QTR" "${ROOT_DIR}/php/lock_handler.php")"

stop_php_server

assert_contains "$B15_OUT" '"ticket_sig_ok":true' "SYNC-S09-09: PHP ?lock_ticket GenesisTicket.sig verifies cryptographically"
assert_contains "$B15_OUT" '"r1_sigs_ok":true' "SYNC-S09-09: PHP FirstWrite LockReceipt sigs & bucket_head chain verify"
assert_contains "$B15_OUT" '"ill_chg_code":422' "SYNC-S09-09: PHP rejects output_branch=1 when parent change_pubkey_hash=None (422)"
assert_contains "$B15_OUT" '"b1_ok":true' "SYNC-S09-09: PHP valid output_branch=1 change spend advances write_seq=3 & head3"
assert_contains "$B15_OUT" '"cf_ok":true' "SYNC-S09-09: PHP ConflictSeen receipt sig & competing_entry match on branch=1"
assert_contains "$B15_OUT" '"static_match":true' "SYNC-S09-09: PHP static .lock returns exact 701B bytes with ETag & immutable"
assert_contains "$B15_OUT" '"static_304":304' "SYNC-S09-09: PHP static .lock honors If-None-Match (304)"
assert_contains "$B15_OUT" '"static_405":405' "SYNC-S09-09: PHP static .lock rejects POST with 405"

echo ""
echo "=== Test 16: SYNC-S09-10..12 3-Phase Rotation Parity, Timelock, 30d Takeover, HolderStandby, Union QC/Conflicts & 410 Gone ==="
read -r B16A_SK B16A_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B16B_SK B16B_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B16C_SK B16C_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r B16D_SK B16D_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B16A_PORT="$(pick_free_port)"
B16B_PORT=$((B16A_PORT + 1)); while (echo >/dev/tcp/127.0.0.1/"$B16B_PORT") 2>/dev/null; do B16B_PORT=$((B16B_PORT + 1)); done
B16C_PORT=$((B16B_PORT + 1)); while (echo >/dev/tcp/127.0.0.1/"$B16C_PORT") 2>/dev/null; do B16C_PORT=$((B16C_PORT + 1)); done
B16D_PORT=$((B16C_PORT + 1)); while (echo >/dev/tcp/127.0.0.1/"$B16D_PORT") 2>/dev/null; do B16D_PORT=$((B16D_PORT + 1)); done
B16A_DOC="$TMP_DIR/b16a_doc"; B16B_DOC="$TMP_DIR/b16b_doc"; B16C_DOC="$TMP_DIR/b16c_doc"; B16D_DOC="$TMP_DIR/b16d_doc"
start_php_server "$B16A_DOC" "$B16A_PK" 500 1 "$B16A_PORT" "$TMP_DIR/b16a.log" 259200; B16A_PID="$PHP_PID"; PHP_PID=""
start_php_server "$B16B_DOC" "$B16B_PK" 500 1 "$B16B_PORT" "$TMP_DIR/b16b.log" 259200; B16B_PID="$PHP_PID"; PHP_PID=""
start_php_server "$B16C_DOC" "$B16C_PK" 500 1 "$B16C_PORT" "$TMP_DIR/b16c.log" 0;      B16C_PID="$PHP_PID"; PHP_PID=""
start_php_server "$B16D_DOC" "$B16D_PK" 500 1 "$B16D_PORT" "$TMP_DIR/b16d.log" 0;      B16D_PID="$PHP_PID"; PHP_PID=""
cleanup_b16() {
  for xp in "${B16A_PID:-}" "${B16B_PID:-}" "${B16C_PID:-}" "${B16D_PID:-}"; do
    if [[ -n "$xp" ]] && kill -0 "$xp" 2>/dev/null; then
      kill "$xp" 2>/dev/null || true
      wait "$xp" 2>/dev/null || true
    fi
  done
  cleanup_b11
}
trap cleanup_b16 EXIT

# Set pre_freeze_ttl_secs = 2 on B16A to verify lazy TTL auto-expiry deterministically
php -r '
  $c = file_get_contents($argv[1]);
  $c = str_replace("'\''proposal_timelock_secs'\'' => 259200,", "'\''pre_freeze_ttl_secs'\'' => 2,\n        '\''proposal_timelock_secs'\'' => 259200,", $c);
  file_put_contents($argv[1], $c);
' "$B16A_DOC/config.php"

B16A_URL="http://127.0.0.1:${B16A_PORT}"; B16B_URL="http://127.0.0.1:${B16B_PORT}"
B16C_URL="http://127.0.0.1:${B16C_PORT}"; B16D_URL="http://127.0.0.1:${B16D_PORT}"
B16A_LP="$(curl -sf "${B16A_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B16B_LP="$(curl -sf "${B16B_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B16C_LP="$(curl -sf "${B16C_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B16D_LP="$(curl -sf "${B16D_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"

B16_OUT="$(php -r '
  require $argv[13];
  $uA = $argv[1]; $skA = $argv[2]; $pkA = $argv[3]; $lpA = $argv[4]; $docA = $argv[5];
  $uB = $argv[6]; $pkB = $argv[7]; $lpB = $argv[8];
  $uC = $argv[9]; $skC = $argv[10]; $pkC = $argv[11]; $lpC = $argv[12];
  $uD = $argv[14]; $skD = $argv[15]; $pkD = $argv[16]; $lpD = $argv[17]; $docD = $argv[18];
  $q = (int)$argv[19]; $skB = $argv[20];

  $req = static function (string $method, string $url, string $body = "", array $hdrs = []): array {
    $ch = curl_init($url);
    $opts = [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => array_merge(["Content-Type: application/json"], $hdrs)];
    if ($body !== "" || $method === "POST" || $method === "PUT") $opts[CURLOPT_POSTFIELDS] = $body;
    curl_setopt_array($ch, $opts);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $post = static fn(string $u, string $b, array $h = []) => $req("POST", $u, $b, $h);
  $issueT = static function (string $u, string $sk, string $pk, string $aHex, int $q) use ($post): array {
    $body = json_encode(["anchor_id" => $aHex, "retain_until_quarter" => $q, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $msg = "HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $body);
    $sig = bin2hex(sodium_crypto_sign_detached($msg, hex2bin($sk) . hex2bin($pk)));
    [$c, $j] = $post("$u/sync.php?lock_ticket", $body, ["X-Drop-Pubkey: $pk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $sig"]);
    if ($c !== 200) throw new RuntimeException("ticket failed on $u: $c " . json_encode($j));
    return $j["ticket"];
  };
  $kp = static function (string $seed): array {
    $k = sodium_crypto_sign_seed_keypair(hash("sha256", $seed, true));
    return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))];
  };
  [$cSk, $cPk, $cHex] = $kp("B16_CREATOR");
  [$gSk, $gPk, $gHex] = $kp("B16_GUARANTOR0");
  $mkSrv = static function (string $u, string $ask, string $ap, string $lp, mixed $nom = "creator"): array {
    $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ap}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($ap)));
    return [
      "write_url" => $wu, "read_url" => $ru, "admin_pub" => $ap, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => $nom,
    ];
  };
  $encSrv = static function (array $s): string {
    $nb = ($s["nominated_by"] === "creator") ? "\x00" : ("\x01" . chr((int)$s["nominated_by"]["cosigner"]));
    return hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . $nb;
  };
  $mkMan = static function (array $srvs, array $succs, int $thr, array $gPubs, int $issuedMs) use ($cHex, $q, $encSrv): array {
    $sb = ""; foreach ($srvs as $s) $sb .= $encSrv($s);
    $sub = ""; foreach ($succs as $s) $sub .= $encSrv($s);
    $gb = ""; foreach ($gPubs as $gp) $gb .= hex2bin($gp);
    $aid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . chr($thr) . chr(count($srvs)) . $sb . pack("v", count($succs)) . $sub . hex2bin($cHex) . chr(count($gPubs)) . $gb . pack("P", $issuedMs) . pack("v", $q), true));
    $m = ["revision" => 1, "threshold" => $thr, "servers" => $srvs, "successors" => $succs, "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => $gPubs], "migration_chain" => [], "issued_at_ms" => $issuedMs, "retain_until_quarter" => $q];
    return [$aid, $m];
  };
  $propDigest = static function (array $p) use ($encSrv): string {
    $sb = ""; foreach ($p["new_servers"] as $s) $sb .= $encSrv($s);
    $sub = ""; foreach ($p["new_successors"] as $s) $sub .= $encSrv($s);
    $k = $p["initiator"]["kind"];
    $ib = ($k === "creator") ? "\x00" : (($k === "cosigner") ? ("\x01" . chr((int)$p["initiator"]["cosigner_index"])) : "\x02");
    return hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($p["anchor_id"]) . pack("P", $p["from_rev"]) . pack("P", $p["to_rev"]) . chr($p["new_threshold"]) . chr(count($p["new_servers"])) . $sb . pack("v", count($p["new_successors"])) . $sub . pack("v", $p["retain_until_quarter"]) . pack("P", $p["proposed_at"]) . $ib, true);
  };
  $mkProp = static function (string $aid, int $from, int $to, int $thr, array $srvs, array $succs, int $ts, array $init, ?string $pSk, array $cosigs = []) use ($q, $propDigest): array {
    $p = ["anchor_id" => $aid, "from_rev" => $from, "to_rev" => $to, "new_threshold" => $thr, "new_servers" => $srvs, "new_successors" => $succs, "retain_until_quarter" => $q, "proposed_at" => $ts, "initiator" => $init, "proposer_sig" => null, "cosigner_cosigs" => []];
    $dig = $propDigest($p);
    if ($pSk !== null) $p["proposer_sig"] = bin2hex(sodium_crypto_sign_detached($dig, $pSk));
    foreach ($cosigs as [$idx, $sk]) $p["cosigner_cosigs"][] = ["cosigner_index" => $idx, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $sk))];
    return [$p, $dig];
  };
  $mkEntry = static function (string $aid, string $tag, string $pSlot, int $ob, int $depth, string $cl, string $sSk, string $sPk, string $rHash, ?string $chgHash, ?string $rootSk): array {
    $a32 = hex2bin($aid);
    $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . $tag, true);
    $hasChg = $chgHash !== null ? 1 : 0; $c32 = $chgHash ?? str_repeat("\0", 32);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . $pSlot . chr($ob) . pack("V", $depth) . $cl . $sPk . $rHash . chr($hasChg) . $c32, true);
    $cs = sodium_crypto_sign_detached($cd, $sSk);
    $hr = ($depth === 0) ? 1 : 0;
    $rs = ($depth === 0) ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . $sPk, true), $rootSk) : str_repeat("\0", 64);
    $n = 0; $pre = "HUMOCO_LOCK_POW_V1" . $slot . $cl . pack("V", $depth);
    while (true) { if (ord(hash("sha256", $pre . pack("P", $n), true)[0]) === 0) break; $n++; }
    $wire = "HMLK\x01" . $slot . $pSlot . chr($ob) . pack("V", $depth) . $cl . $sPk . $rHash . chr($hasChg) . $c32 . $cs . chr($hr) . $rs . str_repeat("\x66", 361) . pack("P", $n);
    return ["slot" => $slot, "eh" => hash("sha256", "HUMOCO_LOCK_ENTRY_V1" . substr($wire, 0, 693), true), "hex" => bin2hex($wire), "wire" => $wire];
  };
  $mkSyn = static function (string $lbl, mixed $nom = "creator") use ($kp): array {
    [$ask, $apk, $ahex] = $kp("B16_SA_$lbl");
    [$lsk, $lpk, $lhex] = $kp("B16_SL_$lbl");
    $wu = "http://127.0.0.1:19/sync.php"; $ru = "http://127.0.0.1:19/d"; $ia = 1794916800;
    $lsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$ahex}\n{$lhex}\n{$wu}\n{$ru}\n{$ia}", $ask));
    return ["srv" => ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $ahex, "lock_pub" => $lhex, "locator_issued_at" => $ia, "locator_sig" => $lsig, "nominated_by" => $nom], "sk" => $lsk, "lp" => $lhex];
  };

  $sA = $mkSrv($uA, $skA, $pkA, $lpA, "creator"); $sB = $mkSrv($uB, $skB, $pkB, $lpB, "creator");
  $sC = $mkSrv($uC, $skC, $pkC, $lpC, "creator"); $sD = $mkSrv($uD, $skD, $pkD, $lpD, "creator");
  $syn1 = $mkSyn("S1", ["cosigner" => 0]); $syn2 = $mkSyn("S2", ["cosigner" => 0]); $syn3 = $mkSyn("S3", "creator");
  $sBg = $mkSrv($uB, $skB, $pkB, $lpB, ["cosigner" => 0]);

  $t0 = time() - 10;
  [$r0Sk, $r0Pk] = $kp("B16_R0"); [$r1Sk, $r1Pk] = $kp("B16_R1"); [$r2Sk, $r2Pk] = $kp("B16_R2"); [$r3Sk, $r3Pk] = $kp("B16_R3");
  $r1Hash = hash("sha3-256", $r1Pk, true); $r2Hash = hash("sha3-256", $r2Pk, true); $r3Hash = hash("sha3-256", $r3Pk, true);

  // 1) SYNC-S09-10: Cold SelfFrozen tombstone + pre_freeze -> 409 and ZERO rotation/anchor metadata leak!
  [$aidSf, $mSf] = $mkMan([$sA], [], 1, [], $t0 * 1000);
  $bSfHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidSf) . hex2bin($lpA));
  $tSf = $issueT($uA, $skA, $pkA, $aidSf, $q);
  $eSf = $mkEntry($aidSf, str_repeat("\x11", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x12", 32), $r0Sk, $r0Pk, $r1Hash, null, $cSk);
  [, $bSfRes] = $post("$uA/sync.php?lock", json_encode(["anchor_id" => $aidSf, "bucket" => $bSfHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eSf["hex"]], "manifest" => $mSf, "genesis_ticket" => $tSf, "known_head_receipt" => null]));
  $krSf = $bSfRes["receipts"][0];
  @unlink("$docA/humoco_sync_data/.locks_meta/buckets/$bSfHex.json");
  @unlink("$docA/humoco_sync_data/.locks_meta/rotations/$aidSf.json");
  @unlink("$docA/humoco_sync_data/anchors/$aidSf.bin");
  [$rbSfCode, ] = $post("$uA/sync.php?lock", json_encode(["anchor_id" => $aidSf, "bucket" => $bSfHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eSf["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $krSf]));
  [$pfSfCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "pre_freeze", "anchor_id" => $aidSf, "current_manifest" => $mSf]));
  $pfSfRotExists = file_exists("$docA/humoco_sync_data/.locks_meta/rotations/$aidSf.json");
  $pfSfAncExists = file_exists("$docA/humoco_sync_data/anchors/$aidSf.bin");

  // 2) SYNC-S09-12 pre_freeze TTL lazy expiry (pre_freeze_ttl_secs=2)
  [$aidTtl, $mTtl] = $mkMan([$sA], [], 1, [], ($t0 + 1) * 1000);
  $bTtlHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidTtl) . hex2bin($lpA));
  $tTtl = $issueT($uA, $skA, $pkA, $aidTtl, $q);
  $eTtl0 = $mkEntry($aidTtl, str_repeat("\x21", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x22", 32), $r0Sk, $r0Pk, $r1Hash, null, $cSk);
  $eTtl1 = $mkEntry($aidTtl, str_repeat("\x23", 32), $eTtl0["slot"], 0, 1, str_repeat("\x24", 32), $r1Sk, $r1Pk, $r2Hash, null, null);
  $post("$uA/sync.php?lock", json_encode(["anchor_id" => $aidTtl, "bucket" => $bTtlHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eTtl0["hex"]], "manifest" => $mTtl, "genesis_ticket" => $tTtl, "known_head_receipt" => null]));
  [$pfTtl1, $pfTtlRes1] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "pre_freeze", "anchor_id" => $aidTtl]));
  [$pfTtlIdem, $pfTtlRes2] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "pre_freeze", "anchor_id" => $aidTtl]));
  [$blkPre, $blkPreB] = $post("$uA/sync.php?lock", json_encode(["anchor_id" => $aidTtl, "bucket" => $bTtlHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eTtl1["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]));
  sleep(3);
  [$unblkPost, ] = $post("$uA/sync.php?lock", json_encode(["anchor_id" => $aidTtl, "bucket" => $bTtlHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eTtl1["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]));

  // 3) SYNC-S09-11 JSON schema strictness parity (400, not 200/409/500) + SYNC-S09-12 timelock 0s vs 72h, threshold>=2 floor, veto replay, 30d inactivity, HolderStandby
  // 3a) Negative veto.from_rev -> 400; missing proposer_sig/guarantor_cosigs -> 400
  [$vNegCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => ["anchor_id" => $aidTtl, "from_rev" => -1, "proposal_hash" => str_repeat("11", 32), "vetoer_pub" => $cHex, "vetoed_at" => $t0, "sig" => str_repeat("22", 64)]]));
  [$pNoCosig, ] = $mkProp($aidTtl, 1, 2, 2, [$sA, $sB], [], $t0, ["kind" => "creator"], $cSk);
  $pMissingKey = $pNoCosig; unset($pMissingKey["cosigner_cosigs"]);
  [$propMissCosigCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pMissingKey]));
  [$scMissCosigCode, ] = $post("$uA/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidTtl, "proposal" => $pMissingKey, "imported_state_hash" => str_repeat("11", 32), "import_acks" => []]));

  // 3b) SnapshotExport non-list/missing fields + malformed QuorumCertificate -> 400 on lock_import
  // Propose pPure first so we can mutate a genuinely valid SnapshotExport!
  $pPure = $pNoCosig;
  [$prPureCode, $prPureRes] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pPure]));
  $zeroTlOk = ($prPureCode === 200) && ((int)$prPureRes["effective_at"] === (int)$prPureRes["snapshot_export"]["snapshot"]["frozen_at"]);
  $validSnap = $prPureRes["snapshot_export"];
  $badSnap1 = ["snapshot" => $validSnap["snapshot"], "entries" => ["k0" => $validSnap["entries"][0], "k1" => $validSnap["entries"][1]], "conflicts" => []];
  $badSnap2 = ["snapshot" => $validSnap["snapshot"], "entries" => $validSnap["entries"]];
  [$impObjEntriesCode, ] = $post("$uB/sync.php?lock_import", json_encode(["anchor_id" => $aidTtl, "active_manifest" => $mTtl, "proposal" => $pPure, "snapshots" => [$badSnap1], "quorum_certificates" => []]));
  [$impMissConfCode, ] = $post("$uB/sync.php?lock_import", json_encode(["anchor_id" => $aidTtl, "active_manifest" => $mTtl, "proposal" => $pPure, "snapshots" => [$badSnap2], "quorum_certificates" => []]));
  [$impBadQcCode, ] = $post("$uB/sync.php?lock_import", json_encode(["anchor_id" => $aidTtl, "active_manifest" => $mTtl, "proposal" => $pPure, "snapshots" => [$validSnap], "quorum_certificates" => [["slot" => "bad"]]]));

  // 3c) With default 259200s timelock: pure growth (N=1->2, no guarantors) has 0s timelock -> immediate import & sign_commit succeed (200); tampered ImportAck -> 401!
  [$impA0, $impARes] = $post("$uA/sync.php?lock_import", json_encode(["anchor_id" => $aidTtl, "active_manifest" => $mTtl, "proposal" => $pPure, "snapshots" => [$prPureRes["snapshot_export"]], "quorum_certificates" => []]));
  [$impB0, $impBRes] = $post("$uB/sync.php?lock_import", json_encode(["anchor_id" => $aidTtl, "active_manifest" => $mTtl, "proposal" => $pPure, "snapshots" => [$prPureRes["snapshot_export"]], "quorum_certificates" => []]));
  $badAck = $impBRes["import_ack"]; $badAck["sig"] = str_repeat("00", 64);
  [$tamperedAckCode, ] = $post("$uA/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidTtl, "proposal" => $pPure, "imported_state_hash" => $impARes["import_ack"]["imported_state_hash"], "import_acks" => [$impARes["import_ack"], $badAck]]));
  $goodAcks = [$impARes["import_ack"], $impBRes["import_ack"]];
  $ishPure = $impARes["import_ack"]["imported_state_hash"];
  [$scPureCode, $scPureRes] = $post("$uA/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidTtl, "proposal" => $pPure, "imported_state_hash" => $ishPure, "import_acks" => $goodAcks]));
  $csig = $scPureRes["committee_signature"] ?? [];
  $csigDig = hash("sha256", "HUMOCO_MIGRATION_CERT_V1" . hex2bin($aidTtl) . $propDigest($pPure) . pack("P", 2) . hex2bin($ishPure), true);
  $csigValid = ($scPureCode === 200) && sodium_crypto_sign_verify_detached(hex2bin($csig["sig"]), $csigDig, hex2bin($lpA));

  // Non-list commit_sigs map in MigrationCert -> 400 on finalize!
  $mBadMapCert = ["revision" => 2, "threshold" => 2, "servers" => [$sA, $sB], "successors" => [], "authority" => $mTtl["authority"], "migration_chain" => [["anchor_id" => $aidTtl, "genesis_manifest" => $mTtl, "proposal" => $pPure, "imported_state_hash" => $ishPure, "import_acks" => $goodAcks, "commit_sigs" => ["a" => $csig]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  [$finMapSigCode, ] = $post("$uB/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidTtl, "new_manifest" => $mBadMapCert]));

  // Finalize N=2 (mTtl2) cleanly on A & B, then test N=2->N=1 collapse rejection (400) and N=2->N=2 replacement enforces full 259200s timelock!
  $mTtl2 = ["revision" => 2, "threshold" => 2, "servers" => [$sA, $sB], "successors" => [], "authority" => $mTtl["authority"], "migration_chain" => [["anchor_id" => $aidTtl, "genesis_manifest" => $mTtl, "proposal" => $pPure, "imported_state_hash" => $ishPure, "import_acks" => $goodAcks, "commit_sigs" => [$csig]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  $post("$uA/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidTtl, "new_manifest" => $mTtl2, "import_snapshots" => [$prPureRes["snapshot_export"]], "import_quorum_certificates" => []]));
  $post("$uB/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidTtl, "new_manifest" => $mTtl2, "import_snapshots" => [$prPureRes["snapshot_export"]], "import_quorum_certificates" => []]));
  [$pCollapse, ] = $mkProp($aidTtl, 2, 3, 1, [$sA], [], $t0, ["kind" => "creator"], $cSk);
  [$collapseCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pCollapse]));
  [$pReplace, ] = $mkProp($aidTtl, 2, 3, 2, [$sA, $sB], [], $t0, ["kind" => "creator"], $cSk);
  // Wait: test replacement with non-growth sA, sC -> pReplace targets [sA, sC], while uB (259200s) can also be checked if in new_servers! Use [sB, sC]: check premature import on uB (259200s)!
  [$pReplace, ] = $mkProp($aidTtl, 2, 3, 2, [$sB, $sC], [], $t0, ["kind" => "creator"], $cSk);
  [$repCode, $repRes] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pReplace]));
  [$repBCode, $repBRes] = $post("$uB/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pReplace]));
  $repTlEnforced = ($repCode === 200) && ($repBCode === 200) && (((int)$repRes["effective_at"] - (int)$repRes["snapshot_export"]["snapshot"]["frozen_at"]) === 259200);
  [$impRepPremCode, ] = $post("$uB/sync.php?lock_import", json_encode(["anchor_id" => $aidTtl, "active_manifest" => $mTtl2, "proposal" => $pReplace, "snapshots" => [$repRes["snapshot_export"], $repBRes["snapshot_export"]], "quorum_certificates" => []]));
  // Creator self-veto -> 401
  $selfVetoDig = hash("sha256", "HUMOCO_MIGRATION_VETO_V1" . hex2bin($aidTtl) . pack("P", 2) . $propDigest($pReplace) . hex2bin($cHex) . pack("P", $t0), true);
  [$selfVetoCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => ["anchor_id" => $aidTtl, "from_rev" => 2, "proposal_hash" => bin2hex($propDigest($pReplace)), "vetoer_pub" => $cHex, "vetoed_at" => $t0, "sig" => bin2hex(sodium_crypto_sign_detached($selfVetoDig, $cSk))]]));

  // 4) Guarantor present: N=1->2 growth enforces 72h, veto blacklist (409 replay), 30d inactivity (<30d 403, heartbeat 200/401, >=30d 200), HolderStandby, nomination binding
  [$aidG, $mG] = $mkMan([$sA, $sBg], [$syn1["srv"], $syn3["srv"]], 2, [$gHex], $t0 * 1000);
  // 4a) Cold guarantor proposal before 30d -> 403; wrong-sig heartbeat -> 401; valid heartbeat -> 200
  [$pGTooEarly, ] = $mkProp($aidG, 1, 2, 2, [$sA, $syn1["srv"]], [$syn3["srv"]], $t0, ["kind" => "cosigner", "cosigner_index" => 0], $gSk);
  [$gEarlyCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pGTooEarly, "current_manifest" => $mG]));
  $hbFakeDig = hash("sha256", "HUMOCO_CREATOR_HB_V1" . hex2bin($aidG) . pack("P", $t0), true);
  [$hbBadSigCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "heartbeat" => ["anchor_id" => $aidG, "timestamp_secs" => $t0, "sig" => bin2hex(sodium_crypto_sign_detached($hbFakeDig, $gSk))], "current_manifest" => $mG]));
  [$hbGoodCode, $hbGoodRes] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "heartbeat" => ["anchor_id" => $aidG, "timestamp_secs" => $t0, "sig" => bin2hex(sodium_crypto_sign_detached($hbFakeDig, $cSk))], "current_manifest" => $mG]));
  // 4b) Creator replacing Guarantor(0) slot without standby -> 400; non-unanimous standby swap -> 200 (72h); Guarantor veto -> 200 & replay -> 409
  [$pHijack, ] = $mkProp($aidG, 1, 2, 2, [$sA, $sC], [$syn1["srv"], $syn3["srv"]], $t0, ["kind" => "creator"], $cSk);
  [$hijackCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pHijack]));
  [$pCosig, $pCosigDig] = $mkProp($aidG, 1, 2, 2, [$sA, $syn1["srv"]], [$syn3["srv"]], $t0, ["kind" => "creator"], $cSk, []);
  [$cosigCode, $cosigRes] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pCosig]));
  $cosigTlOk = ($cosigCode === 200) && (((int)$cosigRes["effective_at"] - (int)$cosigRes["snapshot_export"]["snapshot"]["frozen_at"]) === 259200);
  $gVetoDig = hash("sha256", "HUMOCO_MIGRATION_VETO_V1" . hex2bin($aidG) . pack("P", 1) . $pCosigDig . hex2bin($gHex) . pack("P", $t0 + 1), true);
  [$gVetoCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => ["anchor_id" => $aidG, "from_rev" => 1, "proposal_hash" => bin2hex($pCosigDig), "vetoer_pub" => $gHex, "vetoed_at" => $t0 + 1, "sig" => bin2hex(sodium_crypto_sign_detached($gVetoDig, $gSk))]]));
  [$gReplayCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pCosig]));
  // 4c) HolderStandby invalid (has proposer_sig -> 400, bad origin -> 400), then valid unsigned HolderStandby -> 200!
  [$pStBadSig, ] = $mkProp($aidG, 1, 2, 2, [$sA, $syn1["srv"]], [$syn3["srv"]], $t0, ["kind" => "holder_standby"], $cSk);
  [$stBadSigCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pStBadSig]));
  [$pStBadOrd, ] = $mkProp($aidG, 1, 2, 2, [$sA, $syn3["srv"]], [$syn1["srv"]], $t0, ["kind" => "holder_standby"], null);
  [$stBadOrdCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pStBadOrd]));
  [$pStOk, ] = $mkProp($aidG, 1, 2, 2, [$sA, $syn1["srv"]], [$syn3["srv"]], $t0, ["kind" => "holder_standby"], null);
  [$stOkCode, $stOkRes] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pStOk]));
  $stTlOk = ($stOkCode === 200) && (((int)$stOkRes["effective_at"] - (int)$stOkRes["snapshot_export"]["snapshot"]["frozen_at"]) === 259200);

  // 4d) Cold bucket with issued_at_ms > 30 days ago -> Guarantor(0) takeover succeeds (200) AND Creator can veto Guarantor proposal (200)!
  $tOld = $t0 - 2_600_000;
  [$aidOld, $mOld] = $mkMan([$sA, $sBg], [$syn1["srv"]], 2, [$gHex], $tOld * 1000);
  [$pGTakeover, $pGDig] = $mkProp($aidOld, 1, 2, 2, [$sA, $syn1["srv"]], [], $t0, ["kind" => "cosigner", "cosigner_index" => 0], $gSk);
  [$gTakeCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pGTakeover, "current_manifest" => $mOld]));
  $cVetoDig = hash("sha256", "HUMOCO_MIGRATION_VETO_V1" . hex2bin($aidOld) . pack("P", 1) . $pGDig . hex2bin($cHex) . pack("P", $t0 + 2), true);
  [$cVetoCode, ] = $post("$uA/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => ["anchor_id" => $aidOld, "from_rev" => 1, "proposal_hash" => bin2hex($pGDig), "vetoer_pub" => $cHex, "vetoed_at" => $t0 + 2, "sig" => bin2hex(sodium_crypto_sign_detached($cVetoDig, $cSk))]]));

  // 5) Union Conflict Resolution on C/D (proposal_timelock_secs=0):
  $syn1c = $mkSyn("S1C", "creator"); $syn2c = $mkSyn("S2C", "creator");
  // Part A: 2-of-3 QC resolves split between s1/s3 in favor of e1Win on target sD!
  [$aidU1, $mU1] = $mkMan([$sC, $sD, $syn1c["srv"]], [], 2, [], $t0 * 1000);
  $tUC = $issueT($uC, $skC, $pkC, $aidU1, $q); $tUD = $issueT($uD, $skD, $pkD, $aidU1, $q);
  $bCHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidU1) . hex2bin($lpC));
  $bDHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidU1) . hex2bin($lpD));
  $eU0 = $mkEntry($aidU1, str_repeat("\x31", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x41", 32), $r0Sk, $r0Pk, $r1Hash, null, $cSk);
  $eU1Win = $mkEntry($aidU1, str_repeat("\x32", 32), $eU0["slot"], 0, 1, str_repeat("\x42", 32), $r1Sk, $r1Pk, $r2Hash, null, null);
  $eU1Alt = $mkEntry($aidU1, str_repeat("\x32", 32), $eU0["slot"], 0, 1, str_repeat("\x43", 32), $r1Sk, $r1Pk, $r3Hash, null, null);
  // C + synthetic syn1c both signed FirstWrite for eU1Win; D received conflicting eU1Alt (syn1c signs matching FirstWrite receipt)!
  [, $bUC] = $post("$uC/sync.php?lock", json_encode(["anchor_id" => $aidU1, "bucket" => $bCHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eU0["hex"], $eU1Win["hex"]], "manifest" => $mU1, "genesis_ticket" => $tUC, "known_head_receipt" => null]));
  $post("$uD/sync.php?lock", json_encode(["anchor_id" => $aidU1, "bucket" => $bDHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eU0["hex"], $eU1Alt["hex"]], "manifest" => $mU1, "genesis_ticket" => $tUD, "known_head_receipt" => null]));
  $synBk = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidU1) . hex2bin($syn1c["lp"]), true);
  $synRn = random_bytes(32); $synBh = random_bytes(32);
  $synRcptDig = hash("sha256", "HUMOCO_LOCK_RECEIPT_V1\x00" . hex2bin($syn1c["lp"]) . $synBk . $eU1Win["slot"] . str_repeat("\x42", 32) . $eU1Win["eh"] . pack("v", $q) . pack("P", 1) . pack("P", 2) . $synBh . $synRn, true);
  $synRcpt = ["kind" => "first_write", "lock_pub" => $syn1c["lp"], "bucket" => bin2hex($synBk), "slot" => bin2hex($eU1Win["slot"]), "child_lock" => str_repeat("42", 32), "entry_hash" => bin2hex($eU1Win["eh"]), "retain_until_quarter" => $q, "manifest_revision" => 1, "write_seq" => 2, "bucket_head" => bin2hex($synBh), "recipient_nonce" => bin2hex($synRn), "sig" => bin2hex(sodium_crypto_sign_detached($synRcptDig, $syn1c["sk"]))];
  $qc = ["slot" => bin2hex($eU1Win["slot"]), "child_lock" => str_repeat("42", 32), "receipts" => [$bUC["receipts"][1], $synRcpt]];
  [$pQc, ] = $mkProp($aidU1, 1, 2, 2, [$sC, $sD, $syn2c["srv"]], [], $t0, ["kind" => "creator"], $cSk);
  [, $frQcC] = $post("$uC/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pQc]));
  [, $frQcD] = $post("$uD/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pQc]));
  [$qcImpCode, $qcImpRes] = $post("$uD/sync.php?lock_import", json_encode(["anchor_id" => $aidU1, "active_manifest" => $mU1, "proposal" => $pQc, "snapshots" => [$frQcC["snapshot_export"], $frQcD["snapshot_export"]], "quorum_certificates" => [$qc]]));
  $dBktAfterQc = json_decode((string)file_get_contents("$docD/humoco_sync_data/.locks_meta/buckets/$bDHex.json"), true);
  $qcResolvedOk = ($qcImpCode === 200) && (($qcImpRes["imported_slots"] ?? 0) === 2) && empty($dBktAfterQc["conflicts"]);

  // Part B: 1:1 unresolved conflict on C/D without QC preserves CONFLICT([A, B]), allows child spend eU2_of_A, returns ConflictSeen on new spend at conflicting slot!
  [$aidU2, $mU2] = $mkMan([$sC, $sD, $syn1c["srv"]], [$syn2c["srv"]], 2, [], $t0 * 1000);
  $t2C = $issueT($uC, $skC, $pkC, $aidU2, $q); $t2D = $issueT($uD, $skD, $pkD, $aidU2, $q);
  $b2CHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidU2) . hex2bin($lpC));
  $b2DHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidU2) . hex2bin($lpD));
  $e0 = $mkEntry($aidU2, str_repeat("\x51", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x61", 32), $r0Sk, $r0Pk, $r1Hash, null, $cSk);
  $e1A = $mkEntry($aidU2, str_repeat("\x52", 32), $e0["slot"], 0, 1, str_repeat("\x62", 32), $r1Sk, $r1Pk, $r2Hash, null, null);
  $e1B = $mkEntry($aidU2, str_repeat("\x52", 32), $e0["slot"], 0, 1, str_repeat("\x63", 32), $r1Sk, $r1Pk, $r3Hash, null, null);
  $e1C = $mkEntry($aidU2, str_repeat("\x52", 32), $e0["slot"], 0, 1, str_repeat("\x64", 32), $r1Sk, $r1Pk, $r2Hash, null, null);
  $e2Child = $mkEntry($aidU2, str_repeat("\x53", 32), $e1A["slot"], 0, 2, str_repeat("\x65", 32), $r2Sk, $r2Pk, $r3Hash, null, null);
  [, $b2C] = $post("$uC/sync.php?lock", json_encode(["anchor_id" => $aidU2, "bucket" => $b2CHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e0["hex"], $e1A["hex"]], "manifest" => $mU2, "genesis_ticket" => $t2C, "known_head_receipt" => null]));
  $synBk2 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidU2) . hex2bin($syn1c["lp"]), true);
  $synRn2 = random_bytes(32); $synBh2 = random_bytes(32);
  $synRcpt2Dig = hash("sha256", "HUMOCO_LOCK_RECEIPT_V1\x00" . hex2bin($syn1c["lp"]) . $synBk2 . $e1A["slot"] . str_repeat("\x62", 32) . $e1A["eh"] . pack("v", $q) . pack("P", 1) . pack("P", 2) . $synBh2 . $synRn2, true);
  $synRcpt2 = ["kind" => "first_write", "lock_pub" => $syn1c["lp"], "bucket" => bin2hex($synBk2), "slot" => bin2hex($e1A["slot"]), "child_lock" => str_repeat("62", 32), "entry_hash" => bin2hex($e1A["eh"]), "retain_until_quarter" => $q, "manifest_revision" => 1, "write_seq" => 2, "bucket_head" => bin2hex($synBh2), "recipient_nonce" => bin2hex($synRn2), "sig" => bin2hex(sodium_crypto_sign_detached($synRcpt2Dig, $syn1c["sk"]))];
  $qcUnr = ["slot" => bin2hex($e1A["slot"]), "child_lock" => str_repeat("62", 32), "receipts" => [$b2C["receipts"][1], $synRcpt2]];
  $post("$uD/sync.php?lock", json_encode(["anchor_id" => $aidU2, "bucket" => $b2DHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e0["hex"], $e1B["hex"]], "manifest" => $mU2, "genesis_ticket" => $t2D, "known_head_receipt" => null]));
  [$pUnr, $pUnrDig] = $mkProp($aidU2, 1, 2, 2, [$sC, $sD, $syn2c["srv"]], [], $t0, ["kind" => "creator"], $cSk);
  [, $frUnrC] = $post("$uC/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pUnr]));
  [, $frUnrD] = $post("$uD/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pUnr]));
  $impUnrReq = json_encode(["anchor_id" => $aidU2, "active_manifest" => $mU2, "proposal" => $pUnr, "snapshots" => [$frUnrC["snapshot_export"], $frUnrD["snapshot_export"]], "quorum_certificates" => []]);
  [$uImpC, $uImpCRes] = $post("$uC/sync.php?lock_import", $impUnrReq);
  [$uImpD, $uImpDRes] = $post("$uD/sync.php?lock_import", $impUnrReq);
  $ishUnr = $uImpCRes["import_ack"]["imported_state_hash"];
  $synAck = (function() use ($syn2c, $aidU2, $pUnrDig, $ishUnr, $q, $t0) {
    $lp = hex2bin($syn2c["lp"]);
    $dig = hash("sha256", "HUMOCO_IMPORT_ACK_V1" . hex2bin($aidU2) . $pUnrDig . pack("P", 2) . hex2bin($ishUnr) . pack("v", $q) . $lp . pack("P", $t0), true);
    return ["anchor_id" => $aidU2, "proposal_hash" => bin2hex($pUnrDig), "to_rev" => 2, "imported_state_hash" => $ishUnr, "retain_until_quarter" => $q, "lock_pub" => $syn2c["lp"], "acked_at" => $t0, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $syn2c["sk"]))];
  })();
  $uAcks = [$uImpCRes["import_ack"], $uImpDRes["import_ack"], $synAck];
  [, $uScC] = $post("$uC/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidU2, "proposal" => $pUnr, "imported_state_hash" => $ishUnr, "import_acks" => $uAcks]));
  [, $uScD] = $post("$uD/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidU2, "proposal" => $pUnr, "imported_state_hash" => $ishUnr, "import_acks" => $uAcks]));
  $mUnr2 = ["revision" => 2, "threshold" => 2, "servers" => [$sC, $sD, $syn2c["srv"]], "successors" => [], "authority" => $mU2["authority"], "migration_chain" => [["anchor_id" => $aidU2, "genesis_manifest" => $mU2, "proposal" => $pUnr, "imported_state_hash" => $ishUnr, "import_acks" => $uAcks, "commit_sigs" => [$uScC["committee_signature"], $uScD["committee_signature"]]]], "issued_at_ms" => $t0 * 1000, "retain_until_quarter" => $q];
  $post("$uD/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidU2, "new_manifest" => $mUnr2, "import_snapshots" => [$frUnrC["snapshot_export"], $frUnrD["snapshot_export"]], "import_quorum_certificates" => []]));
  [$csAfterRot, $csAfterRotB] = $post("$uD/sync.php?lock", json_encode(["anchor_id" => $aidU2, "bucket" => $b2DHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e1C["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]));
  $unrCsOk = ($csAfterRot === 200) && (($csAfterRotB["status"] ?? "") === "conflict")
    && (($csAfterRotB["conflict"]["receipt"]["kind"] ?? "") === "conflict_seen")
    && lock_verify_receipt($csAfterRotB["conflict"]["receipt"], hex2bin($lpD), hex2bin($b2DHex));
  [$childUnhealedCode, ] = $post("$uD/sync.php?lock", json_encode(["anchor_id" => $aidU2, "bucket" => $b2DHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e2Child["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]));
  [$childOkCode, $childOkB] = $post("$uD/sync.php?lock", json_encode(["anchor_id" => $aidU2, "bucket" => $b2DHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e2Child["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null, "quorum_certificates" => [$qcUnr]]));

  echo json_encode([
    "rb_sf" => $rbSfCode, "pf_sf" => $pfSfCode, "pf_sf_rot" => $pfSfRotExists, "pf_sf_anc" => $pfSfAncExists,
    "pf_ttl_1" => $pfTtl1, "pf_ttl_idem" => $pfTtlIdem, "blk_pre" => $blkPre, "blk_pre_err" => $blkPreB["error"] ?? "", "unblk_post" => $unblkPost,
    "v_neg" => $vNegCode, "p_miss_cosig" => $propMissCosigCode, "sc_miss_cosig" => $scMissCosigCode,
    "imp_obj_entries" => $impObjEntriesCode, "imp_miss_conf" => $impMissConfCode, "imp_bad_qc" => $impBadQcCode,
    "zero_tl_ok" => $zeroTlOk, "imp_a0" => $impA0, "imp_b0" => $impB0, "tampered_ack" => $tamperedAckCode, "csig_valid" => $csigValid,
    "fin_map_sig" => $finMapSigCode, "collapse_code" => $collapseCode, "rep_tl_enforced" => $repTlEnforced, "imp_rep_prem" => $impRepPremCode, "self_veto" => $selfVetoCode,
    "g_early" => $gEarlyCode, "hb_bad_sig" => $hbBadSigCode, "hb_good" => $hbGoodCode,
    "hijack" => $hijackCode, "cosig_tl_ok" => $cosigTlOk, "g_veto" => $gVetoCode, "g_replay" => $gReplayCode,
    "st_bad_sig" => $stBadSigCode, "st_bad_ord" => $stBadOrdCode, "st_tl_ok" => $stTlOk,
    "g_take" => $gTakeCode, "c_veto" => $cVetoCode,
    "qc_resolved_ok" => $qcResolvedOk, "unr_cs_ok" => $unrCsOk, "child_unhealed" => $childUnhealedCode, "child_ok" => $childOkCode,
  ]);
' "$B16A_URL" "$B16A_SK" "$B16A_PK" "$B16A_LP" "$B16A_DOC" "$B16B_URL" "$B16B_PK" "$B16B_LP" "$B16C_URL" "$B16C_SK" "$B16C_PK" "$B16C_LP" "${ROOT_DIR}/php/lock_handler.php" "$B16D_URL" "$B16D_SK" "$B16D_PK" "$B16D_LP" "$B16D_DOC" "$QTR" "$B16B_SK")"

for xp in "${B16A_PID:-}" "${B16B_PID:-}" "${B16C_PID:-}" "${B16D_PID:-}"; do
  if [[ -n "$xp" ]] && kill -0 "$xp" 2>/dev/null; then
    kill "$xp" 2>/dev/null || true
    wait "$xp" 2>/dev/null || true
  fi
done
B16A_PID=""; B16B_PID=""; B16C_PID=""; B16D_PID=""

assert_contains "$B16_OUT" '"pf_sf":409' "SYNC-S09-10: cold SelfFrozen pre_freeze returns 409"
assert_contains "$B16_OUT" '"pf_sf_rot":false' "SYNC-S09-10: aborted cold SelfFrozen pre_freeze leaks 0 rotation files"
assert_contains "$B16_OUT" '"pf_sf_anc":false' "SYNC-S09-10: aborted cold SelfFrozen pre_freeze leaks 0 /anchors/*.bin files"
assert_contains "$B16_OUT" '"pf_ttl_1":200' "SYNC-S09-12: pre_freeze returns 200"
assert_contains "$B16_OUT" '"pf_ttl_idem":200' "SYNC-S09-12: idempotent pre_freeze returns 200"
assert_contains "$B16_OUT" '"blk_pre_err":"pre_proposal_frozen"' "SYNC-S09-12: POST ?lock blocked during pre_freeze TTL (409)"
assert_contains "$B16_OUT" '"unblk_post":200' "SYNC-S09-12: POST ?lock succeeds once pre_freeze TTL expires"
assert_contains "$B16_OUT" '"v_neg":400' "SYNC-S09-11: negative veto.from_rev returns 400"
assert_contains "$B16_OUT" '"p_miss_cosig":400' "SYNC-S09-11: propose missing guarantor_cosigs returns 400"
assert_contains "$B16_OUT" '"sc_miss_cosig":400' "SYNC-S09-11: sign_commit missing guarantor_cosigs returns 400"
assert_contains "$B16_OUT" '"imp_obj_entries":400' "SYNC-S09-11: lock_import rejects non-list SnapshotExport.entries (400)"
assert_contains "$B16_OUT" '"imp_miss_conf":400' "SYNC-S09-11: lock_import rejects missing SnapshotExport.conflicts (400)"
assert_contains "$B16_OUT" '"imp_bad_qc":400' "SYNC-S09-11: lock_import rejects malformed QuorumCertificate (400)"
assert_contains "$B16_OUT" '"fin_map_sig":400' "SYNC-S09-11: finalize rejects associative commit_sigs map (400)"
assert_contains "$B16_OUT" '"zero_tl_ok":true' "SYNC-S09-12: pure growth without guarantors uses 0s timelock"
assert_contains "$B16_OUT" '"imp_a0":200' "SYNC-S09-12: immediate lock_import succeeds on S1 under 0s pure growth"
assert_contains "$B16_OUT" '"imp_b0":200' "SYNC-S09-12: immediate lock_import succeeds on S2 under 0s pure growth"
assert_contains "$B16_OUT" '"tampered_ack":401' "SYNC-S09-12: sign_commit rejects tampered ImportAck signature (401)"
assert_contains "$B16_OUT" '"csig_valid":true' "SYNC-S09-12: sign_commit CommitteeSignature verifies cryptographically"
assert_contains "$B16_OUT" '"collapse_code":400' "SYNC-S09-12: rejects multi-server collapse below threshold 2 (400)"
assert_contains "$B16_OUT" '"rep_tl_enforced":true' "SYNC-S09-12: creator non-growth replacement enforces 259200s timelock"
assert_contains "$B16_OUT" '"imp_rep_prem":409' "SYNC-S09-12: lock_import blocks premature non-growth rotation (409)"
assert_contains "$B16_OUT" '"self_veto":401' "SYNC-S09-12: creator self-veto rejected (401)"
assert_contains "$B16_OUT" '"g_early":403' "SYNC-S09-12: guarantor takeover blocked before 30d inactivity (403)"
assert_contains "$B16_OUT" '"hb_bad_sig":401' "SYNC-S09-12: forged CreatorHeartbeat rejected (401)"
assert_contains "$B16_OUT" '"hb_good":200' "SYNC-S09-12: valid CreatorHeartbeat recorded (200)"
assert_contains "$B16_OUT" '"hijack":400' "SYNC-S09-12: creator replacing Guarantor(0) slot without cosig rejected (400)"
assert_contains "$B16_OUT" '"cosig_tl_ok":true' "SYNC-S09-12: non-unanimous standby proposal without cosig enforces 259200s timelock"
assert_contains "$B16_OUT" '"g_veto":200' "SYNC-S09-12: guarantor valid veto succeeds (200)"
assert_contains "$B16_OUT" '"g_replay":409' "SYNC-S09-12: vetoed proposal replay rejected (409)"
assert_contains "$B16_OUT" '"st_bad_sig":400' "SYNC-S09-12: HolderStandby with authority signature rejected (400)"
assert_contains "$B16_OUT" '"st_bad_ord":400' "SYNC-S09-12: HolderStandby out-of-order / wrong-origin successor rejected (400)"
assert_contains "$B16_OUT" '"st_tl_ok":true' "SYNC-S09-12: unsigned HolderStandby FIFO promotion accepted with 259200s timelock"
assert_contains "$B16_OUT" '"g_take":200' "SYNC-S09-12: cold manifest >=30d old allows Guarantor(0) takeover (200)"
assert_contains "$B16_OUT" '"c_veto":200' "SYNC-S09-12: creator valid veto cancels Guarantor(0) takeover (200)"
assert_contains "$B16_OUT" '"qc_resolved_ok":true' "SYNC-S09-12: lock_import resolves 1:1 split cleanly via QuorumCertificate"
assert_contains "$B16_OUT" '"unr_cs_ok":true' "SYNC-S09-12: unresolved split yields ConflictSeen post-rotation"
assert_contains "$B16_OUT" '"child_unhealed":422' "Mallory [child_B] PHP: unhealed surviving conflict parent rejects child without QC (422)"
assert_contains "$B16_OUT" '"child_ok":200' "SYNC-S09-12: child spend on surviving conflict parent commits cleanly with QC post-rotation (200)"

echo ""
echo "=== Test 17: S09-F3 CLI Router Gating When lock.enabled = false ==="
read -r _B17_SK B17_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B17_PORT="$(pick_free_port)"
B17_DOC="$TMP_DIR/b17_doc"
mkdir -p "$B17_DOC/humoco_sync_data/anchors" "$B17_DOC/humoco_sync_data/locks/2031-Q2/$(printf 'aa%.0s' {1..32})"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/lock_rotation.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$B17_DOC/"
B17_AID="$(printf 'bb%.0s' {1..32})"
B17_BKT="$(printf 'aa%.0s' {1..32})"
B17_FILE="$(printf 'cc%.0s' {1..32})"
echo '{"revision":1}' > "$B17_DOC/humoco_sync_data/anchors/${B17_AID}.bin"
printf 'HMLK\x01' > "$B17_DOC/humoco_sync_data/locks/2031-Q2/${B17_BKT}/${B17_FILE}.lock"
cat > "$B17_DOC/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${B17_PK}',
    'data_dir' => 'humoco_sync_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => ['card' => ['max_bytes' => 524288, 'ttl_days' => 0]],
    'lock' => ['enabled' => false],
];
EOF
PHP_CLI_SERVER_WORKERS=1 php -S "127.0.0.1:${B17_PORT}" -t "$B17_DOC" "$B17_DOC/sync.php" > "$TMP_DIR/b17.log" 2>&1 &
PHP_PID=$!
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${B17_PORT}/sync.php?info" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
B17_C1="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${B17_PORT}/anchors/${B17_AID}.bin")"
B17_C2="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${B17_PORT}/humoco_sync_data/anchors/${B17_AID}.bin")"
B17_C3="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${B17_PORT}/humoco_sync_data/locks/2031-Q2/${B17_BKT}/${B17_FILE}.lock")"
B17_C4="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${B17_PORT}/anchors/${B17_AID}.bin")"
B17_C5="$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${B17_PORT}/humoco_sync_data/locks/2031-Q2/${B17_BKT}/${B17_FILE}.lock")"
stop_php_server
assert_eq "$B17_C1" "404" "CLI router returns 404 for /anchors/<id>.bin when lock.enabled=false"
assert_eq "$B17_C2" "404" "CLI router returns 404 for /<data_dir>/anchors/<id>.bin when lock.enabled=false"
assert_eq "$B17_C3" "404" "CLI router returns 404 for /<data_dir>/locks/.../*.lock when lock.enabled=false"
assert_eq "$B17_C4" "405" "CLI router rejects POST on /anchors/<id>.bin with 405"
assert_eq "$B17_C5" "405" "CLI router rejects POST on /<data_dir>/locks/.../*.lock with 405"

echo ""
echo "=== Test 18: T1-07b PHP rejects unsigned locator tamper, non-loopback http://, and credentials in URL ==="
read -r B18_SK B18_PK <<< "$("$SERVER_BIN" sign-test keygen)"
B18_PORT="$(pick_free_port)"
B18_DOC="$TMP_DIR/b18_doc"
start_php_server "$B18_DOC" "$B18_PK" 500 2 "$B18_PORT" "$TMP_DIR/b18.log" 0
B18_URL="http://127.0.0.1:${B18_PORT}"
B18_LP="$(curl -sf "${B18_URL}/sync.php?lock_selftest" | sed -n 's/.*"lock_pub":"\([0-9a-f]\{64\}\)".*/\1/p')"
B18_ANCHOR="$("$SERVER_BIN" sign-test make-lock-sample --lock-pub "$B18_LP" --admin-pub "$B18_PK" --admin-sk "$B18_SK" --quarter "$QTR" --anchor-tag "b18-t107b" --variant anchor_id)"
assert_eq "$(issue_ticket "$B18_URL" "$B18_SK" "$B18_PK" "$B18_ANCHOR" "$QTR" "$TMP_DIR/b18_ticket.json")" "200" "Issued ticket for T1-07b PHP test"
"$SERVER_BIN" sign-test make-lock-sample --lock-pub "$B18_LP" --admin-pub "$B18_PK" --admin-sk "$B18_SK" --quarter "$QTR" --ticket-json "$TMP_DIR/b18_ticket.json" --anchor-tag "b18-t107b" --variant seq:0 > "$TMP_DIR/b18_valid.json"
B18_RES="$(php -r '
  $u = $argv[1]; $sk = $argv[2]; $pk = $argv[3]; $lp = $argv[4];
  $base = json_decode(file_get_contents($argv[5]), true);
  $post = static function (string $url, array $payload): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($payload, JSON_UNESCAPED_SLASHES), CURLOPT_HTTPHEADER => ["Content-Type: application/json"], CURLOPT_RETURNTRANSFER => true]);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  // 1) Attacker tampers write_url without updating locator_sig -> 400 Invalid AnchorManifest
  $tampered = $base;
  $tampered["manifest"]["servers"][0]["write_url"] = "https://attacker.example/sync.php";
  [$cTamper, $bTamper] = $post("$u/sync.php?lock", $tampered);

  // 2) Admin signs non-loopback http:// URL -> 400 (URL policy rejects cleartext remote host)
  $httpUrl = $base;
  $wu = "http://evil.example/sync.php"; $ru = "https://evil.example/data"; $ia = 1794916801;
  $httpUrl["manifest"]["servers"][0]["write_url"] = $wu;
  $httpUrl["manifest"]["servers"][0]["read_url"] = $ru;
  $httpUrl["manifest"]["servers"][0]["locator_issued_at"] = $ia;
  $httpUrl["manifest"]["servers"][0]["locator_sig"] = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$pk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($sk) . hex2bin($pk)));
  [$cHttp, $bHttp] = $post("$u/sync.php?lock", $httpUrl);

  // 3) Embedded userinfo @ -> 400
  $credUrl = $base;
  $cwu = "https://user@sync1.example/sync.php"; $cru = "https://sync1.example/data"; $cia = 1794916802;
  $credUrl["manifest"]["servers"][0]["write_url"] = $cwu;
  $credUrl["manifest"]["servers"][0]["read_url"] = $cru;
  $credUrl["manifest"]["servers"][0]["locator_issued_at"] = $cia;
  $credUrl["manifest"]["servers"][0]["locator_sig"] = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$pk}\n{$lp}\n{$cwu}\n{$cru}\n{$cia}", hex2bin($sk) . hex2bin($pk)));
  [$cCred, $bCred] = $post("$u/sync.php?lock", $credUrl);

  // 4) Positive baseline: untouched signed manifest commits with 200
  [$cOk, $bOk] = $post("$u/sync.php?lock", $base);

  echo json_encode([
    "tamper_code" => $cTamper,
    "tamper_err" => $bTamper["error"] ?? "",
    "http_code" => $cHttp,
    "http_err" => $bHttp["error"] ?? "",
    "cred_code" => $cCred,
    "cred_err" => $bCred["error"] ?? "",
    "ok_code" => $cOk,
    "ok_status" => $bOk["status"] ?? "",
  ]);
' "$B18_URL" "$B18_SK" "$B18_PK" "$B18_LP" "$TMP_DIR/b18_valid.json")"
stop_php_server
assert_contains "$B18_RES" '"tamper_code":400' "T1-07b: PHP rejects unsigned write_url tamper with 400"
assert_contains "$B18_RES" '"tamper_err":"Manifest rev1_anchor_id mismatch"' "T1-07b: PHP rejects tampered ServerEntry manifest in lock_rev1_anchor_id"
assert_contains "$B18_RES" '"http_code":400' "T1-07b: PHP rejects non-loopback http:// locator URL with 400"
assert_contains "$B18_RES" '"http_err":"Manifest rev1_anchor_id mismatch"' "T1-07b: PHP http:// rejection returns Manifest rev1_anchor_id mismatch"
assert_contains "$B18_RES" '"cred_code":400' "T1-07b: PHP rejects URL with embedded credentials with 400"
assert_contains "$B18_RES" '"cred_err":"Manifest rev1_anchor_id mismatch"' "T1-07b: PHP credentials rejection returns Manifest rev1_anchor_id mismatch"
assert_contains "$B18_RES" '"ok_code":200' "T1-07b: PHP accepts valid signed manifest (positive baseline)"
assert_contains "$B18_RES" '"ok_status":"ok"' "T1-07b: PHP baseline commits FirstWrite status=ok"

# 19) PLAN-03 PHP Parity: flat PoW=0, entry limits (507), bound_root_slot (422/403 + rotation preservation), Server-3 QC conflict promotion, 410 retention_expired, threshold-drop guard (400)
read -r P3_S1_SK P3_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P3_S2_SK P3_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P3_S3_SK P3_S3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P3_S4_SK P3_S4_PK <<< "$("$SERVER_BIN" sign-test keygen)"

start_plan03_php() {
  local doc="$1" apk="$2" port="$3" logf="$4"
  rm -rf "$doc"
  mkdir -p "$doc/humoco_sync_data"
  cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/lock_rotation.php" "${ROOT_DIR}/php/index.html" "${ROOT_DIR}/php/robots.txt" "$doc/"
  cat > "$doc/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${apk}',
    'data_dir' => 'humoco_sync_data',
    'max_members' => 300,
    'max_total_storage_mb' => 64,
    'disable_rate_limit' => true,
    'channels' => ['card' => ['max_bytes' => 524288, 'ttl_days' => 0]],
    'lock' => [
        'enabled' => true,
        'max_retention_quarter' => 8159,
        'max_inodes' => 50000,
        'max_entries_per_bucket' => 2,
        'max_entries_per_bound_bucket' => 2,
        'pow_base_bits' => 0,
        'allow_pow_tickets' => false,
        'ticket_pow_bits' => 16,
        'proposal_timelock_secs' => 0,
    ],
];
EOF
  PHP_CLI_SERVER_WORKERS=2 php -S "127.0.0.1:${port}" -t "$doc" "$doc/sync.php" > "$logf" 2>&1 &
  local pid=$!
  for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:${port}/sync.php?info" >/dev/null 2>&1; then
      echo "$pid"
      return 0
    fi
    sleep 0.1
  done
  cat "$logf" >&2 || true
  fail "PLAN-03 PHP server failed to start on $port"
}

P3_PORT1="$(pick_free_port)"
P3_PID1="$(start_plan03_php "$TMP_DIR/p3_doc1" "$P3_S1_PK" "$P3_PORT1" "$TMP_DIR/p3_1.log")"
P3_PORT2="$(pick_free_port)"
P3_PID2="$(start_plan03_php "$TMP_DIR/p3_doc2" "$P3_S2_PK" "$P3_PORT2" "$TMP_DIR/p3_2.log")"
P3_PORT3="$(pick_free_port)"
P3_PID3="$(start_plan03_php "$TMP_DIR/p3_doc3" "$P3_S3_PK" "$P3_PORT3" "$TMP_DIR/p3_3.log")"
P3_PORT4="$(pick_free_port)"
P3_PID4="$(start_plan03_php "$TMP_DIR/p3_doc4" "$P3_S4_PK" "$P3_PORT4" "$TMP_DIR/p3_4.log")"
trap 'kill "$P3_PID1" "$P3_PID2" "$P3_PID3" "$P3_PID4" 2>/dev/null || true; cleanup_with_rot' EXIT

B19_OUT="$(php -r '
  $u1 = "http://127.0.0.1:" . $argv[1]; $sk1 = $argv[2]; $pk1 = $argv[3];
  $u2 = "http://127.0.0.1:" . $argv[4]; $sk2 = $argv[5]; $pk2 = $argv[6];
  $u3 = "http://127.0.0.1:" . $argv[7]; $sk3 = $argv[8]; $pk3 = $argv[9];
  $u4 = "http://127.0.0.1:" . $argv[10]; $sk4 = $argv[11]; $pk4 = $argv[12];
  $q = (int)$argv[13];

  $req = static function (string $method, string $url, ?string $body = null, array $hdr = []): array {
    $ch = curl_init($url);
    $opts = [CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $hdr];
    if ($body !== null) $opts[CURLOPT_POSTFIELDS] = $body;
    curl_setopt_array($ch, $opts);
    $resp = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$code, json_decode((string)$resp, true) ?: []];
  };
  $ticket = static function (string $u, string $ask, string $apk, string $aid, int $qr, ?string $brs = null) use ($req): array {
    $body = json_encode(["anchor_id" => $aid, "retain_until_quarter" => $qr, "bound_root_slot" => $brs, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $nonce = bin2hex(random_bytes(16));
    $sig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$nonce}\n" . hash("sha256", $body), hex2bin($ask) . hex2bin($apk)));
    return $req("POST", "$u/sync.php?lock_ticket", $body, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $nonce", "X-Drop-Signature: $sig"]);
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  $srvInfo = static function (string $u, string $ask, string $apk, mixed $nom) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest");
    $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    $sig = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk)));
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => $sig, "nominated_by" => $nom];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . ($s["nominated_by"] === "creator" ? "\x00" : ("\x01" . chr((int)$s["nominated_by"]["cosigner"])));
  $mkMan = static function (array $srvs, array $gPubs, int $thr, int $qr, string $cHex, int $ms) use ($encSrv): array {
    $sb = ""; foreach ($srvs as $s) $sb .= $encSrv($s);
    $gb = ""; foreach ($gPubs as $g) $gb .= hex2bin($g);
    $aid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . chr($thr) . chr(count($srvs)) . $sb . pack("v", 0) . hex2bin($cHex) . chr(count($gPubs)) . $gb . pack("P", $ms) . pack("v", $qr), true));
    return [$aid, ["revision" => 1, "threshold" => $thr, "servers" => $srvs, "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => $gPubs], "migration_chain" => [], "issued_at_ms" => $ms, "retain_until_quarter" => $qr]];
  };
  $mkEntry = static function (string $aid, string $tag, string $pSlot, int $ob, int $depth, string $cl, string $sSk, string $sPk, string $rHash, ?string $rootSk): array {
    $a32 = hex2bin($aid); $slot = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . $tag, true);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot . $pSlot . chr($ob) . pack("V", $depth) . $cl . $sPk . $rHash . "\x00" . str_repeat("\0", 32), true);
    $cs = sodium_crypto_sign_detached($cd, $sSk);
    $hr = ($depth === 0) ? 1 : 0;
    $rs = ($depth === 0) ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot . $sPk, true), $rootSk) : str_repeat("\0", 64);
    $wire = "HMLK\x01" . $slot . $pSlot . chr($ob) . pack("V", $depth) . $cl . $sPk . $rHash . "\x00" . str_repeat("\0", 32) . $cs . chr($hr) . $rs . str_repeat("\x55", 361) . pack("P", 0);
    return ["slot" => $slot, "slotHex" => bin2hex($slot), "eh" => hash("sha256", "HUMOCO_LOCK_ENTRY_V1" . substr($wire, 0, 693), true), "hex" => bin2hex($wire)];
  };

  [, $info1] = $req("GET", "$u1/sync.php?info");
  $s1 = $srvInfo($u1, $sk1, $pk1, "creator");
  $s2 = $srvInfo($u2, $sk2, $pk2, "creator");
  $s3 = $srvInfo($u3, $sk3, $pk3, ["cosigner" => 0]);
  $s4 = $srvInfo($u4, $sk4, $pk4, "creator");
  [$cSk, $cPk, $cHex] = $kp("B19_C"); [$gSk, $gPk, $gHex] = $kp("B19_G");
  [$r0Sk, $r0Pk] = $kp("B19_R0"); [$eveSk, $evePk] = $kp("B19_EVE"); [$bobSk, $bobPk] = $kp("B19_BOB");

  // A) Unbound series limits (507) + zero pow_nonce accepted
  $s3Cre = $srvInfo($u3, $sk3, $pk3, "creator");
  [$aidSer, $mSer] = $mkMan([$s1, $s2, $s3Cre], [], 2, $q, $cHex, time() * 1000);
  $bSer1 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidSer) . hex2bin($s1["lock_pub"]));
  $bSer2 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidSer) . hex2bin($s2["lock_pub"]));
  $bSer3 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidSer) . hex2bin($s3Cre["lock_pub"]));
  [, $tSer1] = $ticket($u1, $sk1, $pk1, $aidSer, $q);
  [, $tSer2] = $ticket($u2, $sk2, $pk2, $aidSer, $q);
  [, $tSer3] = $ticket($u3, $sk3, $pk3, $aidSer, $q);
  $eA = $mkEntry($aidSer, str_repeat("\x11", 32), str_repeat("\0", 32), 0, 0, str_repeat("\xA1", 32), $r0Sk, $r0Pk, hash("sha3-256", $evePk, true), $cSk);
  $eB = $mkEntry($aidSer, str_repeat("\x11", 32), str_repeat("\0", 32), 0, 0, str_repeat("\xB1", 32), $r0Sk, $r0Pk, hash("sha3-256", $bobPk, true), $cSk);
  $eChildA = $mkEntry($aidSer, str_repeat("\x12", 32), $eA["slot"], 0, 1, str_repeat("\xA2", 32), $eveSk, $evePk, str_repeat("\x77", 32), null);
  $eChildB = $mkEntry($aidSer, str_repeat("\x13", 32), $eB["slot"], 0, 1, str_repeat("\xB2", 32), $bobSk, $bobPk, str_repeat("\x88", 32), null);
  $eExtra = $mkEntry($aidSer, str_repeat("\x14", 32), str_repeat("\0", 32), 0, 0, str_repeat("\xC1", 32), $r0Sk, $r0Pk, str_repeat("\x99", 32), $cSk);

  // S1 + S2 commit eB -> QC(eB)
  [, $r1B] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidSer, "bucket" => $bSer1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eB["hex"]], "manifest" => $mSer, "genesis_ticket" => $tSer1["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [, $r2B] = $req("POST", "$u2/sync.php?lock", json_encode(["anchor_id" => $aidSer, "bucket" => $bSer2, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eB["hex"]], "manifest" => $mSer, "genesis_ticket" => $tSer2["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  $qcB = ["slot" => $eB["slotHex"], "child_lock" => str_repeat("b1", 32), "receipts" => [$r1B["receipts"][0], $r2B["receipts"][0]]];

  // S1 commits eChildB too (count=2), then eExtra hits 507 bucket_entry_limit_reached!
  [$serChildC, ] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidSer, "bucket" => $bSer1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eChildB["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$ser507C, $ser507B] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidSer, "bucket" => $bSer1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eExtra["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);

  // B) Cosigner bound_root_slot + rotation threshold drop on S1/S2/S3/S4 (bound bucket only uses 2 slots before 507).
  $nowCo = time();
  [$aidCo, $mCo] = $mkMan([$s1, $s2, $s3], [$gHex], 2, $q, $cHex, $nowCo * 1000);
  $bCo1 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidCo) . hex2bin($s1["lock_pub"]));
  $bCo2 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidCo) . hex2bin($s2["lock_pub"]));
  $bCo3 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidCo) . hex2bin($s3["lock_pub"]));
  $bCo4 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidCo) . hex2bin($s4["lock_pub"]));
  $coR1 = $mkEntry($aidCo, str_repeat("\x21", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x11", 32), $r0Sk, $r0Pk, hash("sha3-256", $bobPk, true), $cSk);
  $coR2 = $mkEntry($aidCo, str_repeat("\x22", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x12", 32), $r0Sk, $r0Pk, str_repeat("\x99", 32), $cSk);
  $coCh1 = $mkEntry($aidCo, str_repeat("\x23", 32), $coR1["slot"], 0, 1, str_repeat("\x13", 32), $bobSk, $bobPk, hash("sha3-256", $bobPk, true), null);
  $coCh2 = $mkEntry($aidCo, str_repeat("\x24", 32), $coCh1["slot"], 0, 2, str_repeat("\x14", 32), $bobSk, $bobPk, str_repeat("\x62", 32), null);
  [, $tUnbound] = $ticket($u1, $sk1, $pk1, $aidCo, $q, null);
  [$unb422, ] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coR1["hex"]], "manifest" => $mCo, "genesis_ticket" => $tUnbound["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);

  [, $tB1] = $ticket($u1, $sk1, $pk1, $aidCo, $q, $coR1["slotHex"]);
  [, $tB2] = $ticket($u2, $sk2, $pk2, $aidCo, $q, $coR1["slotHex"]);
  [, $tB3] = $ticket($u3, $sk3, $pk3, $aidCo, $q, $coR1["slotHex"]);
  [$mp422C, $mp422B] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coCh1["hex"]], "manifest" => $mCo, "genesis_ticket" => $tB1["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$coOk1, ] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coR1["hex"]], "manifest" => $mCo, "genesis_ticket" => $tB1["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  $req("POST", "$u2/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo2, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coR1["hex"]], "manifest" => $mCo, "genesis_ticket" => $tB2["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo3, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coR1["hex"]], "manifest" => $mCo, "genesis_ticket" => $tB3["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$co403, ] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coR2["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$coChOk, ] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coCh1["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$co507C, $co507B] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coCh2["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);

  // Threshold drop without cosigner consent MUST return 400!
  $mkProp = static function (array $srvs, int $thr, array $cosigs) use ($aidCo, $q, $cSk, $encSrv, $nowCo): array {
    $sb = ""; foreach ($srvs as $s) $sb .= $encSrv($s);
    $dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidCo) . pack("P", 1) . pack("P", 2) . chr($thr) . chr(count($srvs)) . $sb . pack("v", 0) . pack("v", $q) . pack("P", $nowCo) . "\x00", true);
    $p = ["anchor_id" => $aidCo, "from_rev" => 1, "to_rev" => 2, "new_threshold" => $thr, "new_servers" => $srvs, "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $nowCo, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($dig, $cSk)), "cosigner_cosigs" => []];
    foreach ($cosigs as [$i, $sk]) $p["cosigner_cosigs"][] = ["cosigner_index" => $i, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $sk))];
    return $p;
  };
  [$drop400, ] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $mkProp([$s3], 1, [])]), ["Content-Type: application/json"]);

  // Valid growth rotation [s1,s2,s3] -> [s1,s2,s3,s4] carries bound_root_slot to s4 -> s4 rejects coR2 with 403!
  $pRot = $mkProp([$s1, $s2, $s3, $s4], 3, [[0, $gSk]]);
  [, $fr1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pRot]), ["Content-Type: application/json"]);
  [, $fr2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pRot]), ["Content-Type: application/json"]);
  [$imp4C, ] = $req("POST", "$u4/sync.php?lock_import", json_encode(["anchor_id" => $aidCo, "active_manifest" => $mCo, "proposal" => $pRot, "snapshots" => [$fr1["snapshot_export"], $fr2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $imp1] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aidCo, "active_manifest" => $mCo, "proposal" => $pRot, "snapshots" => [$fr1["snapshot_export"], $fr2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $imp2] = $req("POST", "$u2/sync.php?lock_import", json_encode(["anchor_id" => $aidCo, "active_manifest" => $mCo, "proposal" => $pRot, "snapshots" => [$fr1["snapshot_export"], $fr2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $imp3] = $req("POST", "$u3/sync.php?lock_import", json_encode(["anchor_id" => $aidCo, "active_manifest" => $mCo, "proposal" => $pRot, "snapshots" => [$fr1["snapshot_export"], $fr2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $imp4] = $req("POST", "$u4/sync.php?lock_import", json_encode(["anchor_id" => $aidCo, "active_manifest" => $mCo, "proposal" => $pRot, "snapshots" => [$fr1["snapshot_export"], $fr2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $ish = $imp4["import_ack"]["imported_state_hash"];
  $acks = [$imp1["import_ack"], $imp2["import_ack"], $imp3["import_ack"], $imp4["import_ack"]];
  [, $sc1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidCo, "proposal" => $pRot, "imported_state_hash" => $ish, "import_acks" => $acks]), ["Content-Type: application/json"]);
  [, $sc2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidCo, "proposal" => $pRot, "imported_state_hash" => $ish, "import_acks" => $acks]), ["Content-Type: application/json"]);
  $mCo2 = ["revision" => 2, "threshold" => 3, "servers" => [$s1, $s2, $s3, $s4], "successors" => [], "authority" => $mCo["authority"], "migration_chain" => [["anchor_id" => $aidCo, "genesis_manifest" => $mCo, "proposal" => $pRot, "imported_state_hash" => $ish, "import_acks" => $acks, "commit_sigs" => [$sc1["committee_signature"], $sc2["committee_signature"]]]], "issued_at_ms" => $nowCo * 1000, "retain_until_quarter" => $q];
  $req("POST", "$u4/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidCo, "new_manifest" => $mCo2, "import_snapshots" => [$fr1["snapshot_export"], $fr2["snapshot_export"]], "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  [$s4Root403, ] = $req("POST", "$u4/sync.php?lock", json_encode(["anchor_id" => $aidCo, "bucket" => $bCo4, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$coR2["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);

  // Mixed bound_root_slot FreezeSnapshots (s1 has bound_root_slot vs s3 cold-bootstrapped has null) MUST succeed & preserve bound_root_slot!
  [$aidMix, $mMix] = $mkMan([$s1, $s2, $s3], [$gHex], 2, $q, $cHex, ($nowCo * 1000) + 1);
  $bMix1 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidMix) . hex2bin($s1["lock_pub"]));
  $bMix4 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidMix) . hex2bin($s4["lock_pub"]));
  $mixR1 = $mkEntry($aidMix, str_repeat("\x25", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x15", 32), $r0Sk, $r0Pk, str_repeat("\x63", 32), $cSk);
  $mixR2 = $mkEntry($aidMix, str_repeat("\x26", 32), str_repeat("\0", 32), 0, 0, str_repeat("\x16", 32), $r0Sk, $r0Pk, str_repeat("\x64", 32), $cSk);
  [, $tMix1] = $ticket($u1, $sk1, $pk1, $aidMix, $q, $mixR1["slotHex"]);
  // Cold-bootstrap s3 via heartbeat before POST ?lock: POST ?lock without ticket MUST return 400, unbound ticket 422!
  $hbDig = hash("sha256", "HUMOCO_CREATOR_HB_V1" . hex2bin($aidMix) . pack("P", $nowCo), true);
  [$hb3C, ] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "current_manifest" => $mMix, "heartbeat" => ["anchor_id" => $aidMix, "timestamp_secs" => $nowCo, "sig" => bin2hex(sodium_crypto_sign_detached($hbDig, $cSk))]]), ["Content-Type: application/json"]);
  $bMix3 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidMix) . hex2bin($s3["lock_pub"]));
  [$cbNoTkt400, ] = $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aidMix, "bucket" => $bMix3, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mixR1["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [, $tMix3Unb] = $ticket($u3, $sk3, $pk3, $aidMix, $q, null);
  [$cbUnb422, ] = $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aidMix, "bucket" => $bMix3, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mixR1["hex"]], "manifest" => $mMix, "genesis_ticket" => $tMix3Unb["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidMix, "bucket" => $bMix1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$mixR1["hex"]], "manifest" => $mMix, "genesis_ticket" => $tMix1["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  // Propose on s1 (bound_root_slot=mixR1) and s3 (bound_root_slot=null), import both mixed snapshots to s4
  $sbMix = ""; foreach ([$s1, $s2, $s3, $s4] as $sv) $sbMix .= $encSrv($sv);
  $digMix = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidMix) . pack("P", 1) . pack("P", 2) . chr(3) . chr(4) . $sbMix . pack("v", 0) . pack("v", $q) . pack("P", $nowCo) . "\x00", true);
  $pMix = ["anchor_id" => $aidMix, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3, $s4], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $nowCo, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($digMix, $cSk)), "cosigner_cosigs" => [["cosigner_index" => 0, "sig" => bin2hex(sodium_crypto_sign_detached($digMix, $gSk))]]];
  [, $mf1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pMix]), ["Content-Type: application/json"]);
  [, $mf3] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pMix]), ["Content-Type: application/json"]);
  $mixSnaps = [$mf1["snapshot_export"], $mf3["snapshot_export"]];
  [$mixImpC, $mixImpB] = $req("POST", "$u4/sync.php?lock_import", json_encode(["anchor_id" => $aidMix, "active_manifest" => $mMix, "proposal" => $pMix, "snapshots" => $mixSnaps, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $mixImp1] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aidMix, "active_manifest" => $mMix, "proposal" => $pMix, "snapshots" => $mixSnaps, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $mixImp2] = $req("POST", "$u2/sync.php?lock_import", json_encode(["anchor_id" => $aidMix, "active_manifest" => $mMix, "proposal" => $pMix, "snapshots" => $mixSnaps, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $mixImp3] = $req("POST", "$u3/sync.php?lock_import", json_encode(["anchor_id" => $aidMix, "active_manifest" => $mMix, "proposal" => $pMix, "snapshots" => $mixSnaps, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $mixAcks = [$mixImp1["import_ack"], $mixImp2["import_ack"], $mixImp3["import_ack"], $mixImpB["import_ack"]];
  $mixIsh = $mixImpB["import_ack"]["imported_state_hash"];
  [, $mixSc1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidMix, "proposal" => $pMix, "imported_state_hash" => $mixIsh, "import_acks" => $mixAcks]), ["Content-Type: application/json"]);
  [, $mixSc3] = $req("POST", "$u3/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidMix, "proposal" => $pMix, "imported_state_hash" => $mixIsh, "import_acks" => $mixAcks]), ["Content-Type: application/json"]);
  $mMix2 = ["revision" => 2, "threshold" => 3, "servers" => [$s1, $s2, $s3, $s4], "successors" => [], "authority" => $mMix["authority"], "migration_chain" => [["anchor_id" => $aidMix, "genesis_manifest" => $mMix, "proposal" => $pMix, "imported_state_hash" => $mixIsh, "import_acks" => $mixAcks, "commit_sigs" => [$mixSc1["committee_signature"], $mixSc3["committee_signature"]]]], "issued_at_ms" => $nowCo * 1000, "retain_until_quarter" => $q];
  $req("POST", "$u4/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidMix, "new_manifest" => $mMix2, "import_snapshots" => $mixSnaps, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  $s4MixBkt = json_decode((string)file_get_contents($argv[15] . "/humoco_sync_data/.locks_meta/buckets/$bMix4.json"), true);
  $mixPreserved = ($s4MixBkt["bound_root_slot"] ?? null) === $mixR1["slotHex"];

  // C) Expired retention (2025-Q1) returns 410 retention_expired with NO revocation field
  $qExp = 2025 * 4;
  [$aidExp, ] = $mkMan([$s1], [], 1, $qExp, $cHex, time() * 1000);
  [$tExp410C, $tExp410B] = $ticket($u1, $sk1, $pk1, $aidExp, $qExp);

  // Also test expired known_head_receipt beats rollback tombstone (synthetic signed receipt for 2025-Q1 on u1)
  $expRcptB32 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidExp) . hex2bin($s1["lock_pub"]), true);
  // Load u1 secret key from disk to mint an authentic receipt for expired bucket and prove 410 beats rollback tombstone
  $u1KeyRaw = file_get_contents($argv[14] . "/humoco_sync_data/.lock_key.php");
  $u1LockSk = substr($u1KeyRaw, strlen("<?php http_response_code(403); __halt_compiler(); ?>\n"), 64);
  $krRn = random_bytes(32); $krBh = random_bytes(32);
  $krDig = hash("sha256", "HUMOCO_LOCK_RECEIPT_V1\x00" . hex2bin($s1["lock_pub"]) . $expRcptB32 . $eA["slot"] . str_repeat("\x11", 32) . $eA["eh"] . pack("v", $qExp) . pack("P", 1) . pack("P", 1) . $krBh . $krRn, true);
  $krExp = ["kind" => "first_write", "lock_pub" => $s1["lock_pub"], "bucket" => bin2hex($expRcptB32), "slot" => $eA["slotHex"], "child_lock" => str_repeat("11", 32), "entry_hash" => bin2hex($eA["eh"]), "retain_until_quarter" => $qExp, "manifest_revision" => 1, "write_seq" => 1, "bucket_head" => bin2hex($krBh), "recipient_nonce" => bin2hex($krRn), "sig" => bin2hex(sodium_crypto_sign_detached($krDig, $u1LockSk))];
  [$kr410C, $kr410B] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aidExp, "bucket" => bin2hex($expRcptB32), "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eA["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => $krExp]), ["Content-Type: application/json"]);

  echo json_encode([
    "pow_zero" => $info1["lock"]["pow_base_bits"] ?? -1,
    "cap_ser" => $info1["lock"]["max_entries_per_bucket"] ?? -1,
    "cap_bnd" => $info1["lock"]["max_entries_per_bound_bucket"] ?? -1,
    "ser_child" => $serChildC,
    "ser_507" => $ser507C,
    "ser_507_err" => $ser507B["error"] ?? "",
    "unb_422" => $unb422,
    "mp_422" => $mp422C,
    "mp_err" => $mp422B["error"] ?? "",
    "co_ok" => $coOk1,
    "co_403" => $co403,
    "co_ch_ok" => $coChOk,
    "co_507" => $co507C,
    "co_507_err" => $co507B["error"] ?? "",
    "drop_400" => $drop400,
    "imp4_ok" => $imp4C,
    "s4_root_403" => $s4Root403,
    "hb3_ok" => $hb3C,
    "cb_no_tkt_400" => $cbNoTkt400,
    "cb_unb_422" => $cbUnb422,
    "mix_imp_ok" => $mixImpC,
    "mix_preserved" => $mixPreserved,
    "t_exp_410" => $tExp410C,
    "t_exp_err" => $tExp410B["error"] ?? "",
    "t_exp_no_rev" => !array_key_exists("revocation", $tExp410B),
    "kr_410" => $kr410C,
    "kr_exp_err" => $kr410B["error"] ?? "",
    "kr_no_rev" => !array_key_exists("revocation", $kr410B),
    "s3_qc_payload" => ["aid" => $aidSer, "b3" => $bSer3, "m" => $mSer, "t3" => $tSer3["ticket"], "eA" => $eA["hex"], "cA" => $eChildA["hex"], "eB" => $eB["hex"], "cB" => $eChildB["hex"], "qcB" => $qcB],
  ]);
' "$P3_PORT1" "$P3_S1_SK" "$P3_S1_PK" "$P3_PORT2" "$P3_S2_SK" "$P3_S2_PK" "$P3_PORT3" "$P3_S3_SK" "$P3_S3_PK" "$P3_PORT4" "$P3_S4_SK" "$P3_S4_PK" "$QTR" "$TMP_DIR/p3_doc1" "$TMP_DIR/p3_doc4")"

# Separate Server-3 QC conflict promotion test on a dedicated default-cap PHP server (max_entries=1024)
P3_PORT5="$(pick_free_port)"
read -r P3_S5_SK P3_S5_PK <<< "$("$SERVER_BIN" sign-test keygen)"
P3_DOC5="$TMP_DIR/p3_doc5"
start_php_server "$P3_DOC5" "$P3_S5_PK" 50000 2 "$P3_PORT5" "$TMP_DIR/p3_5.log"
B19_QC="$(php -r '
  $u5 = "http://127.0.0.1:" . $argv[1]; $sk5 = $argv[2]; $pk5 = $argv[3];
  $p = json_decode($argv[4], true)["s3_qc_payload"];
  $u1 = "http://127.0.0.1:" . $argv[5]; $sk1 = $argv[6]; $pk1 = $argv[7];
  $u2 = "http://127.0.0.1:" . $argv[8]; $sk2 = $argv[9]; $pk2 = $argv[10];
  $q = (int)$argv[11];
  $req = static function (string $m, string $u, ?string $b = null, array $h = []): array {
    $ch = curl_init($u); $o = [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h];
    if ($b !== null) $o[CURLOPT_POSTFIELDS] = $b; curl_setopt_array($ch, $o);
    $r = curl_exec($ch); $c = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$c, json_decode((string)$r, true) ?: []];
  };
  $srv = static function (string $u, string $ask, string $apk, mixed $nom) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => $nom];
  };
  $tkt = static function (string $u, string $ask, string $apk, string $aid, int $qr) use ($req): array {
    $b = json_encode(["anchor_id" => $aid, "retain_until_quarter" => $qr, "bound_root_slot" => null, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $s = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $b), hex2bin($ask) . hex2bin($apk)));
    return $req("POST", "$u/sync.php?lock_ticket", $b, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $s"])[1]["ticket"];
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  [$cSk, , $cHex] = $kp("B19_C"); [$r0Sk, $r0Pk] = $kp("B19_R0"); [$eveSk, $evePk] = $kp("B19_EVE"); [$bobSk, $bobPk] = $kp("B19_BOB");
  $s1 = $srv($u1, $sk1, $pk1, "creator"); $s2 = $srv($u2, $sk2, $pk2, "creator"); $s5 = $srv($u5, $sk5, $pk5, "creator");
  $sb = ""; foreach ([$s1, $s2, $s5] as $s) $sb .= hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
  $nowQc = time();
  $aid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $sb . pack("v", 0) . hex2bin($cHex) . "\x00" . pack("P", $nowQc * 1000) . pack("v", $q), true));
  $m = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s5], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $nowQc * 1000, "retain_until_quarter" => $q];
  $mkE = static function (string $tag, string $pSlot, string $cl, string $sSk, string $sPk, string $rHash, int $depth, ?string $rootSk) use ($aid): array {
    $a32 = hex2bin($aid); $sl = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . $a32 . $tag, true);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $sl . $pSlot . "\x00" . pack("V", $depth) . $cl . $sPk . $rHash . "\x00" . str_repeat("\0", 32), true);
    $cs = sodium_crypto_sign_detached($cd, $sSk); $rs = ($depth === 0) ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $sl . $sPk, true), $rootSk) : str_repeat("\0", 64);
    $w = "HMLK\x01" . $sl . $pSlot . "\x00" . pack("V", $depth) . $cl . $sPk . $rHash . "\x00" . str_repeat("\0", 32) . $cs . ($depth === 0 ? "\x01" : "\x00") . $rs . str_repeat("\x55", 361) . pack("P", 0);
    return ["slot" => $sl, "slotHex" => bin2hex($sl), "hex" => bin2hex($w)];
  };
  $eA = $mkE(str_repeat("\x11", 32), str_repeat("\0", 32), str_repeat("\xA1", 32), $r0Sk, $r0Pk, hash("sha3-256", $evePk, true), 0, $cSk);
  $eB = $mkE(str_repeat("\x11", 32), str_repeat("\0", 32), str_repeat("\xB1", 32), $r0Sk, $r0Pk, hash("sha3-256", $bobPk, true), 0, $cSk);
  $cA = $mkE(str_repeat("\x12", 32), $eA["slot"], str_repeat("\xA2", 32), $eveSk, $evePk, str_repeat("\x77", 32), 1, null);
  $cB = $mkE(str_repeat("\x13", 32), $eB["slot"], str_repeat("\xB2", 32), $bobSk, $bobPk, str_repeat("\x88", 32), 1, null);
  $b1 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid) . hex2bin($s1["lock_pub"]));
  $b2 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid) . hex2bin($s2["lock_pub"]));
  $b5 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid) . hex2bin($s5["lock_pub"]));
  [, $r1] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b1, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eB["hex"]], "manifest" => $m, "genesis_ticket" => $tkt($u1, $sk1, $pk1, $aid, $q), "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [, $r2] = $req("POST", "$u2/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b2, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eB["hex"]], "manifest" => $m, "genesis_ticket" => $tkt($u2, $sk2, $pk2, $aid, $q), "known_head_receipt" => null]), ["Content-Type: application/json"]);
  $qc = ["slot" => $eB["slotHex"], "child_lock" => str_repeat("b1", 32), "receipts" => [$r1["receipts"][0], $r2["receipts"][0]]];
  $req("POST", "$u5/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b5, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eA["hex"], $cA["hex"]], "manifest" => $m, "genesis_ticket" => $tkt($u5, $sk5, $pk5, $aid, $q), "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$healC, $healB] = $req("POST", "$u5/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b5, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$eB["hex"], $cB["hex"]], "manifest" => null, "genesis_ticket" => null, "known_head_receipt" => null, "quorum_certificates" => [$qc]]), ["Content-Type: application/json"]);
  $bktJson = json_decode((string)file_get_contents($argv[12] . "/humoco_sync_data/.locks_meta/buckets/$b5.json"), true);
  $qStr = sprintf("%04d-Q%d", intdiv($q, 4), ($q % 4) + 1);
  $slotF = hash("sha256", "HUMOCO_SYNC_FILE_V1" . $eB["slot"] . hex2bin($s5["lock_pub"]));
  $staticWire = @file_get_contents($argv[12] . "/humoco_sync_data/locks/{$qStr}/$b5/$slotF.lock");
  $confHexes = $bktJson["conflicts"][$eB["slotHex"]]["entries"] ?? [];
  echo json_encode([
    "heal_code" => $healC,
    "heal_status" => $healB["status"] ?? "",
    "r0_kind" => $healB["receipts"][0]["kind"] ?? "",
    "r1_kind" => $healB["receipts"][1]["kind"] ?? "",
    "r1_mrev" => $healB["receipts"][1]["manifest_revision"] ?? -1,
    "r1_seq" => $healB["receipts"][1]["write_seq"] ?? -1,
    "conf_count" => count($confHexes),
    "static_group0_ok" => ($staticWire !== false && count($confHexes) === 2 && bin2hex($staticWire) === $confHexes[0]),
  ]);
' "$P3_PORT5" "$P3_S5_SK" "$P3_S5_PK" "$B19_OUT" "$P3_PORT1" "$P3_S1_SK" "$P3_S1_PK" "$P3_PORT2" "$P3_S2_SK" "$P3_S2_PK" "$QTR" "$P3_DOC5")"
stop_php_server
kill "$P3_PID1" "$P3_PID2" "$P3_PID3" "$P3_PID4" 2>/dev/null || true

assert_contains "$B19_OUT" '"pow_zero":0' "PLAN-03 PHP: pow_base_bits defaults to 0"
assert_contains "$B19_OUT" '"cap_ser":2' "PLAN-03 PHP: ?info exposes max_entries_per_bucket"
assert_contains "$B19_OUT" '"cap_bnd":2' "PLAN-03 PHP: ?info exposes max_entries_per_bound_bucket"
assert_contains "$B19_OUT" '"ser_child":200' "PLAN-03 PHP: zero pow_nonce passes and writes 2nd entry"
assert_contains "$B19_OUT" '"ser_507":507' "PLAN-03 PHP: enforces 507 on max_entries_per_bucket"
assert_contains "$B19_OUT" '"ser_507_err":"bucket_entry_limit_reached"' "PLAN-03 PHP: reports bucket_entry_limit_reached"
assert_contains "$B19_OUT" '"unb_422":422' "PLAN-03 PHP: cosigner bucket rejects unbound GenesisTicket (422)"
assert_contains "$B19_OUT" '"mp_422":422' "PLAN-03 PHP: missing parent returns 422"
assert_contains "$B19_OUT" '"mp_err":"missing_parent"' "PLAN-03 PHP: missing parent returns canonical missing_parent error"
assert_contains "$B19_OUT" '"co_ok":200' "PLAN-03 PHP: bound cosigner root succeeds (200)"
assert_contains "$B19_OUT" '"co_403":403' "PLAN-03 PHP: rejects 2nd depth=0 root on bound bucket (403)"
assert_contains "$B19_OUT" '"co_ch_ok":200' "PLAN-03 PHP: bound bucket commits 2nd entry (200)"
assert_contains "$B19_OUT" '"co_507":507' "PLAN-03 PHP: bound bucket enforces 3rd entry 507 limit"
assert_contains "$B19_OUT" '"co_507_err":"bucket_entry_limit_reached"' "PLAN-03 PHP: bound bucket reports bucket_entry_limit_reached"
assert_contains "$B19_OUT" '"drop_400":400' "PLAN-03 PHP: lock_rotation rejects threshold drop without full cosigner consent (400)"
assert_contains "$B19_OUT" '"imp4_ok":200' "PLAN-03 PHP: bound_root_slot imports cleanly across rotation (200)"
assert_contains "$B19_OUT" '"s4_root_403":403' "PLAN-03 PHP: target server retains bound_root_slot and rejects 2nd root (403)"
assert_contains "$B19_OUT" '"hb3_ok":200' "PLAN-03 PHP: heartbeat cold-bootstrap returns 200"
assert_contains "$B19_OUT" '"cb_no_tkt_400":400' "PLAN-03 PHP: cold-bootstrapped bucket still requires GenesisTicket on POST ?lock"
assert_contains "$B19_OUT" '"cb_unb_422":422' "PLAN-03 PHP: cold-bootstrapped cosigner bucket rejects unbound ticket (422)"
assert_contains "$B19_OUT" '"mix_imp_ok":200' "PLAN-03 PHP: mixed bound_root_slot + null FreezeSnapshots import cleanly (200)"
assert_contains "$B19_OUT" '"mix_preserved":true' "PLAN-03 PHP: mixed import preserves bound_root_slot on target server"
assert_contains "$B19_OUT" '"t_exp_410":410' "PLAN-03 PHP: expired ?lock_ticket returns 410"
assert_contains "$B19_OUT" '"t_exp_err":"retention_expired"' "PLAN-03 PHP: expired ?lock_ticket returns retention_expired"
assert_contains "$B19_OUT" '"t_exp_no_rev":true' "PLAN-03 PHP: 410 retention_expired omits revocation object"
assert_contains "$B19_OUT" '"kr_410":410' "PLAN-03 PHP: expired known_head_receipt returns 410 instead of SelfFrozen tombstone"
assert_contains "$B19_OUT" '"kr_exp_err":"retention_expired"' "PLAN-03 PHP: expired known_head_receipt returns retention_expired"
assert_contains "$B19_OUT" '"kr_no_rev":true' "PLAN-03 PHP: expired known_head_receipt omits revocation object"
assert_contains "$B19_QC" '"heal_code":200' "PLAN-03 PHP: Server-3 QC conflict promotion returns 200"
assert_contains "$B19_QC" '"heal_status":"ok"' "PLAN-03 PHP: Server-3 QC conflict promotion returns status=ok"
assert_contains "$B19_QC" '"r0_kind":"conflict_seen"' "PLAN-03 PHP: Server-3 never signs second FirstWrite for conflicting parent"
assert_contains "$B19_QC" '"r1_kind":"first_write"' "PLAN-03 PHP: Server-3 signs FirstWrite for child_of_B even with Eve poisoned ob=0 claim"
assert_contains "$B19_QC" '"r1_mrev":1' "PLAN-04 PHP: LockReceipt includes manifest_revision=1"
assert_contains "$B19_QC" '"r1_seq":3' "PLAN-03 PHP: Server-3 increments write_seq only for committed child_of_B"
assert_contains "$B19_QC" '"conf_count":2' "PLAN-03 PHP: Server-3 preserves [A, B] conflict pair in bucket metadata"
assert_contains "$B19_QC" '"static_group0_ok":true' "PLAN-03 PHP: Server-3 promoted conflict keeps serving 701B group[0]"

# ---------------------------------------------------------------------------
# Wave 1 Chaos Hardening Regressions (WS-4 fail-closed config, WS-5 strict JSON, WS-2b Option X)
# ---------------------------------------------------------------------------

# WS-4 (BUG-A2): Fail-closed HTTP 503 on invalid PHP lock pow config (17, 'high', -1)
for bad_cfg_pair in "'ticket_pow_bits' => 17" "'ticket_pow_bits' => 'high'" "'pow_base_bits' => -1"; do
  BAD_PORT="$(pick_free_port)"
  BAD_DOC="$TMP_DIR/bad_pow_${BAD_PORT}"
  mkdir -p "$BAD_DOC"
  cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/lock_rotation.php" "$BAD_DOC/"
  read -r _BAD_SK BAD_PK <<< "$("$SERVER_BIN" sign-test keygen)"
  cat > "$BAD_DOC/config.php" <<EOF
<?php
return [
    'admin_pubkey' => '${BAD_PK}',
    'data_dir' => 'humoco_sync_data',
    'lock' => ['enabled' => true, ${bad_cfg_pair}],
];
EOF
  php -S "127.0.0.1:${BAD_PORT}" -t "$BAD_DOC" "$BAD_DOC/sync.php" > "$TMP_DIR/bad_${BAD_PORT}.log" 2>&1 &
  BAD_PID=$!
  BAD_CODE=""
  for _ in $(seq 1 30); do
    BAD_CODE="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${BAD_PORT}/sync.php?info" || true)"
    [[ "$BAD_CODE" != "000" && -n "$BAD_CODE" ]] && break
    sleep 0.1
  done
  kill "$BAD_PID" 2>/dev/null || true
  wait "$BAD_PID" 2>/dev/null || true
  assert_eq "$BAD_CODE" "503" "WS-4 PHP: fail-closed 503 on invalid config (${bad_cfg_pair})"
done

# WS-5 (BUG-A3) & WS-2b (Option X): Strict JSON duplicate-key 400 + unanimous 0s timelock
W1_PORT1="$(pick_free_port)"
read -r W1_S1_SK W1_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W1_S2_SK W1_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
start_php_server "$TMP_DIR/w1_doc1" "$W1_S1_PK" 50000 2 "$W1_PORT1" "$TMP_DIR/w1_1.log"
W1_PID1="$PHP_PID"; PHP_PID=""
W1_PORT2="$(pick_free_port)"
start_php_server "$TMP_DIR/w1_doc2" "$W1_S2_PK" 50000 2 "$W1_PORT2" "$TMP_DIR/w1_2.log"
W1_PID2="$PHP_PID"; PHP_PID=""

W1_OUT="$(php -r '
  $u1 = "http://127.0.0.1:" . $argv[1]; $sk1 = $argv[2]; $pk1 = $argv[3];
  $u2 = "http://127.0.0.1:" . $argv[4]; $sk2 = $argv[5]; $pk2 = $argv[6];
  $req = static function (string $m, string $u, ?string $b = null, array $h = []): array {
    $ch = curl_init($u); $o = [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h];
    if ($b !== null) $o[CURLOPT_POSTFIELDS] = $b; curl_setopt_array($ch, $o);
    $r = curl_exec($ch); $c = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return [$c, json_decode((string)$r, true)];
  };
  $adminPut = static function (string $q, string $canonicalPrefix, string $body) use ($req, $u1, $sk1, $pk1): int {
    $ts = time(); $n = bin2hex(random_bytes(16)); $bh = hash("sha256", $body);
    $msg = "HUMOCO-DROP-ADMIN-V1\n{$canonicalPrefix}\n{$ts}\n{$n}\n{$bh}";
    $s = bin2hex(sodium_crypto_sign_detached($msg, hex2bin($sk1) . hex2bin($pk1)));
    [$c, ] = $req("PUT", "$u1/sync.php?$q", $body, ["Content-Type: application/json", "X-Drop-Pubkey: $pk1", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $s"]);
    return $c;
  };
  // WS-5 checks across all 9 HTTP JSON endpoints + non-400 baselines
  [, $st1] = $req("GET", "$u1/sync.php?lock_selftest");
  $lp1 = $st1["lock_pub"];
  $dupTicket = $req("POST", "$u1/sync.php?lock_ticket", "{\"anchor_id\":\"aa\",\"\\u0061nchor_id\":\"bb\"}", ["Content-Type: application/json"])[0];
  $dupLock = $req("POST", "$u1/sync.php?lock", "{\"probe\":true,\"probe\":false}", ["Content-Type: application/json"])[0];
  $dupFreeze = $req("POST", "$u1/sync.php?lock_freeze", "{\"action\":\"fetch_snapshot\",\"action\":\"pre_freeze\"}", ["Content-Type: application/json"])[0];
  $dupImport = $req("POST", "$u1/sync.php?lock_import", "{\"anchor_id\":\"aa\",\"anchor_id\":\"bb\"}", ["Content-Type: application/json"])[0];
  $dupCommit = $req("POST", "$u1/sync.php?lock_commit", "{\"action\":\"sign_commit\",\"action\":\"finalize\"}", ["Content-Type: application/json"])[0];
  $dupDel = $adminPut("lock_delegate", "PUT_LOCK_DELEGATE", "{\"admin_pub\":\"aa\",\"admin_pub\":\"bb\"}");
  $dupMem = $adminPut("members&channel=post", "PUT_MEMBERS\npost", "{\"pubkeys\":[],\"pubkeys\":[]}");
  $dupAdmCfg = $adminPut("admin_config", "PUT_ADMIN_CONFIG\n", "{\"max_total_storage_mb\":10,\"max_members\":1,\"max_members\":2,\"max_user_storage_mb\":10}");
  $dupRevoke = $adminPut("revoke", "PUT_REVOKE", "{\"notice\":{\"drop_pub\":\"aa\",\"drop_pub\":\"bb\"}}");
  $baseTicket = $req("POST", "$u1/sync.php?lock_ticket", json_encode(["anchor_id" => str_repeat("11", 32), "retain_until_quarter" => 8143, "bound_root_slot" => null, "pow_timestamp" => 1, "pow_nonce" => 0]), ["Content-Type: application/json"])[0];
  $baseLock = $req("POST", "$u1/sync.php?lock", json_encode(["probe" => true, "client_nonce" => str_repeat("11", 32)]), ["Content-Type: application/json"])[0];
  $baseFreeze = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "fetch_snapshot", "anchor_id" => str_repeat("11", 32)]), ["Content-Type: application/json"])[0];
  $baseDel = $adminPut("lock_delegate", "PUT_LOCK_DELEGATE", json_encode(["admin_pub" => $pk1, "lock_pub" => $lp1, "write_url" => "https://a/s", "read_url" => "https://a/r", "issued_at" => 1, "sig" => str_repeat("00", 64)]));
  $baseMem = $adminPut("members&channel=post", "PUT_MEMBERS\npost", "{\"pubkeys\":[]}");
  $baseAdmCfg = $adminPut("admin_config", "PUT_ADMIN_CONFIG\n", "{\"max_total_storage_mb\":10,\"max_members\":1,\"max_user_storage_mb\":10}");
  $okNullRevoke = $adminPut("revoke", "PUT_REVOKE", "null");

  // WS-2b (Option X): Co-signer manifest unanimous 0s replacement vs partial 72h 409
  $srv = static function (string $u, string $ask, string $apk, mixed $nom) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => $nom];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . ($s["nominated_by"] === "creator" ? "\x00" : "\x01" . chr((int)$s["nominated_by"]["cosigner"]));
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  [$cSk, , $cHex] = $kp("W1OPT_C"); [$gSk, , $gHex] = $kp("W1OPT_G"); [$r0Sk, $r0Pk] = $kp("W1OPT_R0");
  $s1 = $srv($u1, $sk1, $pk1, "creator"); $s2 = $srv($u2, $sk2, $pk2, ["cosigner" => 0]);
  $q = (int)gmdate("Y") * 4 + intdiv((int)gmdate("n") - 1, 3) + 8; $now = time();
  $aid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x02" . $encSrv($s1) . $encSrv($s2) . pack("v", 0) . hex2bin($cHex) . "\x01" . hex2bin($gHex) . pack("P", $now * 1000) . pack("v", $q), true));
  $m = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex]], "migration_chain" => [], "issued_at_ms" => $now * 1000, "retain_until_quarter" => $q];
  $sl = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid) . str_repeat("\x31", 32), true);
  $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . hex2bin($aid) . $sl . str_repeat("\0", 32) . "\x00" . pack("V", 0) . str_repeat("\x41", 32) . $r0Pk . str_repeat("\x51", 32) . "\x00" . str_repeat("\0", 32), true);
  $rs = sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . hex2bin($aid) . $sl . $r0Pk, true), $cSk);
  $e0Hex = bin2hex("HMLK\x01" . $sl . str_repeat("\0", 32) . "\x00" . pack("V", 0) . str_repeat("\x41", 32) . $r0Pk . str_repeat("\x51", 32) . "\x00" . str_repeat("\0", 32) . sodium_crypto_sign_detached($cd, $r0Sk) . "\x01" . $rs . str_repeat("\x55", 361) . pack("P", 0));
  foreach ([[$u1, $sk1, $pk1, $s1], [$u2, $sk2, $pk2, $s2]] as [$u, $sk, $pk, $se]) {
    $tb = json_encode(["anchor_id" => $aid, "retain_until_quarter" => $q, "bound_root_slot" => bin2hex($sl), "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($sk) . hex2bin($pk)));
    [, $tkt] = $req("POST", "$u/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $pk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    $b = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid) . hex2bin($se["lock_pub"]));
    $req("POST", "$u/sync.php?lock", json_encode(["anchor_id" => $aid, "bucket" => $b, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e0Hex], "manifest" => $m, "genesis_ticket" => $tkt["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  }
  $mkProp = static function (int $ts, bool $unanimous) use ($aid, $s1, $s2, $q, $cSk, $gSk, $encSrv): array {
    $dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid) . pack("P", 1) . pack("P", 2) . chr(2) . chr(2) . $encSrv($s1) . $encSrv($s2) . pack("v", 0) . pack("v", $q) . pack("P", $ts) . "\x00", true);
    return ["anchor_id" => $aid, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $ts, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($dig, $cSk)), "cosigner_cosigs" => $unanimous ? [["cosigner_index" => 0, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $gSk))]] : []];
  };
  $pPartial = $mkProp($now - 10, false);
  $expM = ["revision" => 1, "threshold" => 1, "servers" => [$s1], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $now * 1000, "retain_until_quarter" => 8080];
  $expAid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x01\x01" . $encSrv($s1) . pack("v", 0) . hex2bin($cHex) . "\x00" . pack("P", $now * 1000) . pack("v", 8080), true));
  $expDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($expAid) . pack("P", 1) . pack("P", 2) . "\x01\x01" . $encSrv($s1) . pack("v", 0) . pack("v", 8080) . pack("P", $now - 10) . "\x00", true);
  $expProp = ["anchor_id" => $expAid, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 1, "new_servers" => [$s1], "new_successors" => [], "retain_until_quarter" => 8080, "proposed_at" => $now - 10, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($expDig, $cSk)), "cosigner_cosigs" => []];
  $baseImport = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $expAid, "active_manifest" => $expM, "proposal" => $expProp, "snapshots" => [], "quorum_certificates" => []]), ["Content-Type: application/json"])[0];
  $baseCommit = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $expAid, "proposal" => $expProp, "imported_state_hash" => str_repeat("22", 32), "import_acks" => []]), ["Content-Type: application/json"])[0];

  [, $fp1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pPartial]), ["Content-Type: application/json"]);
  $forgedFull = $pPartial;
  $forgedFull["cosigner_cosigs"] = [["cosigner_index" => 0, "sig" => str_repeat("aa", 64)]];
  [$forgedCommit409, ] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid, "proposal" => $forgedFull, "imported_state_hash" => str_repeat("22", 32), "import_acks" => []]), ["Content-Type: application/json"]);
  [$partImp409, ] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid, "active_manifest" => $m, "proposal" => $pPartial, "snapshots" => [$fp1["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $vDig = hash("sha256", "HUMOCO_MIGRATION_VETO_V1" . hex2bin($aid) . pack("P", 1) . hex2bin($fp1["proposal_hash"]) . hex2bin($gHex) . pack("P", $now + 1), true);
  $veto = ["anchor_id" => $aid, "from_rev" => 1, "proposal_hash" => $fp1["proposal_hash"], "vetoer_pub" => $gHex, "vetoed_at" => $now + 1, "sig" => bin2hex(sodium_crypto_sign_detached($vDig, $gSk))];
  [$vetoCode, ] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => $veto]), ["Content-Type: application/json"]);

  $pUnan = $mkProp($now - 5, true);
  [, $fu1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pUnan]), ["Content-Type: application/json"]);
  [, $fu2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $pUnan]), ["Content-Type: application/json"]);
  [$unanImp1C, ] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid, "active_manifest" => $m, "proposal" => $pUnan, "snapshots" => [$fu1["snapshot_export"], $fu2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);

  // 2-cosigner Option X parity: 1-of-2 keeps 72h (409), 2-of-2 commits immediately (0s / 200)
  [$g2Sk, , $g2Hex] = $kp("W1OPT_G2");
  $aid2 = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x02" . $encSrv($s1) . $encSrv($s2) . pack("v", 0) . hex2bin($cHex) . "\x02" . hex2bin($gHex) . hex2bin($g2Hex) . pack("P", $now * 1000) . pack("v", $q), true));
  $m2 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex, $g2Hex]], "migration_chain" => [], "issued_at_ms" => $now * 1000, "retain_until_quarter" => $q];
  $sl2 = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid2) . str_repeat("\x32", 32), true);
  $cd2 = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . hex2bin($aid2) . $sl2 . str_repeat("\0", 32) . "\x00" . pack("V", 0) . str_repeat("\x42", 32) . $r0Pk . str_repeat("\x52", 32) . "\x00" . str_repeat("\0", 32), true);
  $rs2 = sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . hex2bin($aid2) . $sl2 . $r0Pk, true), $cSk);
  $e20Hex = bin2hex("HMLK\x01" . $sl2 . str_repeat("\0", 32) . "\x00" . pack("V", 0) . str_repeat("\x42", 32) . $r0Pk . str_repeat("\x52", 32) . "\x00" . str_repeat("\0", 32) . sodium_crypto_sign_detached($cd2, $r0Sk) . "\x01" . $rs2 . str_repeat("\x55", 361) . pack("P", 0));
  foreach ([[$u1, $sk1, $pk1, $s1], [$u2, $sk2, $pk2, $s2]] as [$u, $sk, $pk, $se]) {
    $tb = json_encode(["anchor_id" => $aid2, "retain_until_quarter" => $q, "bound_root_slot" => bin2hex($sl2), "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($sk) . hex2bin($pk)));
    [, $tkt] = $req("POST", "$u/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $pk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    $b = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid2) . hex2bin($se["lock_pub"]));
    $req("POST", "$u/sync.php?lock", json_encode(["anchor_id" => $aid2, "bucket" => $b, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$e20Hex], "manifest" => $m2, "genesis_ticket" => $tkt["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  }
  $mkProp2 = static function (int $ts, int $cosigs) use ($aid2, $s1, $s2, $q, $cSk, $gSk, $g2Sk, $encSrv): array {
    $dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid2) . pack("P", 1) . pack("P", 2) . chr(2) . chr(2) . $encSrv($s1) . $encSrv($s2) . pack("v", 0) . pack("v", $q) . pack("P", $ts) . "\x00", true);
    $cs = [];
    if ($cosigs >= 1) $cs[] = ["cosigner_index" => 0, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $gSk))];
    if ($cosigs >= 2) $cs[] = ["cosigner_index" => 1, "sig" => bin2hex(sodium_crypto_sign_detached($dig, $g2Sk))];
    return ["anchor_id" => $aid2, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $ts, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($dig, $cSk)), "cosigner_cosigs" => $cs];
  };
  $p1of2 = $mkProp2($now - 6, 1);
  [, $f1of2] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $p1of2]), ["Content-Type: application/json"]);
  [$imp1of2, ] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid2, "active_manifest" => $m2, "proposal" => $p1of2, "snapshots" => [$f1of2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $v2Dig = hash("sha256", "HUMOCO_MIGRATION_VETO_V1" . hex2bin($aid2) . pack("P", 1) . hex2bin($f1of2["proposal_hash"]) . hex2bin($g2Hex) . pack("P", $now + 1), true);
  $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => ["anchor_id" => $aid2, "from_rev" => 1, "proposal_hash" => $f1of2["proposal_hash"], "vetoer_pub" => $g2Hex, "vetoed_at" => $now + 1, "sig" => bin2hex(sodium_crypto_sign_detached($v2Dig, $g2Sk))]]), ["Content-Type: application/json"]);
  $p2of2 = $mkProp2($now - 3, 2);
  [, $f2of2_1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $p2of2]), ["Content-Type: application/json"]);
  [, $f2of2_2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $p2of2]), ["Content-Type: application/json"]);
  [$imp2of2, ] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid2, "active_manifest" => $m2, "proposal" => $p2of2, "snapshots" => [$f2of2_1["snapshot_export"], $f2of2_2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  echo json_encode([
    "dup" => [$dupTicket, $dupLock, $dupFreeze, $dupImport, $dupCommit, $dupDel, $dupMem, $dupAdmCfg, $dupRevoke],
    "base" => [$baseTicket, $baseLock, $baseFreeze, $baseImport, $baseCommit, $baseDel, $baseMem, $baseAdmCfg, $okNullRevoke],
    "forged_commit_409" => $forgedCommit409,
    "part_409" => $partImp409,
    "part_72h" => (($fp1["effective_at"] ?? 0) - $now) >= 259100,
    "veto_200" => $vetoCode,
    "unan_eff" => abs(($fu1["effective_at"] ?? 0) - $now) <= 30,
    "unan_200" => $unanImp1C,
    "one_of_two_409" => $imp1of2,
    "one_of_two_72h" => (($f1of2["effective_at"] ?? 0) - $now) >= 259100,
    "two_of_two_eff" => abs(($f2of2_1["effective_at"] ?? 0) - $now) <= 30,
    "two_of_two_200" => $imp2of2,
  ]);
' "$W1_PORT1" "$W1_S1_SK" "$W1_S1_PK" "$W1_PORT2" "$W1_S2_SK" "$W1_S2_PK")"
kill "$W1_PID1" "$W1_PID2" 2>/dev/null || true
assert_contains "$W1_OUT" '"dup":[400,400,400,400,400,400,400,400,400]' "WS-5 PHP: all 9 JSON endpoints reject duplicate keys (400)"
assert_contains "$W1_OUT" '"base":[401,200,404,410,410,401,200,200,200]' "WS-5 PHP: all 9 JSON endpoints pass non-400 post-parse baselines"
assert_contains "$W1_OUT" '"forged_commit_409":409' "WS-2b PHP: sign_commit rejects forged cosigner_cosigs against 72h voted proposal (409)"
assert_contains "$W1_OUT" '"part_409":409' "WS-2b PHP: partial cosig keeps 72h timelock (409)"
assert_contains "$W1_OUT" '"part_72h":true' "WS-2b PHP: partial cosig sets >=72h effective_at"
assert_contains "$W1_OUT" '"veto_200":200' "WS-2b PHP: cosigner veto succeeds during 72h timelock (200)"
assert_contains "$W1_OUT" '"unan_eff":true' "WS-2b PHP: unanimous cosigs set 0s effective_at"
assert_contains "$W1_OUT" '"unan_200":200' "WS-2b PHP: unanimous cosigs import immediately at 0s (200)"
assert_contains "$W1_OUT" '"one_of_two_409":409' "WS-2b PHP: 1-of-2 cosigners keeps 72h timelock (409)"
assert_contains "$W1_OUT" '"one_of_two_72h":true' "WS-2b PHP: 1-of-2 cosigners sets >=72h effective_at"
assert_contains "$W1_OUT" '"two_of_two_eff":true' "WS-2b PHP: 2-of-2 cosigners sets 0s effective_at"
assert_contains "$W1_OUT" '"two_of_two_200":200' "WS-2b PHP: 2-of-2 cosigners imports immediately at 0s (200)"

echo "--- Test W2: #10a static conflict slot, #7b/#7c import DAG, #8b admin_pub hijack, #13a issued_at_ms ---"
read -r W2_S1_SK W2_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W2_S2_SK W2_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W2_S3_SK W2_S3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W2_S4_SK W2_S4_PK <<< "$("$SERVER_BIN" sign-test keygen)"
W2_PORT1="$(pick_free_port)"
start_php_server "$TMP_DIR/w2_doc1" "$W2_S1_PK" 50000 8 "$W2_PORT1" "$TMP_DIR/w2_php1.log" 0
W2_PID1="$PHP_PID"; PHP_PID=""
W2_PORT2="$(pick_free_port)"
start_php_server "$TMP_DIR/w2_doc2" "$W2_S2_PK" 50000 8 "$W2_PORT2" "$TMP_DIR/w2_php2.log" 0
W2_PID2="$PHP_PID"; PHP_PID=""
W2_PORT3="$(pick_free_port)"
start_php_server "$TMP_DIR/w2_doc3" "$W2_S3_PK" 50000 8 "$W2_PORT3" "$TMP_DIR/w2_php3.log" 0
W2_PID3="$PHP_PID"; PHP_PID=""
W2_PORT4="$(pick_free_port)"
start_php_server "$TMP_DIR/w2_doc4" "$W2_S4_PK" 50000 8 "$W2_PORT4" "$TMP_DIR/w2_php4.log" 0
W2_PID4="$PHP_PID"; PHP_PID=""
W2_OUT="$(php -r '
  error_reporting(E_ALL);
  [, $p1, $sk1, $pk1, $p2, $sk2, $pk2, $p3, $sk3, $pk3, $p4, $sk4, $pk4] = $argv;
  [$u1, $u2, $u3, $u4] = ["http://127.0.0.1:$p1", "http://127.0.0.1:$p2", "http://127.0.0.1:$p3", "http://127.0.0.1:$p4"];
  $req = static function (string $m, string $u, string $b = "", array $h = []): array {
    $c = curl_init($u);
    curl_setopt_array($c, [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h, CURLOPT_POSTFIELDS => $b]);
    $out = curl_exec($c); $code = curl_getinfo($c, CURLINFO_HTTP_CODE); curl_close($c);
    return [$code, json_decode((string)$out, true), (string)$out];
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  $srv = static function (string $u, string $ask, string $apk, mixed $nom) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => $nom];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . ($s["nominated_by"] === "creator" ? "\x00" : "\x01" . chr((int)$s["nominated_by"]["cosigner"]));
  $fmtQ = static function (int $q): string { $y = intdiv($q, 4); $qn = ($q % 4) + 1; return sprintf("%04d-Q%d", $y, $qn); };
  $mkEntry = static function (string $aidHex, string $slot32, string $par32, int $ob, int $depth, string $childHex, $sendSk, $sendPk, string $recvH32, ?string $chgH32, $cMigSk = null): array {
    $a32 = hex2bin($aidHex); $c32 = hex2bin($childHex);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot32 . $par32 . chr($ob) . pack("V", $depth) . $c32 . $sendPk . $recvH32 . ($chgH32 !== null ? "\x01" . $chgH32 : "\x00" . str_repeat("\0", 32)), true);
    $cSig = sodium_crypto_sign_detached($cd, $sendSk);
    $rmFlag = $depth === 0 ? "\x01" : "\x00";
    $rmSig = $depth === 0 ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot32 . $sendPk, true), $cMigSk) : str_repeat("\0", 64);
    $wire = "HMLK\x01" . $slot32 . $par32 . chr($ob) . pack("V", $depth) . $c32 . $sendPk . $recvH32 . ($chgH32 !== null ? "\x01" . $chgH32 : "\x00" . str_repeat("\0", 32)) . $cSig . $rmFlag . $rmSig . str_repeat(chr(0x30 + $depth), 361) . pack("P", 0);
    return ["hex" => bin2hex($wire), "wire" => $wire, "eh" => hash("sha256", "HUMOCO_LOCK_ENTRY_V1" . substr($wire, 0, 693), true), "slot" => $slot32];
  };
  $postTicketAndLock = static function (string $u, string $ask, string $apk, string $aidHex, int $q, array $m, array $entriesHex, ?array $qcs = null, ?string $brsHex = null) use ($req): array {
    $tb = json_encode(["anchor_id" => $aidHex, "retain_until_quarter" => $q, "bound_root_slot" => $brsHex, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($ask) . hex2bin($apk)));
    [, $tkt] = $req("POST", "$u/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    $seLp = ""; foreach ($m["servers"] as $sv) { if ($sv["admin_pub"] === $apk) $seLp = $sv["lock_pub"]; }
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidHex) . hex2bin($seLp));
    $body = ["anchor_id" => $aidHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => $entriesHex, "manifest" => $m, "genesis_ticket" => $tkt["ticket"], "known_head_receipt" => null];
    if ($qcs !== null) $body["quorum_certificates"] = $qcs;
    return $req("POST", "$u/sync.php?lock", json_encode($body), ["Content-Type: application/json"]);
  };

  [$cSk, , $cHex] = $kp("W2_C"); [$gSk, , $gHex] = $kp("W2_G"); [$attSk, , $attHex] = $kp("W2_ATT");
  [$kR0, $pR0] = $kp("W2_R0"); [$kR0r, $pR0r] = $kp("W2_R0R"); [$kP1, $pP1] = $kp("W2_P1"); [$kP2, $pP2] = $kp("W2_P2");
  [$kWinN, $pWinN] = $kp("W2_WN"); [$kLoseN, $pLoseN] = $kp("W2_LN"); [$kLeaf, $pLeaf] = $kp("W2_LEAF");
  $s1 = $srv($u1, $sk1, $pk1, "creator"); $s2 = $srv($u2, $sk2, $pk2, "creator"); $s2Cos = $srv($u2, $sk2, $pk2, ["cosigner" => 0]); $s3 = $srv($u3, $sk3, $pk3, "creator");
  $q = (int)gmdate("Y") * 4 + intdiv((int)gmdate("n") - 1, 3) + 8; $now = time(); $qStr = $fmtQ($q);

  // 1) #10a live QC healing + #7b mixed-depth + #7c orphan pruning + #8b hijack + #13a forged rev2 issued_at_ms
  $aid = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x02" . $encSrv($s1) . $encSrv($s2Cos) . pack("v", 1) . $encSrv($s3) . hex2bin($cHex) . "\x01" . hex2bin($gHex) . pack("P", ($now - 31*86400)*1000) . pack("v", $q), true));
  $m1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2Cos], "successors" => [$s3], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex]], "migration_chain" => [], "issued_at_ms" => ($now - 31*86400)*1000, "retain_until_quarter" => $q];
  $sl = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid) . str_repeat(chr($t), 32), true);
  $hPk = static fn(string $pk) => hash("sha3-256", $pk, true);
  // Note: 2-server creator-no-cosigner manifest for fast freeze/import test, plus cosigner manifest m1 for #8b/#13a
  $aidNoG = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x02" . $encSrv($s1) . $encSrv($s2) . pack("v", 1) . $encSrv($s3) . hex2bin($cHex) . "\x00" . pack("P", $now*1000) . pack("v", $q), true));
  $mNoG = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2], "successors" => [$s3], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $now*1000, "retain_until_quarter" => $q];
  $sn = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidNoG) . str_repeat(chr($t), 32), true);

  // #10a live QC healing on S1 with 3-server thr=2 committee
  $aid3 = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 0) . hex2bin($cHex) . "\x00" . pack("P", $now*1000) . pack("v", $q), true));
  $m3 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => $now*1000, "retain_until_quarter" => $q];
  $s3fn = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid3) . str_repeat(chr($t), 32), true);
  $lA = $mkEntry($aid3, $s3fn(1), str_repeat("\0", 32), 0, 0, str_repeat("aa", 32), $kR0, $pR0, $hPk($pWinN), null, $cSk);
  $lB = $mkEntry($aid3, $s3fn(1), str_repeat("\0", 32), 0, 0, str_repeat("bb", 32), $kR0, $pR0, $hPk($pLoseN), null, $cSk);
  $lBc = $mkEntry($aid3, $s3fn(2), $s3fn(1), 0, 1, str_repeat("bc", 32), $kLoseN, $pLoseN, $hPk($pLeaf), null);
  $postTicketAndLock($u1, $sk1, $pk1, $aid3, $q, $m3, [$lA["hex"]]);
  [, $rB2] = $postTicketAndLock($u2, $sk2, $pk2, $aid3, $q, $m3, [$lB["hex"]]);
  [, $rB3] = $postTicketAndLock($u3, $sk3, $pk3, $aid3, $q, $m3, [$lB["hex"]]);
  $qcB = ["slot" => bin2hex($s3fn(1)), "child_lock" => str_repeat("bb", 32), "receipts" => [$rB2["receipts"][0], $rB3["receipts"][0]]];
  $b1_3 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid3) . hex2bin($s1["lock_pub"]));
  [$healCode, ] = $req("POST", "$u1/sync.php?lock", json_encode(["anchor_id" => $aid3, "bucket" => $b1_3, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$lB["hex"], $lBc["hex"]], "quorum_certificates" => [$qcB]]), ["Content-Type: application/json"]);
  $f1_3 = hash("sha256", "HUMOCO_SYNC_FILE_V1" . $s3fn(1) . hex2bin($s1["lock_pub"]));
  [$st10aCode, , $st10aBody] = $req("GET", "$u1/humoco_sync_data/locks/{$qStr}/{$b1_3}/{$f1_3}.lock");
  $sortedL = [$lA, $lB]; usort($sortedL, static fn($x, $y) => strcmp($x["eh"], $y["eh"]));

  // 2) #7b mixed-depth + #7c orphan pruning + #10a imported conflict on aidNoG (S1+S2 -> S3)
  $r0 = $mkEntry($aidNoG, $sn(10), str_repeat("\0", 32), 0, 0, str_repeat("10", 32), $kR0, $pR0, $hPk($pR0r), $hPk($pP1), $cSk);
  $d1_sh = $mkEntry($aidNoG, $sn(13), $sn(10), 0, 1, str_repeat("11", 32), $kR0r, $pR0r, $hPk($pLeaf), null);
  $d1_p1 = $mkEntry($aidNoG, $sn(11), $sn(10), 1, 1, str_repeat("12", 32), $kP1, $pP1, $hPk($pP2), null);
  $d2_p2 = $mkEntry($aidNoG, $sn(12), $sn(11), 0, 2, str_repeat("13", 32), $kP2, $pP2, $hPk($pP1), null);
  $d3_sh = $mkEntry($aidNoG, $sn(13), $sn(12), 0, 3, str_repeat("14", 32), $kP1, $pP1, $hPk($pLeaf), null);
  $uA = $mkEntry($aidNoG, $sn(30), str_repeat("\0", 32), 0, 0, str_repeat("31", 32), $kR0, $pR0, $hPk($pLeaf), null, $cSk);
  $uB = $mkEntry($aidNoG, $sn(30), str_repeat("\0", 32), 0, 0, str_repeat("32", 32), $kR0, $pR0, $hPk($pR0r), null, $cSk);
  $postTicketAndLock($u1, $sk1, $pk1, $aidNoG, $q, $mNoG, [$r0["hex"], $d1_sh["hex"], $uA["hex"]]);
  $postTicketAndLock($u2, $sk2, $pk2, $aidNoG, $q, $mNoG, [$r0["hex"], $d1_p1["hex"], $d2_p2["hex"], $d3_sh["hex"], $uB["hex"]]);
  $p7bDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidNoG) . pack("P", 1) . pack("P", 2) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 0) . pack("v", $q) . pack("P", $now - 5) . "\x00", true);
  $prop7b = ["anchor_id" => $aidNoG, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2, $s3], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 5, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p7bDig, $cSk)), "cosigner_cosigs" => []];
  [, $f7b1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7b, "current_manifest" => $mNoG]), ["Content-Type: application/json"]);
  [, $f7b2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7b, "current_manifest" => $mNoG]), ["Content-Type: application/json"]);
  [$c7bImp, $v7bImp] = $req("POST", "$u3/sync.php?lock_import", json_encode(["anchor_id" => $aidNoG, "active_manifest" => $mNoG, "proposal" => $prop7b, "snapshots" => [$f7b1["snapshot_export"], $f7b2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $f3_u = hash("sha256", "HUMOCO_SYNC_FILE_V1" . $sn(30) . hex2bin($s3["lock_pub"]));
  $b3_noG = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidNoG) . hex2bin($s3["lock_pub"]));
  $sortedU = [$uA, $uB]; usort($sortedU, static fn($x, $y) => strcmp($x["eh"], $y["eh"]));

  // #7c on fresh anchor aid7c: S1+S3 write r7c + p_win -> QC, S2 writes r7c + p_lose + co7 (must prune co7 -> imported_slots === 2!)
  $aid7c = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 0) . hex2bin($cHex) . "\x00" . pack("P", ($now - 1)*1000) . pack("v", $q), true));
  $m7c = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 1)*1000, "retain_until_quarter" => $q];
  $s7fn = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid7c) . str_repeat(chr($t), 32), true);
  $rc7 = $mkEntry($aid7c, $s7fn(40), str_repeat("\0", 32), 0, 0, str_repeat("40", 32), $kR0, $pR0, $hPk($pWinN), $hPk($pLoseN), $cSk);
  $pw7 = $mkEntry($aid7c, $s7fn(41), $s7fn(40), 0, 1, str_repeat("41", 32), $kWinN, $pWinN, $hPk($pP1), null);
  $pl7 = $mkEntry($aid7c, $s7fn(41), $s7fn(40), 1, 1, str_repeat("42", 32), $kLoseN, $pLoseN, $hPk($pP2), null);
  $co7 = $mkEntry($aid7c, $s7fn(42), $s7fn(41), 0, 2, str_repeat("43", 32), $kP2, $pP2, $hPk($pLeaf), null);
  [, $rw1] = $postTicketAndLock($u1, $sk1, $pk1, $aid7c, $q, $m7c, [$rc7["hex"], $pw7["hex"]]);
  $postTicketAndLock($u2, $sk2, $pk2, $aid7c, $q, $m7c, [$rc7["hex"], $pl7["hex"], $co7["hex"]]);
  [, $rw3] = $postTicketAndLock($u3, $sk3, $pk3, $aid7c, $q, $m7c, [$rc7["hex"], $pw7["hex"]]);
  $qcW7 = ["slot" => bin2hex($s7fn(41)), "child_lock" => str_repeat("41", 32), "receipts" => [$rw1["receipts"][1], $rw3["receipts"][1]]];
  $p7cDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid7c) . pack("P", 1) . pack("P", 2) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 0) . pack("v", $q) . pack("P", $now - 4) . "\x00", true);
  $prop7c = ["anchor_id" => $aid7c, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2, $s3], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 4, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p7cDig, $cSk)), "cosigner_cosigs" => []];
  [, $f7c2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7c]), ["Content-Type: application/json"]);
  [, $f7c3] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7c]), ["Content-Type: application/json"]);
  [$c7cImp, $v7cImp] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid7c, "active_manifest" => $m7c, "proposal" => $prop7c, "snapshots" => [$f7c2["snapshot_export"], $f7c3["snapshot_export"]], "quorum_certificates" => [$qcW7]]), ["Content-Type: application/json"]);

  // 3) #8b PHP admin_pub hijacking + #13a PHP forged rev2.issued_at_ms + HolderStandby creator activity
  $s1Hijack = $s1;
  $s1Hijack["admin_pub"] = $attHex; $s1Hijack["write_url"] = "https://evil.example/sync.php"; $s1Hijack["read_url"] = "https://evil.example"; $s1Hijack["locator_issued_at"] = 1794916900;
  $s1Hijack["locator_sig"] = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$attHex}\n{$s1["lock_pub"]}\n{$s1Hijack["write_url"]}\n{$s1Hijack["read_url"]}\n{$s1Hijack["locator_issued_at"]}", $attSk));
  // 3) #8b PHP admin_pub hijacking + positive control 200
  $s1Reloc = $s1;
  $s1Reloc["write_url"] = "https://reloc.example/sync.php"; $s1Reloc["read_url"] = "https://reloc.example"; $s1Reloc["locator_issued_at"] = 1794916900;
  $s1Reloc["locator_sig"] = bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$pk1}\n{$s1["lock_pub"]}\n{$s1Reloc["write_url"]}\n{$s1Reloc["read_url"]}\n{$s1Reloc["locator_issued_at"]}", hex2bin($sk1) . hex2bin($pk1)));
  $rAid8b = $mkEntry($aid, $sl(1), str_repeat("\0", 32), 0, 0, str_repeat("51", 32), $kR0, $pR0, $hPk($pLeaf), null, $cSk);
  $postTicketAndLock($u1, $sk1, $pk1, $aid, $q, $m1, [$rAid8b["hex"]], null, bin2hex($sl(1)));
  $p8bDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid) . pack("P", 1) . pack("P", 2) . "\x02\x02" . $encSrv($s1Hijack) . $encSrv($s2Cos) . pack("v", 1) . $encSrv($s3) . pack("v", $q) . pack("P", $now - 2) . "\x01\x00", true);
  $prop8b = ["anchor_id" => $aid, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1Hijack, $s2Cos], "new_successors" => [$s3], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "cosigner", "cosigner_index" => 0], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p8bDig, $gSk)), "cosigner_cosigs" => []];
  [$c8b, $v8b] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop8b, "current_manifest" => $m1]), ["Content-Type: application/json"]);
  $p8bOkDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid) . pack("P", 1) . pack("P", 2) . "\x02\x02" . $encSrv($s1Reloc) . $encSrv($s2Cos) . pack("v", 1) . $encSrv($s3) . pack("v", $q) . pack("P", $now - 1) . "\x01\x00", true);
  $prop8bOk = ["anchor_id" => $aid, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1Reloc, $s2Cos], "new_successors" => [$s3], "retain_until_quarter" => $q, "proposed_at" => $now - 1, "initiator" => ["kind" => "cosigner", "cosigner_index" => 0], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p8bOkDig, $gSk)), "cosigner_cosigs" => []];
  [$c8bOk, ] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop8bOk, "current_manifest" => $m1]), ["Content-Type: application/json"]);

  // #13a: forged issued_at_ms in finalize must be rejected with 400 (plus positive control 200 with exact proposed_at*1000)
  [, $i7b1] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aidNoG, "active_manifest" => $mNoG, "proposal" => $prop7b, "snapshots" => [$f7b1["snapshot_export"], $f7b2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $i7b2] = $req("POST", "$u2/sync.php?lock_import", json_encode(["anchor_id" => $aidNoG, "active_manifest" => $mNoG, "proposal" => $prop7b, "snapshots" => [$f7b1["snapshot_export"], $f7b2["snapshot_export"]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $acks7b = [$i7b1["import_ack"], $i7b2["import_ack"], $v7bImp["import_ack"]];
  $ish7b = $v7bImp["import_ack"]["imported_state_hash"];
  [, $cs7b1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidNoG, "proposal" => $prop7b, "imported_state_hash" => $ish7b, "import_acks" => $acks7b]), ["Content-Type: application/json"]);
  [, $cs7b2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidNoG, "proposal" => $prop7b, "imported_state_hash" => $ish7b, "import_acks" => $acks7b]), ["Content-Type: application/json"]);
  $forgedM2 = ["revision" => 2, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [], "authority" => $mNoG["authority"], "migration_chain" => [["anchor_id" => $aidNoG, "genesis_manifest" => $mNoG, "proposal" => $prop7b, "imported_state_hash" => $ish7b, "import_acks" => $acks7b, "commit_sigs" => [$cs7b1["committee_signature"], $cs7b2["committee_signature"]]]], "issued_at_ms" => ($prop7b["proposed_at"] + 999) * 1000, "retain_until_quarter" => $q];
  [$c13aForged, $v13aForged] = $req("POST", "$u3/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidNoG, "new_manifest" => $forgedM2]), ["Content-Type: application/json"]);
  $validM2 = $forgedM2; $validM2["issued_at_ms"] = $prop7b["proposed_at"] * 1000;
  [$c13aValid, ] = $req("POST", "$u3/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidNoG, "new_manifest" => $validM2, "import_snapshots" => [$f7b1["snapshot_export"], $f7b2["snapshot_export"]], "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  [$stImpCode, , $stImpBody] = $req("GET", "$u3/humoco_sync_data/locks/{$qStr}/{$b3_noG}/{$f3_u}.lock");

  // #8a PHP: 2/2 -> 1/1 collapse rejected with 400 even when creator+cosigner both sign; cosigner-only 3/3 -> 2/2 rejected with 400; unanimous 3/3 -> 2/2 & 2/2 -> 2/2 allowed (200)
  $aid8a = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x02" . $encSrv($s1) . $encSrv($s2Cos) . pack("v", 0) . hex2bin($cHex) . "\x01" . hex2bin($gHex) . pack("P", ($now - 31*86400)*1000) . pack("v", $q), true));
  $m8a = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2Cos], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex]], "migration_chain" => [], "issued_at_ms" => ($now - 31*86400)*1000, "retain_until_quarter" => $q];
  $p8aCollapseDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid8a) . pack("P", 1) . pack("P", 2) . "\x01\x01" . $encSrv($s1) . pack("v", 0) . pack("v", $q) . pack("P", $now - 1) . "\x00", true);
  $prop8aCollapse = ["anchor_id" => $aid8a, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 1, "new_servers" => [$s1], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 1, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p8aCollapseDig, $cSk)), "cosigner_cosigs" => [["cosigner_index" => 0, "sig" => bin2hex(sodium_crypto_sign_detached($p8aCollapseDig, $gSk))]]];
  [$c8aCollapse, $v8aCollapse] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop8aCollapse, "current_manifest" => $m8a]), ["Content-Type: application/json"]);
  $p8aKeepQ2Dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid8a) . pack("P", 1) . pack("P", 2) . "\x02\x02" . $encSrv($s1) . $encSrv($s2Cos) . pack("v", 0) . pack("v", $q) . pack("P", $now - 2) . "\x01\x00", true);
  $prop8aKeepQ2 = ["anchor_id" => $aid8a, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2Cos], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "cosigner", "cosigner_index" => 0], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p8aKeepQ2Dig, $gSk)), "cosigner_cosigs" => []];
  [$c8aKeepQ2, ] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop8aKeepQ2, "current_manifest" => $m8a]), ["Content-Type: application/json"]);
  $s3Cos = $srv($u3, $sk3, $pk3, ["cosigner" => 0]);
  $aid8a3 = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x03\x03" . $encSrv($s1) . $encSrv($s2Cos) . $encSrv($s3Cos) . pack("v", 0) . hex2bin($cHex) . "\x01" . hex2bin($gHex) . pack("P", ($now - 31*86400)*1000) . pack("v", $q), true));
  $m8a3 = ["revision" => 1, "threshold" => 3, "servers" => [$s1, $s2Cos, $s3Cos], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex]], "migration_chain" => [], "issued_at_ms" => ($now - 31*86400)*1000, "retain_until_quarter" => $q];
  $p8aCosDropDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid8a3) . pack("P", 1) . pack("P", 2) . "\x02\x03" . $encSrv($s1) . $encSrv($s2Cos) . $encSrv($s3Cos) . pack("v", 0) . pack("v", $q) . pack("P", $now - 3) . "\x01\x00", true);
  $prop8aCosDrop = ["anchor_id" => $aid8a3, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2Cos, $s3Cos], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 3, "initiator" => ["kind" => "cosigner", "cosigner_index" => 0], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p8aCosDropDig, $gSk)), "cosigner_cosigs" => []];
  [$c8aCosDrop, $v8aCosDrop] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop8aCosDrop, "current_manifest" => $m8a3]), ["Content-Type: application/json"]);
  $p8aUnanDropDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid8a3) . pack("P", 1) . pack("P", 2) . "\x02\x03" . $encSrv($s1) . $encSrv($s2Cos) . $encSrv($s3Cos) . pack("v", 0) . pack("v", $q) . pack("P", $now - 4) . "\x00", true);
  $prop8aUnanDrop = ["anchor_id" => $aid8a3, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2Cos, $s3Cos], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 4, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p8aUnanDropDig, $cSk)), "cosigner_cosigs" => [["cosigner_index" => 0, "sig" => bin2hex(sodium_crypto_sign_detached($p8aUnanDropDig, $gSk))]]];
  [$c8aUnanDrop, ] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop8aUnanDrop, "current_manifest" => $m8a3]), ["Content-Type: application/json"]);

  // #7a PHP: competing non-QC child slots on (root, ob=0/1): ob=0 puts max0 into conflicts directly (via u2 vs u4), ob=1 puts max1 into slots (u2) -> test both bypass paths + 409 on 3rd slot
  $s4 = $srv($u4, $sk4, $pk4, "creator");
  $aid7a = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s4) . pack("v", 1) . $encSrv($s3) . hex2bin($cHex) . "\x00" . pack("P", ($now - 2)*1000) . pack("v", $q), true));
  $m7a = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s4], "successors" => [$s3], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 2)*1000, "retain_until_quarter" => $q];
  $s7af = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid7a) . str_repeat(chr($t), 32), true);
  [$sMin, $sMax] = strcmp($s7af(20), $s7af(30)) < 0 ? [$s7af(20), $s7af(30)] : [$s7af(30), $s7af(20)];
  [$s1Min, $s1Max] = strcmp($s7af(21), $s7af(31)) < 0 ? [$s7af(21), $s7af(31)] : [$s7af(31), $s7af(21)];
  $r7a = $mkEntry($aid7a, $s7af(10), str_repeat("\0", 32), 0, 0, str_repeat("70", 32), $kR0, $pR0, $hPk($pP1), $hPk($pP2), $cSk);
  $cMin = $mkEntry($aid7a, $sMin, $s7af(10), 0, 1, str_repeat("71", 32), $kP1, $pP1, $hPk($pWinN), null);
  $cMax = $mkEntry($aid7a, $sMax, $s7af(10), 0, 1, str_repeat("72", 32), $kP1, $pP1, $hPk($pLoseN), null);
  $cMaxConf = $mkEntry($aid7a, $sMax, $s7af(10), 0, 1, str_repeat("78", 32), $kP1, $pP1, $hPk($pLeaf), null);
  $cMaxConf2 = $mkEntry($aid7a, $sMax, $s7af(10), 0, 1, str_repeat("79", 32), $kP1, $pP1, $hPk($pLeaf), null);
  $cz7a = $mkEntry($aid7a, $s7af(40), $s7af(10), 0, 1, str_repeat("73", 32), $kP1, $pP1, $hPk($pLeaf), null);
  $c1Min = $mkEntry($aid7a, $s1Min, $s7af(10), 1, 1, str_repeat("74", 32), $kP2, $pP2, $hPk($pWinN), null);
  $c1Max = $mkEntry($aid7a, $s1Max, $s7af(10), 1, 1, str_repeat("75", 32), $kP2, $pP2, $hPk($pLoseN), null);
  $c1MaxConf = $mkEntry($aid7a, $s1Max, $s7af(10), 1, 1, str_repeat("76", 32), $kP2, $pP2, $hPk($pLeaf), null);
  $postTicketAndLock($u1, $sk1, $pk1, $aid7a, $q, $m7a, [$r7a["hex"], $cMin["hex"], $c1Min["hex"]]);
  $postTicketAndLock($u2, $sk2, $pk2, $aid7a, $q, $m7a, [$r7a["hex"], $cMax["hex"], $c1Max["hex"]]);
  $postTicketAndLock($u4, $sk4, $pk4, $aid7a, $q, $m7a, [$r7a["hex"], $cMaxConf["hex"]]);
  $p7aDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid7a) . pack("P", 1) . pack("P", 2) . "\x03\x04" . $encSrv($s1) . $encSrv($s2) . $encSrv($s4) . $encSrv($s3) . pack("v", 0) . pack("v", $q) . pack("P", $now - 3) . "\x00", true);
  $prop7a = ["anchor_id" => $aid7a, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s4, $s3], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 3, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p7aDig, $cSk)), "cosigner_cosigs" => []];
  [, $f7a1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7a, "current_manifest" => $m7a]), ["Content-Type: application/json"]);
  [, $f7a2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7a, "current_manifest" => $m7a]), ["Content-Type: application/json"]);
  [, $f7a4] = $req("POST", "$u4/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop7a, "current_manifest" => $m7a]), ["Content-Type: application/json"]);
  $snaps7a = [$f7a1["snapshot_export"], $f7a2["snapshot_export"], $f7a4["snapshot_export"]];
  [$c7aImp, $v7aImp] = $req("POST", "$u3/sync.php?lock_import", json_encode(["anchor_id" => $aid7a, "active_manifest" => $m7a, "proposal" => $prop7a, "snapshots" => $snaps7a, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $i7a1] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid7a, "active_manifest" => $m7a, "proposal" => $prop7a, "snapshots" => $snaps7a, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $i7a2] = $req("POST", "$u2/sync.php?lock_import", json_encode(["anchor_id" => $aid7a, "active_manifest" => $m7a, "proposal" => $prop7a, "snapshots" => $snaps7a, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $i7a4] = $req("POST", "$u4/sync.php?lock_import", json_encode(["anchor_id" => $aid7a, "active_manifest" => $m7a, "proposal" => $prop7a, "snapshots" => $snaps7a, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $acks7a = [$i7a1["import_ack"], $i7a2["import_ack"], $i7a4["import_ack"], $v7aImp["import_ack"]];
  $ish7a = $v7aImp["import_ack"]["imported_state_hash"];
  [, $sc7a1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid7a, "proposal" => $prop7a, "imported_state_hash" => $ish7a, "import_acks" => $acks7a]), ["Content-Type: application/json"]);
  [, $sc7a2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid7a, "proposal" => $prop7a, "imported_state_hash" => $ish7a, "import_acks" => $acks7a]), ["Content-Type: application/json"]);
  $m7a2 = ["revision" => 2, "threshold" => 3, "servers" => [$s1, $s2, $s4, $s3], "successors" => [], "authority" => $m7a["authority"], "migration_chain" => [["anchor_id" => $aid7a, "genesis_manifest" => $m7a, "proposal" => $prop7a, "imported_state_hash" => $ish7a, "import_acks" => $acks7a, "commit_sigs" => [$sc7a1["committee_signature"], $sc7a2["committee_signature"]]]], "issued_at_ms" => $prop7a["proposed_at"] * 1000, "retain_until_quarter" => $q];
  $req("POST", "$u3/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid7a, "new_manifest" => $m7a2, "import_snapshots" => $snaps7a, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  $b3_7a = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid7a) . hex2bin($s3["lock_pub"]));
  [$c7aRetryMax, $v7aRetryMax] = $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aid7a, "bucket" => $b3_7a, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$c1Max["hex"]]]), ["Content-Type: application/json"]);
  [$c7aConfMax, $v7aConfMax] = $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aid7a, "bucket" => $b3_7a, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$c1MaxConf["hex"]]]), ["Content-Type: application/json"]);
  [$c7aConfMax2, $v7aConfMax2] = $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aid7a, "bucket" => $b3_7a, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$cMaxConf2["hex"]]]), ["Content-Type: application/json"]);
  [$c7aBlockZ, $v7aBlockZ] = $req("POST", "$u3/sync.php?lock", json_encode(["anchor_id" => $aid7a, "bucket" => $b3_7a, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$cz7a["hex"]]]), ["Content-Type: application/json"]);

  // #7a/#7c PHP Stage 2b cross-slot QC pruning: slot_x > slot_y on (root, ob=0) with QC on slot_x prunes slot_y + descendant desc_y while preserving sib_ob1 (imported_slots === 3)
  $aidS2b = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s4) . hex2bin($cHex) . "\x00" . pack("P", ($now - 1)*1000) . pack("v", $q), true));
  $mS2b = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 1)*1000, "retain_until_quarter" => $q];
  $sS2bf = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidS2b) . str_repeat(chr($t), 32), true);
  [$slotS2bY, $slotS2bX] = strcmp($sS2bf(61), $sS2bf(62)) < 0 ? [$sS2bf(61), $sS2bf(62)] : [$sS2bf(62), $sS2bf(61)];
  $rS2b = $mkEntry($aidS2b, $sS2bf(60), str_repeat("\0", 32), 0, 0, str_repeat("60", 32), $kR0, $pR0, $hPk($pP1), $hPk($pP2), $cSk);
  $cxS2b = $mkEntry($aidS2b, $slotS2bX, $sS2bf(60), 0, 1, str_repeat("61", 32), $kP1, $pP1, $hPk($pWinN), null);
  $sibS2b = $mkEntry($aidS2b, $sS2bf(63), $sS2bf(60), 1, 1, str_repeat("62", 32), $kP2, $pP2, $hPk($pLeaf), null);
  $cyS2b = $mkEntry($aidS2b, $slotS2bY, $sS2bf(60), 0, 1, str_repeat("63", 32), $kP1, $pP1, $hPk($pLoseN), null);
  $descYS2b = $mkEntry($aidS2b, $sS2bf(64), $slotS2bY, 0, 2, str_repeat("64", 32), $kLoseN, $pLoseN, $hPk($pLeaf), null);
  [, $rS2b1] = $postTicketAndLock($u1, $sk1, $pk1, $aidS2b, $q, $mS2b, [$rS2b["hex"], $cxS2b["hex"], $sibS2b["hex"]]);
  [, $rS2b2] = $postTicketAndLock($u2, $sk2, $pk2, $aidS2b, $q, $mS2b, [$rS2b["hex"], $cxS2b["hex"], $sibS2b["hex"]]);
  $postTicketAndLock($u3, $sk3, $pk3, $aidS2b, $q, $mS2b, [$rS2b["hex"], $cyS2b["hex"], $descYS2b["hex"]]);
  $qcS2bX = ["slot" => bin2hex($slotS2bX), "child_lock" => str_repeat("61", 32), "receipts" => [$rS2b1["receipts"][1], $rS2b2["receipts"][1]]];
  $pS2bDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidS2b) . pack("P", 1) . pack("P", 2) . "\x03\x04" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . $encSrv($s4) . pack("v", 0) . pack("v", $q) . pack("P", $now - 6) . "\x00", true);
  $propS2b = ["anchor_id" => $aidS2b, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3, $s4], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 6, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pS2bDig, $cSk)), "cosigner_cosigs" => []];
  [, $fS2b1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propS2b, "current_manifest" => $mS2b]), ["Content-Type: application/json"]);
  [, $fS2b3] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propS2b, "current_manifest" => $mS2b]), ["Content-Type: application/json"]);
  [$cS2bImp, $vS2bImp] = $req("POST", "$u4/sync.php?lock_import", json_encode(["anchor_id" => $aidS2b, "active_manifest" => $mS2b, "proposal" => $propS2b, "snapshots" => [$fS2b1["snapshot_export"], $fS2b3["snapshot_export"]], "quorum_certificates" => [$qcS2bX]]), ["Content-Type: application/json"]);

  echo json_encode([
    "heal_10a" => $healCode,
    "static_live_10a_code" => $st10aCode,
    "static_live_10a_match" => ($st10aBody === $sortedL[0]["wire"]),
    "imp_7b_code" => $c7bImp,
    "static_imp_10a_code" => $stImpCode,
    "static_imp_10a_match" => ($stImpBody === $sortedU[0]["wire"]),
    "imp_7c_code" => $c7cImp,
    "imp_7c_slots" => $v7cImp["imported_slots"] ?? -1,
    "hijack_8b_code" => $c8b,
    "hijack_8b_err" => $v8b["error"] ?? "",
    "hijack_8b_ok" => $c8bOk,
    "forged_13a_code" => $c13aForged,
    "forged_13a_err" => $v13aForged["error"] ?? "",
    "forged_13a_ok" => $c13aValid,
    "c8a_collapse" => $c8aCollapse,
    "c8a_collapse_err" => $v8aCollapse["error"] ?? "",
    "c8a_keep_q2" => $c8aKeepQ2,
    "c8a_cosig_drop" => $c8aCosDrop,
    "c8a_cosig_drop_err" => $v8aCosDrop["error"] ?? "",
    "c8a_unan_drop" => $c8aUnanDrop,
    "c7a_imp" => $c7aImp,
    "c7a_imp_slots" => $v7aImp["imported_slots"] ?? -1,
    "c7a_rmax" => [$c7aRetryMax, $v7aRetryMax["status"] ?? ""],
    "c7a_cmax" => [$c7aConfMax, $v7aConfMax["status"] ?? ""],
    "c7a_cmax2" => [$c7aConfMax2, $v7aConfMax2["status"] ?? ""],
    "c7a_cz" => [$c7aBlockZ, $v7aBlockZ["error"] ?? ""],
    "c_s2b_imp" => $cS2bImp,
    "c_s2b_slots" => $vS2bImp["imported_slots"] ?? -1,
  ]);
' "$W2_PORT1" "$W2_S1_SK" "$W2_S1_PK" "$W2_PORT2" "$W2_S2_SK" "$W2_S2_PK" "$W2_PORT3" "$W2_S3_SK" "$W2_S3_PK" "$W2_PORT4" "$W2_S4_SK" "$W2_S4_PK")"
kill "$W2_PID1" "$W2_PID2" "$W2_PID3" "$W2_PID4" 2>/dev/null || true
assert_contains "$W2_OUT" '"heal_10a":200' "#10a PHP: live QC conflict healing succeeds (200)"
assert_contains "$W2_OUT" '"static_live_10a_code":200' "#10a PHP: static .lock returns 200 after live QC healing"
assert_contains "$W2_OUT" '"static_live_10a_match":true' "#10a PHP: static .lock serves exact sorted group[0] bytes after live QC healing"
assert_contains "$W2_OUT" '"imp_7b_code":200' "#7b PHP: mixed-depth entries sharing slot verify cleanly in lock_import (200)"
assert_contains "$W2_OUT" '"static_imp_10a_code":200' "#10a PHP: static .lock returns 200 after imported conflict slot"
assert_contains "$W2_OUT" '"static_imp_10a_match":true' "#10a PHP: static .lock serves exact sorted group[0] bytes after import"
assert_contains "$W2_OUT" '"imp_7c_code":200' "#7c PHP: lock_import succeeds with QC healing (200)"
assert_contains "$W2_OUT" '"imp_7c_slots":2' "#7c PHP: orphaned descendant pruned from imported_slots (expected 2)"
assert_contains "$W2_OUT" '"hijack_8b_code":400' "#8b PHP: unsigned-role admin_pub swap rejected with 400"
assert_contains "$W2_OUT" '"hijack_8b_err":"Proposal validation failed"' "#8b PHP: exact error message verified"
assert_contains "$W2_OUT" '"hijack_8b_ok":200' "#8b PHP: positive control valid URL relocation succeeds (200)"
assert_contains "$W2_OUT" '"forged_13a_code":400' "#13a PHP: forged Rev-2 issued_at_ms rejected with 400"
assert_contains "$W2_OUT" '"forged_13a_err":"Invalid new_manifest chain"' "#13a PHP: exact error message verified"
assert_contains "$W2_OUT" '"forged_13a_ok":200' "#13a PHP: positive control valid Rev-2 finalize succeeds (200)"
assert_contains "$W2_OUT" '"c8a_collapse":400' "#8a PHP: rejects 2/2 -> 1/1 collapse with 400"
assert_contains "$W2_OUT" '"c8a_collapse_err":"Proposal validation failed"' "#8a PHP: exact collapse error verified"
assert_contains "$W2_OUT" '"c8a_keep_q2":200' "#8a PHP: allows cosigner 2/2 -> 2/2 with 200"
assert_contains "$W2_OUT" '"c8a_cosig_drop":400' "#8a PHP: rejects cosigner-only 3/3 -> 2/3 drop with 400"
assert_contains "$W2_OUT" '"c8a_cosig_drop_err":"Proposal validation failed"' "#8a PHP: exact cosig drop error verified"
assert_contains "$W2_OUT" '"c8a_unan_drop":200' "#8a PHP: allows unanimous creator+cosigner 3/3 -> 2/3 drop with 200"
assert_contains "$W2_OUT" '"c7a_imp":200' "#7a PHP: lock_import preserves competing non-QC child slots (200)"
assert_contains "$W2_OUT" '"c7a_imp_slots":5' "#7a PHP: root + min0 + max0(conflict) + min1 + max1 imported cleanly"
assert_contains "$W2_OUT" '"c7a_rmax":[200,"conflict"]' "R1-F3 PHP: un-QC'd retry on max1 slot stays quarantined as 200 conflict"
assert_contains "$W2_OUT" '"c7a_cmax":[200,"conflict"]' "#7a PHP: conflict on max1 slot in conflicts returns 200 conflict"
assert_contains "$W2_OUT" '"c7a_cmax2":[200,"conflict"]' "#7a PHP: conflict hitting conflicts directly on max0 slot returns 200 conflict"
assert_contains "$W2_OUT" '"c7a_cz":[409,"output_branch_already_claimed"]' "#7a PHP: new 3rd slot_Z still blocked with 409 output_branch_already_claimed"
assert_contains "$W2_OUT" '"c_s2b_imp":200' "Stage 2b PHP: cross-slot QC pruning lock_import succeeds (200)"
assert_contains "$W2_OUT" '"c_s2b_slots":3' "Stage 2b PHP: QC on slot_x > slot_y prunes slot_y and desc_y while preserving root, child_x, sib_ob1 (imported_slots=3)"

echo "--- Test W3: #12 cosigner seat-packing/raise, #14b outage healing & origin_rev fence, Mallory [child_B] block ---"
read -r W3_S1_SK W3_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W3_S2_SK W3_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W3_S3_SK W3_S3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r W3_S4_SK W3_S4_PK <<< "$("$SERVER_BIN" sign-test keygen)"
W3_PORT1="$(pick_free_port)"
start_php_server "$TMP_DIR/w3_doc1" "$W3_S1_PK" 50000 8 "$W3_PORT1" "$TMP_DIR/w3_php1.log" 0
W3_PID1="$PHP_PID"; PHP_PID=""
W3_PORT2="$(pick_free_port)"
start_php_server "$TMP_DIR/w3_doc2" "$W3_S2_PK" 50000 8 "$W3_PORT2" "$TMP_DIR/w3_php2.log" 0
W3_PID2="$PHP_PID"; PHP_PID=""
W3_PORT3="$(pick_free_port)"
start_php_server "$TMP_DIR/w3_doc3" "$W3_S3_PK" 50000 8 "$W3_PORT3" "$TMP_DIR/w3_php3.log" 0
W3_PID3="$PHP_PID"; PHP_PID=""
W3_PORT4="$(pick_free_port)"
start_php_server "$TMP_DIR/w3_doc4" "$W3_S4_PK" 50000 8 "$W3_PORT4" "$TMP_DIR/w3_php4.log" 0
W3_PID4="$PHP_PID"; PHP_PID=""
W3_OUT="$(php -r '
  error_reporting(E_ALL);
  [, $p1, $sk1, $pk1, $p2, $sk2, $pk2, $p3, $sk3, $pk3, $p4, $sk4, $pk4] = $argv;
  [$u1, $u2, $u3, $u4] = ["http://127.0.0.1:$p1", "http://127.0.0.1:$p2", "http://127.0.0.1:$p3", "http://127.0.0.1:$p4"];
  $req = static function (string $m, string $u, string $b = "", array $h = []): array {
    $c = curl_init($u);
    curl_setopt_array($c, [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h, CURLOPT_POSTFIELDS => $b]);
    $out = curl_exec($c); $code = curl_getinfo($c, CURLINFO_HTTP_CODE); curl_close($c);
    return [$code, json_decode((string)$out, true)];
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  $srv = static function (string $u, string $ask, string $apk, mixed $nom) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => $nom];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . ($s["nominated_by"] === "creator" ? "\x00" : "\x01" . chr((int)$s["nominated_by"]["cosigner"]));
  $mkEntry = static function (string $aidHex, string $slot32, string $par32, int $ob, int $depth, string $childHex, $sendSk, $sendPk, string $recvH32, ?string $chgH32, $cMigSk = null): array {
    $a32 = hex2bin($aidHex); $c32 = hex2bin($childHex);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot32 . $par32 . chr($ob) . pack("V", $depth) . $c32 . $sendPk . $recvH32 . ($chgH32 !== null ? "\x01" . $chgH32 : "\x00" . str_repeat("\0", 32)), true);
    $cSig = sodium_crypto_sign_detached($cd, $sendSk);
    $rmFlag = $depth === 0 ? "\x01" : "\x00";
    $rmSig = $depth === 0 ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot32 . $sendPk, true), $cMigSk) : str_repeat("\0", 64);
    $wire = "HMLK\x01" . $slot32 . $par32 . chr($ob) . pack("V", $depth) . $c32 . $sendPk . $recvH32 . ($chgH32 !== null ? "\x01" . $chgH32 : "\x00" . str_repeat("\0", 32)) . $cSig . $rmFlag . $rmSig . str_repeat(chr(0x30 + $depth), 361) . pack("P", 0);
    return ["hex" => bin2hex($wire), "wire" => $wire, "eh" => hash("sha256", "HUMOCO_LOCK_ENTRY_V1" . substr($wire, 0, 693), true), "slot" => $slot32];
  };
  $postTicketAndLock = static function (string $u, string $ask, string $apk, string $aidHex, int $q, array $m, array $entriesHex, ?array $qcs = null) use ($req): array {
    $tb = json_encode(["anchor_id" => $aidHex, "retain_until_quarter" => $q, "bound_root_slot" => null, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($ask) . hex2bin($apk)));
    [, $tkt] = $req("POST", "$u/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    $seLp = ""; foreach ($m["servers"] as $sv) { if ($sv["admin_pub"] === $apk) $seLp = $sv["lock_pub"]; }
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidHex) . hex2bin($seLp));
    $body = ["anchor_id" => $aidHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => $entriesHex, "manifest" => $m, "genesis_ticket" => $tkt["ticket"], "known_head_receipt" => null];
    if ($qcs !== null) $body["quorum_certificates"] = $qcs;
    return $req("POST", "$u/sync.php?lock", json_encode($body), ["Content-Type: application/json"]);
  };
  $postLockOnly = static function (string $u, string $apk, string $aidHex, array $m, array $entriesHex, ?array $qcs = null) use ($req): array {
    $seLp = ""; foreach ($m["servers"] as $sv) { if ($sv["admin_pub"] === $apk) $seLp = $sv["lock_pub"]; }
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidHex) . hex2bin($seLp));
    $body = ["anchor_id" => $aidHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => $entriesHex, "known_head_receipt" => null];
    if ($qcs !== null) $body["quorum_certificates"] = $qcs;
    return $req("POST", "$u/sync.php?lock", json_encode($body), ["Content-Type: application/json"]);
  };

  [$cSk, , $cHex] = $kp("W3_C"); [$gSk, , $gHex] = $kp("W3_G");
  [$kR0, $pR0] = $kp("W3_R0"); [$kA, $pA] = $kp("W3_A"); [$kB, $pB] = $kp("W3_B"); [$kLeaf, $pLeaf] = $kp("W3_LEAF");
  $s1 = $srv($u1, $sk1, $pk1, "creator"); $s2 = $srv($u2, $sk2, $pk2, "creator"); $s3 = $srv($u3, $sk3, $pk3, "creator"); $s4 = $srv($u4, $sk4, $pk4, "creator");
  $s3Cos = $srv($u3, $sk3, $pk3, ["cosigner" => 0]); $s2Cos = $srv($u2, $sk2, $pk2, ["cosigner" => 0]); $s4Cos = $srv($u4, $sk4, $pk4, ["cosigner" => 0]);
  $q = (int)gmdate("Y") * 4 + intdiv((int)gmdate("n") - 1, 3) + 8; $now = time(); $hPk = static fn(string $pk) => hash("sha3-256", $pk, true);

  // A) #12 PHP: unilateral Cosigner(0) seat packing + unilateral raise 2/3 -> 3/3 (cosigner & creator) rejected
  $aid12 = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3Cos) . pack("v", 0) . hex2bin($cHex) . "\x01" . hex2bin($gHex) . pack("P", ($now - 31*86400)*1000) . pack("v", $q), true));
  $m12 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3Cos], "successors" => [], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex]], "migration_chain" => [], "issued_at_ms" => ($now - 31*86400)*1000, "retain_until_quarter" => $q];
  $p12PackDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid12) . pack("P", 1) . pack("P", 2) . "\x03\x05" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3Cos) . $encSrv($s2Cos) . $encSrv($s4Cos) . pack("v", 0) . pack("v", $q) . pack("P", $now - 4) . "\x01\x00", true);
  $prop12Pack = ["anchor_id" => $aid12, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3Cos, $s2Cos, $s4Cos], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 4, "initiator" => ["kind" => "cosigner", "cosigner_index" => 0], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p12PackDig, $gSk)), "cosigner_cosigs" => []];
  [$c12Pack, $v12Pack] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop12Pack, "current_manifest" => $m12]), ["Content-Type: application/json"]);
  $p12RaiseCosDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid12) . pack("P", 1) . pack("P", 2) . "\x03\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3Cos) . pack("v", 0) . pack("v", $q) . pack("P", $now - 3) . "\x01\x00", true);
  $prop12RaiseCos = ["anchor_id" => $aid12, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3Cos], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 3, "initiator" => ["kind" => "cosigner", "cosigner_index" => 0], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p12RaiseCosDig, $gSk)), "cosigner_cosigs" => []];
  [$c12RaiseCos, $v12RaiseCos] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop12RaiseCos, "current_manifest" => $m12]), ["Content-Type: application/json"]);
  $p12RaiseCrDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid12) . pack("P", 1) . pack("P", 2) . "\x03\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3Cos) . pack("v", 0) . pack("v", $q) . pack("P", $now - 2) . "\x00", true);
  $prop12RaiseCr = ["anchor_id" => $aid12, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3Cos], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p12RaiseCrDig, $cSk)), "cosigner_cosigs" => []];
  [$c12RaiseCr, $v12RaiseCr] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop12RaiseCr, "current_manifest" => $m12]), ["Content-Type: application/json"]);

  // B) #14b + Mallory [child_B] + #5a across Rev 1 -> Rev 2 -> Rev 3
  $aid14 = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s4) . hex2bin($cHex) . "\x00" . pack("P", ($now - 10)*1000) . pack("v", $q), true));
  $m14 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 10)*1000, "retain_until_quarter" => $q];
  $sl14 = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid14) . str_repeat(chr($t), 32), true);
  $eCarA = $mkEntry($aid14, $sl14(1), str_repeat("\0", 32), 0, 0, str_repeat("a1", 32), $kR0, $pR0, $hPk($pA), null, $cSk);
  $eCarB = $mkEntry($aid14, $sl14(1), str_repeat("\0", 32), 0, 0, str_repeat("b1", 32), $kR0, $pR0, $hPk($pB), null, $cSk);
  $eChildA = $mkEntry($aid14, $sl14(2), $sl14(1), 0, 1, str_repeat("a2", 32), $kA, $pA, $hPk($pLeaf), null);
  $eChildB = $mkEntry($aid14, $sl14(3), $sl14(1), 0, 1, str_repeat("b2", 32), $kB, $pB, $hPk($pLeaf), null);
  $eClean1 = $mkEntry($aid14, $sl14(4), str_repeat("\0", 32), 0, 0, str_repeat("c1", 32), $kR0, $pR0, $hPk($pA), null, $cSk);
  $eClean2 = $mkEntry($aid14, $sl14(4), str_repeat("\0", 32), 0, 0, str_repeat("c2", 32), $kR0, $pR0, $hPk($pB), null, $cSk);

  [, $l1a] = $postTicketAndLock($u1, $sk1, $pk1, $aid14, $q, $m14, [$eCarA["hex"], $eClean1["hex"]]);
  [, $l2a] = $postTicketAndLock($u2, $sk2, $pk2, $aid14, $q, $m14, [$eCarA["hex"], $eClean2["hex"]]);
  [, $l3b] = $postTicketAndLock($u3, $sk3, $pk3, $aid14, $q, $m14, [$eCarB["hex"], $eClean2["hex"]]);
  $qcRev1CarA = ["slot" => bin2hex($eCarA["slot"]), "child_lock" => str_repeat("a1", 32), "receipts" => [$l1a["receipts"][0], $l2a["receipts"][0]]];
  $qcRev1Clean2 = ["slot" => bin2hex($eClean2["slot"]), "child_lock" => str_repeat("c2", 32), "receipts" => [$l2a["receipts"][1], $l3b["receipts"][1]]];

  $p14_12Dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid14) . pack("P", 1) . pack("P", 2) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s4) . pack("v", $q) . pack("P", $now - 5) . "\x00", true);
  $prop14_12 = ["anchor_id" => $aid14, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2, $s3], "new_successors" => [$s4], "retain_until_quarter" => $q, "proposed_at" => $now - 5, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p14_12Dig, $cSk)), "cosigner_cosigs" => []];
  [, $f14_1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop14_12, "current_manifest" => $m14]), ["Content-Type: application/json"]);
  [, $f14_2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop14_12, "current_manifest" => $m14]), ["Content-Type: application/json"]);
  [, $f14_3] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop14_12, "current_manifest" => $m14]), ["Content-Type: application/json"]);
  $snaps14_12 = [$f14_1["snapshot_export"], $f14_2["snapshot_export"], $f14_3["snapshot_export"]];
  [$c14Imp12, $v14_1] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14, "proposal" => $prop14_12, "snapshots" => $snaps14_12, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $v14_2] = $req("POST", "$u2/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14, "proposal" => $prop14_12, "snapshots" => $snaps14_12, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $v14_3] = $req("POST", "$u3/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14, "proposal" => $prop14_12, "snapshots" => $snaps14_12, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $acks14 = [$v14_1["import_ack"], $v14_2["import_ack"], $v14_3["import_ack"]];
  $ish14 = $v14_1["import_ack"]["imported_state_hash"];
  [, $cs14_1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid14, "proposal" => $prop14_12, "imported_state_hash" => $ish14, "import_acks" => $acks14]), ["Content-Type: application/json"]);
  [, $cs14_2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid14, "proposal" => $prop14_12, "imported_state_hash" => $ish14, "import_acks" => $acks14]), ["Content-Type: application/json"]);
  $m14Rev2 = ["revision" => 2, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4], "authority" => $m14["authority"], "migration_chain" => [["anchor_id" => $aid14, "genesis_manifest" => $m14, "proposal" => $prop14_12, "imported_state_hash" => $ish14, "import_acks" => $acks14, "commit_sigs" => [$cs14_1["committee_signature"], $cs14_2["committee_signature"]]]], "issued_at_ms" => $prop14_12["proposed_at"] * 1000, "retain_until_quarter" => $q];
  $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid14, "new_manifest" => $m14Rev2, "import_snapshots" => $snaps14_12, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid14, "new_manifest" => $m14Rev2, "import_snapshots" => $snaps14_12, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  $req("POST", "$u3/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid14, "new_manifest" => $m14Rev2, "import_snapshots" => $snaps14_12, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);

  // Fresh Rev 2 conflict on sl14(5) across s1 vs s2, then try Mallory [child_B] without QC, heal carried A with QC_rev1, verify child_B still fails after healing, and verify rogue_qc_rev1 fails on clean slot!
  $eFresh1 = $mkEntry($aid14, $sl14(5), str_repeat("\0", 32), 0, 0, str_repeat("f1", 32), $kR0, $pR0, $hPk($pA), null, $cSk);
  $eFresh2 = $mkEntry($aid14, $sl14(5), str_repeat("\0", 32), 0, 0, str_repeat("f2", 32), $kR0, $pR0, $hPk($pB), null, $cSk);
  $eFresh3 = $mkEntry($aid14, $sl14(6), str_repeat("\0", 32), 0, 0, str_repeat("d1", 32), $kR0, $pR0, $hPk($pA), null, $cSk);
  $postLockOnly($u1, $pk1, $aid14, $m14Rev2, [$eFresh1["hex"], $eFresh3["hex"]]);
  $postLockOnly($u2, $pk2, $aid14, $m14Rev2, [$eFresh2["hex"]]);
  $postLockOnly($u3, $pk3, $aid14, $m14Rev2, [$eFresh2["hex"]]);

  [$cMalloryPre, $vMalloryPre] = $postLockOnly($u1, $pk1, $aid14, $m14Rev2, [$eChildB["hex"]]);
  [$cHealCarA, $vHealCarA] = $postLockOnly($u1, $pk1, $aid14, $m14Rev2, [$eCarA["hex"], $eChildA["hex"]], [$qcRev1CarA]);
  [$cMalloryPost, ] = $postLockOnly($u1, $pk1, $aid14, $m14Rev2, [$eChildB["hex"]]);
  // Rogue rev1 QC against clean LOCK_ENTRIES slot eFresh3 MUST NOT heal (200 conflict, NOT ok)
  $eFresh3Alt = $mkEntry($aid14, $sl14(6), str_repeat("\0", 32), 0, 0, str_repeat("d2", 32), $kR0, $pR0, $hPk($pB), null, $cSk);
  // Make a fake-rev1 QC signed by s1+s2 on eFresh3Alt (wrong rev=1 for Rev-2 active bucket)
  $b1Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid14) . hex2bin($s1["lock_pub"]), true);
  $b2Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid14) . hex2bin($s2["lock_pub"]), true);
  // Test Clean2 conflict on u1 where Clean2 had rev1 QC while bucket is now Rev 2
  // Also test Rev 2 -> Rev 3 import: carried origin_rev=1 heals Clean with qcRev1Clean2, whereas origin_rev=2 eFresh1/2 ignores rev1 QC!
  // Re-check rogue rev1 QC in Rev2->Rev3 import right after proposing freeze on u1,u2,u3:
  $p14_23Dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid14) . pack("P", 2) . pack("P", 3) . "\x03\x04" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . $encSrv($s4) . pack("v", 0) . pack("v", $q) . pack("P", $now - 2) . "\x00", true);
  $prop14_23 = ["anchor_id" => $aid14, "from_rev" => 2, "to_rev" => 3, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3, $s4], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p14_23Dig, $cSk)), "cosigner_cosigs" => []];
  [, $f23_1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop14_23, "current_manifest" => $m14Rev2]), ["Content-Type: application/json"]);
  [, $f23_2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop14_23, "current_manifest" => $m14Rev2]), ["Content-Type: application/json"]);
  [, $f23_3] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop14_23, "current_manifest" => $m14Rev2]), ["Content-Type: application/json"]);
  $snaps23 = [$f23_1["snapshot_export"], $f23_2["snapshot_export"], $f23_3["snapshot_export"]];
  $qcs23 = [$qcRev1Clean2];
  [, $v23_1] = $req("POST", "$u1/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14Rev2, "proposal" => $prop14_23, "snapshots" => $snaps23, "quorum_certificates" => $qcs23]), ["Content-Type: application/json"]);
  [, $v23_2] = $req("POST", "$u2/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14Rev2, "proposal" => $prop14_23, "snapshots" => $snaps23, "quorum_certificates" => $qcs23]), ["Content-Type: application/json"]);
  [, $v23_3] = $req("POST", "$u3/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14Rev2, "proposal" => $prop14_23, "snapshots" => $snaps23, "quorum_certificates" => $qcs23]), ["Content-Type: application/json"]);
  [$c14Imp23, $v14Imp23] = $req("POST", "$u4/sync.php?lock_import", json_encode(["anchor_id" => $aid14, "active_manifest" => $m14Rev2, "proposal" => $prop14_23, "snapshots" => $snaps23, "quorum_certificates" => $qcs23]), ["Content-Type: application/json"]);
  $acks23 = [$v23_1["import_ack"], $v23_2["import_ack"], $v23_3["import_ack"], $v14Imp23["import_ack"]];
  $ish23 = $v14Imp23["import_ack"]["imported_state_hash"];
  [, $cs23_1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid14, "proposal" => $prop14_23, "imported_state_hash" => $ish23, "import_acks" => $acks23]), ["Content-Type: application/json"]);
  [, $cs23_2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid14, "proposal" => $prop14_23, "imported_state_hash" => $ish23, "import_acks" => $acks23]), ["Content-Type: application/json"]);
  $m14Rev3 = ["revision" => 3, "threshold" => 3, "servers" => [$s1, $s2, $s3, $s4], "successors" => [], "authority" => $m14Rev2["authority"], "migration_chain" => array_merge($m14Rev2["migration_chain"], [["anchor_id" => $aid14, "genesis_manifest" => null, "proposal" => $prop14_23, "imported_state_hash" => $ish23, "import_acks" => $acks23, "commit_sigs" => [$cs23_1["committee_signature"], $cs23_2["committee_signature"]]]]), "issued_at_ms" => $prop14_23["proposed_at"] * 1000, "retain_until_quarter" => $q];
  $req("POST", "$u4/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid14, "new_manifest" => $m14Rev3, "import_snapshots" => $snaps23, "import_quorum_certificates" => $qcs23]), ["Content-Type: application/json"]);

  $snapPath = $argv[13] . "/w3_snap_f23_1.json";
  file_put_contents($snapPath, json_encode($f23_1));
  $f23Origins = array_map(static fn($c) => $c["origin_rev"] ?? -1, $f23_1["snapshot_export"]["conflicts"] ?? []);
  sort($f23Origins, SORT_NUMERIC);
  $b4Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid14) . hex2bin($s4["lock_pub"]));
  $b4Json = json_decode((string)@file_get_contents($argv[13] . "/w3_doc4/humoco_sync_data/.locks_meta/buckets/{$b4Hex}.json"), true);
  $freshSlotHex = bin2hex($eFresh1["slot"]);
  $cleanSlotHex = bin2hex($eClean1["slot"]);
  echo json_encode([
    "c12_pack" => [$c12Pack, $v12Pack["error"] ?? ""],
    "c12_raise_cos" => [$c12RaiseCos, $v12RaiseCos["error"] ?? ""],
    "c12_raise_cr" => [$c12RaiseCr, $v12RaiseCr["error"] ?? ""],
    "c14_imp12" => $c14Imp12,
    "f23_origins" => $f23Origins,
    "f23_lp" => $f23_1["snapshot_export"]["snapshot"]["lock_pub"] ?? "",
    "mallory_pre" => [$cMalloryPre, $vMalloryPre["status"] ?? ($vMalloryPre["error"] ?? "")],
    "heal_car_a" => [$cHealCarA, $vHealCarA["status"] ?? ($vHealCarA["error"] ?? "")],
    "mallory_post" => [$cMalloryPost, $vMalloryPost["status"] ?? ($vMalloryPost["error"] ?? "")],
    "c14_imp23" => [$c14Imp23, $v14Imp23["imported_slots"] ?? -1],
    "b4_fresh_origin" => $b4Json["conflicts"][$freshSlotHex]["origin_rev"] ?? -1,
    "b4_clean_healed" => !isset($b4Json["conflicts"][$cleanSlotHex]) && isset($b4Json["slots"][$cleanSlotHex]),
  ]);
' "$W3_PORT1" "$W3_S1_SK" "$W3_S1_PK" "$W3_PORT2" "$W3_S2_SK" "$W3_S2_PK" "$W3_PORT3" "$W3_S3_SK" "$W3_S3_PK" "$W3_PORT4" "$W3_S4_SK" "$W3_S4_PK" "$TMP_DIR")"
kill "$W3_PID1" "$W3_PID2" "$W3_PID3" "$W3_PID4" 2>/dev/null || true
W3_F23_LP="$(php -r '$d=json_decode($argv[1],true); echo $d["f23_lp"] ?? "";' "$W3_OUT")"
W3_RUST_VERIFY="$("$SERVER_BIN" sign-test rotation verify-freeze --freeze-json "$TMP_DIR/w3_snap_f23_1.json" --expected-lock-pub "$W3_F23_LP" --min-entries 1)"
assert_eq "$W3_RUST_VERIFY" "verified_snapshot" "Parity PHP->Rust: verify-freeze matches compute_freeze_state_hash on mixed origin_rev conflicts"
assert_contains "$W3_OUT" '"c12_pack":[400,"Proposal validation failed"]' "#12 PHP: unilateral Cosigner(0) seat packing 1->3 rejected with 400"
assert_contains "$W3_OUT" '"c12_raise_cos":[400,"Proposal validation failed"]' "#12 PHP: unilateral Cosigner(0) threshold raise 2/3->3/3 rejected with 400"
assert_contains "$W3_OUT" '"c12_raise_cr":[400,"Proposal validation failed"]' "#12 PHP: unilateral Creator threshold raise 2/3->3/3 rejected with 400"
assert_contains "$W3_OUT" '"c14_imp12":200' "#14b PHP: Rev1->Rev2 outage import with unresolved conflicts succeeds (200)"
assert_contains "$W3_OUT" '"f23_origins":[1,1]' "#14b PHP: carried Rev-1 conflicts export origin_rev=1"
assert_contains "$W3_OUT" '"b4_fresh_origin":2' "#14b PHP: fresh Rev-2 conflict imported into Rev-3 records origin_rev=2"
assert_contains "$W3_OUT" '"b4_clean_healed":true' "#14b PHP: carried Rev-1 conflict heals cleanly with QC_rev1 during Rev2->Rev3 import"
assert_contains "$W3_OUT" '"mallory_pre":[422,' "Mallory [child_B] PHP: unhealed LOCK_CONFLICTS parent without QC rejected with 422"
assert_contains "$W3_OUT" '"heal_car_a":[200,"ok"]' "#14b PHP: outage Rev1->Rev2 carried origin_rev=1 conflict heals with QC_rev1"
assert_contains "$W3_OUT" '"mallory_post":[422,' "Mallory [child_B] PHP: losing conflict parent rejected with 422 even after winner healing"
assert_contains "$W3_OUT" '"c14_imp23":[200,' "#14b PHP: Rev2->Rev3 import with origin_rev=1 conflict heals cleanly (200)"

echo "--- Test K1: PHP quarantine propagation, inverse evil-child block, 1-entry promotion & dual-QC rejection ---"
read -r K1_S1_SK K1_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r K1_S2_SK K1_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r K1_S3_SK K1_S3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r K1_S4_SK K1_S4_PK <<< "$("$SERVER_BIN" sign-test keygen)"
K1_PORT1="$(pick_free_port)"; start_php_server "$TMP_DIR/k1_doc1" "$K1_S1_PK" 50000 8 "$K1_PORT1" "$TMP_DIR/k1_php1.log" 0; K1_PID1="$PHP_PID"; PHP_PID=""
K1_PORT2="$(pick_free_port)"; start_php_server "$TMP_DIR/k1_doc2" "$K1_S2_PK" 50000 8 "$K1_PORT2" "$TMP_DIR/k1_php2.log" 0; K1_PID2="$PHP_PID"; PHP_PID=""
K1_PORT3="$(pick_free_port)"; start_php_server "$TMP_DIR/k1_doc3" "$K1_S3_PK" 50000 8 "$K1_PORT3" "$TMP_DIR/k1_php3.log" 0; K1_PID3="$PHP_PID"; PHP_PID=""
curl -sf "http://127.0.0.1:${K1_PORT3}/sync.php?lock_selftest" >/dev/null
mkdir -p "$TMP_DIR/k1_doc3b/humoco_sync_data"
cp "$TMP_DIR/k1_doc3/humoco_sync_data/.lock_key.php" "$TMP_DIR/k1_doc3b/humoco_sync_data/.lock_key.php"
K1_PORT3B="$(pick_free_port)"; start_php_server "$TMP_DIR/k1_doc3b" "$K1_S3_PK" 50000 8 "$K1_PORT3B" "$TMP_DIR/k1_php3b.log" 0; K1_PID3B="$PHP_PID"; PHP_PID=""
K1_PORT4="$(pick_free_port)"; start_php_server "$TMP_DIR/k1_doc4" "$K1_S4_PK" 50000 8 "$K1_PORT4" "$TMP_DIR/k1_php4.log" 0; K1_PID4="$PHP_PID"; PHP_PID=""
K1_OUT="$(php -r '
  error_reporting(E_ALL);
  [, $p1, $sk1, $pk1, $p2, $sk2, $pk2, $p3, $sk3, $pk3, $p3b, $p4, $sk4, $pk4, $tmpDir] = $argv;
  [$u1, $u2, $u3, $u3b, $u4] = ["http://127.0.0.1:$p1", "http://127.0.0.1:$p2", "http://127.0.0.1:$p3", "http://127.0.0.1:$p3b", "http://127.0.0.1:$p4"];
  $req = static function (string $m, string $u, string $b = "", array $h = []): array {
    $c = curl_init($u);
    curl_setopt_array($c, [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h, CURLOPT_POSTFIELDS => $b]);
    $out = curl_exec($c); $code = curl_getinfo($c, CURLINFO_HTTP_CODE); curl_close($c);
    return [$code, json_decode((string)$out, true)];
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  $srv = static function (string $u, string $ask, string $apk) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => "creator"];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
  $mkEntry = static function (string $aidHex, string $slot32, string $par32, int $depth, string $childHex, $sendSk, $sendPk, string $recvH32, $cMigSk = null): array {
    $a32 = hex2bin($aidHex); $c32 = hex2bin($childHex);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot32 . $par32 . "\x00" . pack("V", $depth) . $c32 . $sendPk . $recvH32 . "\x00" . str_repeat("\0", 32), true);
    $cSig = sodium_crypto_sign_detached($cd, $sendSk);
    $rmFlag = $depth === 0 ? "\x01" : "\x00";
    $rmSig = $depth === 0 ? sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot32 . $sendPk, true), $cMigSk) : str_repeat("\0", 64);
    $wire = "HMLK\x01" . $slot32 . $par32 . "\x00" . pack("V", $depth) . $c32 . $sendPk . $recvH32 . "\x00" . str_repeat("\0", 32) . $cSig . $rmFlag . $rmSig . str_repeat(chr(0x30 + $depth), 361) . pack("P", 0);
    return ["hex" => bin2hex($wire), "slot" => $slot32, "childLock" => $c32];
  };
  $postTicketAndLock = static function (string $u, string $ask, string $apk, string $aidHex, int $q, array $m, array $entriesHex) use ($req): array {
    $tb = json_encode(["anchor_id" => $aidHex, "retain_until_quarter" => $q, "bound_root_slot" => null, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($ask) . hex2bin($apk)));
    [, $tkt] = $req("POST", "$u/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    $seLp = ""; foreach ($m["servers"] as $sv) { if ($sv["admin_pub"] === $apk) $seLp = $sv["lock_pub"]; }
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidHex) . hex2bin($seLp));
    return $req("POST", "$u/sync.php?lock", json_encode(["anchor_id" => $aidHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => $entriesHex, "manifest" => $m, "genesis_ticket" => $tkt["ticket"], "known_head_receipt" => null]), ["Content-Type: application/json"]);
  };
  $postLockOnly = static function (string $u, string $apk, string $aidHex, array $m, array $entriesHex, array $qcs = []) use ($req): array {
    $seLp = ""; foreach ($m["servers"] as $sv) { if ($sv["admin_pub"] === $apk) $seLp = $sv["lock_pub"]; }
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidHex) . hex2bin($seLp));
    $body = ["anchor_id" => $aidHex, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => $entriesHex, "known_head_receipt" => null];
    if (!empty($qcs)) $body["quorum_certificates"] = $qcs;
    return $req("POST", "$u/sync.php?lock", json_encode($body), ["Content-Type: application/json"]);
  };
  $rotateNoQc = static function (string $aidHex, int $q, array $m1, array $s4, $cSk, int $now) use ($req, $u1, $u2, $u3, $u4, $encSrv): array {
    $svs = [$m1["servers"][0], $m1["servers"][1], $m1["servers"][2], $s4];
    $pDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidHex) . pack("P", 1) . pack("P", 2) . "\x03\x04" . $encSrv($svs[0]) . $encSrv($svs[1]) . $encSrv($svs[2]) . $encSrv($svs[3]) . pack("v", 0) . pack("v", $q) . pack("P", $now - 2) . "\x00", true);
    $prop = ["anchor_id" => $aidHex, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => $svs, "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pDig, $cSk)), "cosigner_cosigs" => []];
    [, $f1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop, "current_manifest" => $m1]), ["Content-Type: application/json"]);
    [, $f2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop, "current_manifest" => $m1]), ["Content-Type: application/json"]);
    [, $f3] = $req("POST", "$u3/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop, "current_manifest" => $m1]), ["Content-Type: application/json"]);
    $snaps = [$f1["snapshot_export"], $f2["snapshot_export"], $f3["snapshot_export"]];
    $acks = []; $ish = "";
    foreach ([$u1, $u2, $u3, $u4] as $u) {
      [, $iv] = $req("POST", "$u/sync.php?lock_import", json_encode(["anchor_id" => $aidHex, "active_manifest" => $m1, "proposal" => $prop, "snapshots" => $snaps, "quorum_certificates" => []]), ["Content-Type: application/json"]);
      $acks[] = $iv["import_ack"]; $ish = $iv["import_ack"]["imported_state_hash"];
    }
    [, $c1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidHex, "proposal" => $prop, "imported_state_hash" => $ish, "import_acks" => $acks]), ["Content-Type: application/json"]);
    [, $c2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidHex, "proposal" => $prop, "imported_state_hash" => $ish, "import_acks" => $acks]), ["Content-Type: application/json"]);
    $m2 = ["revision" => 2, "threshold" => 3, "servers" => $svs, "successors" => [], "authority" => $m1["authority"], "migration_chain" => [["anchor_id" => $aidHex, "genesis_manifest" => $m1, "proposal" => $prop, "imported_state_hash" => $ish, "import_acks" => $acks, "commit_sigs" => [$c1["committee_signature"], $c2["committee_signature"]]]], "issued_at_ms" => $prop["proposed_at"] * 1000, "retain_until_quarter" => $q];
    foreach ([$u1, $u2, $u3, $u4] as $u) $req("POST", "$u/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidHex, "new_manifest" => $m2, "import_snapshots" => $snaps, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
    return $m2;
  };

  [$cSk, , $cHex] = $kp("K1_C"); [$k0, $p0] = $kp("K1_R0"); [$k1, $p1sk] = $kp("K1_R1");
  [$k2a, $p2a] = $kp("K1_R2A"); [$k2b, $p2b] = $kp("K1_R2B");
  [$k3a, $p3a] = $kp("K1_R3A"); [$k3b, $p3b] = $kp("K1_R3B");
  [, $p4a] = $kp("K1_R4A"); [, $p4b] = $kp("K1_R4B"); [, $pEvil] = $kp("K1_EVIL");
  $s1 = $srv($u1, $sk1, $pk1); $s2 = $srv($u2, $sk2, $pk2); $s3 = $srv($u3, $sk3, $pk3); $s4 = $srv($u4, $sk4, $pk4);
  $q = (int)gmdate("Y") * 4 + intdiv((int)gmdate("n") - 1, 3) + 8; $now = time(); $hPk = static fn(string $pk) => hash("sha3-256", $pk, true);

  // Scenario 1: Quarantine descendants + reject B3(422) + block A2_evil + promote A2_victim/A3 with QC(A1)
  $aidA = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s4) . hex2bin($cHex) . "\x00" . pack("P", ($now - 10)*1000) . pack("v", $q), true));
  $mA1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 10)*1000, "retain_until_quarter" => $q];
  $slA = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidA) . str_repeat(chr($t), 32), true);
  $e0 = $mkEntry($aidA, $slA(1), str_repeat("\0", 32), 0, str_repeat("10", 32), $k0, $p0, $hPk($p1sk), $cSk);
  $a1 = $mkEntry($aidA, $slA(2), $slA(1), 1, str_repeat("a1", 32), $k1, $p1sk, $hPk($p2a));
  $b1 = $mkEntry($aidA, $slA(2), $slA(1), 1, str_repeat("b1", 32), $k1, $p1sk, $hPk($p2b));
  $a2V = $mkEntry($aidA, $slA(3), $slA(2), 2, str_repeat("a2", 32), $k2a, $p2a, $hPk($p3a));
  $a2E = $mkEntry($aidA, $slA(3), $slA(2), 2, str_repeat("e2", 32), $k2a, $p2a, $hPk($pEvil));
  $a2EDiff = $mkEntry($aidA, $slA(99), $slA(2), 2, str_repeat("e3", 32), $k2a, $p2a, $hPk($pEvil));
  $a3 = $mkEntry($aidA, $slA(4), $slA(3), 3, str_repeat("a3", 32), $k3a, $p3a, $hPk($p4a));
  $b2 = $mkEntry($aidA, $slA(5), $slA(2), 2, str_repeat("b2", 32), $k2b, $p2b, $hPk($p3b));
  $b3 = $mkEntry($aidA, $slA(6), $slA(5), 3, str_repeat("b3", 32), $k3b, $p3b, $hPk($p4b));

  [, $r1] = $postTicketAndLock($u1, $sk1, $pk1, $aidA, $q, $mA1, [$e0["hex"], $a1["hex"], $a2V["hex"], $a3["hex"]]);
  $postTicketAndLock($u2, $sk2, $pk2, $aidA, $q, $mA1, [$e0["hex"], $b1["hex"], $b2["hex"]]);
  [, $r3] = $postTicketAndLock($u3, $sk3, $pk3, $aidA, $q, $mA1, [$e0["hex"], $a1["hex"]]);
  $qcA1 = ["slot" => bin2hex($a1["slot"]), "child_lock" => str_repeat("a1", 32), "receipts" => [$r1["receipts"][1], $r3["receipts"][1]]];
  $mA2 = $rotateNoQc($aidA, $q, $mA1, $s4, $cSk, $now);

  $b4Hex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidA) . hex2bin($s4["lock_pub"]));
  $b4Pre = json_decode((string)@file_get_contents("$tmpDir/k1_doc4/humoco_sync_data/.locks_meta/buckets/{$b4Hex}.json"), true);
  [$cB3, ] = $postLockOnly($u4, $pk4, $aidA, $mA2, [$b3["hex"]]);
  [$cEvil, $vEvil] = $postLockOnly($u4, $pk4, $aidA, $mA2, [$a1["hex"], $a2E["hex"]], [$qcA1]);
  [$cEvilDiff, $vEvilDiff] = $postLockOnly($u4, $pk4, $aidA, $mA2, [$a1["hex"], $a2EDiff["hex"]], [$qcA1]);
  [$cHeal, $vHeal] = $postLockOnly($u4, $pk4, $aidA, $mA2, [$a1["hex"], $a2V["hex"], $a3["hex"]], [$qcA1]);
  $b4Post = json_decode((string)@file_get_contents("$tmpDir/k1_doc4/humoco_sync_data/.locks_meta/buckets/{$b4Hex}.json"), true);

  // Scenario 2: A2_victim QC heals [A3] directly; retrying [A2_victim] also promotes cleanly
  $aidB = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s4) . hex2bin($cHex) . "\x00" . pack("P", ($now - 9)*1000) . pack("v", $q), true));
  $mB1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4], "authority" => $mA1["authority"], "migration_chain" => [], "issued_at_ms" => ($now - 9)*1000, "retain_until_quarter" => $q];
  $slB = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidB) . str_repeat(chr($t), 32), true);
  $be0 = $mkEntry($aidB, $slB(1), str_repeat("\0", 32), 0, str_repeat("10", 32), $k0, $p0, $hPk($p1sk), $cSk);
  $ba1 = $mkEntry($aidB, $slB(2), $slB(1), 1, str_repeat("a1", 32), $k1, $p1sk, $hPk($p2a));
  $bb1 = $mkEntry($aidB, $slB(2), $slB(1), 1, str_repeat("b1", 32), $k1, $p1sk, $hPk($p2b));
  $ba2 = $mkEntry($aidB, $slB(3), $slB(2), 2, str_repeat("a2", 32), $k2a, $p2a, $hPk($p3a));
  $ba3 = $mkEntry($aidB, $slB(4), $slB(3), 3, str_repeat("a3", 32), $k3a, $p3a, $hPk($p4a));
  [, $rb1] = $postTicketAndLock($u1, $sk1, $pk1, $aidB, $q, $mB1, [$be0["hex"], $ba1["hex"], $ba2["hex"], $ba3["hex"]]);
  $postTicketAndLock($u2, $sk2, $pk2, $aidB, $q, $mB1, [$be0["hex"], $bb1["hex"]]);
  [, $rb3] = $postTicketAndLock($u3, $sk3, $pk3, $aidB, $q, $mB1, [$be0["hex"], $ba1["hex"], $ba2["hex"]]);
  $qcBA1 = ["slot" => bin2hex($ba1["slot"]), "child_lock" => str_repeat("a1", 32), "receipts" => [$rb1["receipts"][1], $rb3["receipts"][1]]];
  $qcBA2 = ["slot" => bin2hex($ba2["slot"]), "child_lock" => str_repeat("a2", 32), "receipts" => [$rb1["receipts"][2], $rb3["receipts"][2]]];
  $mB2 = $rotateNoQc($aidB, $q, $mB1, $s4, $cSk, $now);
  // R1-F5 PHP: [A3] with ONLY QC_rev1(A2) must fail 422 while slot_1 is unresolved in conflicts!
  [$cSubA3Blocked, ] = $req("POST", "$u4/sync.php?lock", json_encode(["anchor_id" => $aidB, "bucket" => hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidB) . hex2bin($s4["lock_pub"])), "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$ba3["hex"]], "quorum_certificates" => [$qcBA2]]), ["Content-Type: application/json"]);
  [$cSubA3, $vSubA3] = $postLockOnly($u4, $pk4, $aidB, $mB2, [$ba3["hex"]], [$qcBA1, $qcBA2]);
  [$cSubA2, $vSubA2] = $postLockOnly($u4, $pk4, $aidB, $mB2, [$ba2["hex"]], [$qcBA1]);

  // Scenario 3: Dual QCs at Rev 1 (N=3, threshold=2 via cloned S3 key) rejected on both slots and conflicts
  $aidD = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s4) . hex2bin($cHex) . "\x00" . pack("P", ($now - 8)*1000) . pack("v", $q), true));
  $mD1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4], "authority" => $mA1["authority"], "migration_chain" => [], "issued_at_ms" => ($now - 8)*1000, "retain_until_quarter" => $q];
  $slD = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidD) . str_repeat(chr($t), 32), true);
  $de0 = $mkEntry($aidD, $slD(1), str_repeat("\0", 32), 0, str_repeat("10", 32), $k0, $p0, $hPk($p1sk), $cSk);
  $da1 = $mkEntry($aidD, $slD(2), $slD(1), 1, str_repeat("a1", 32), $k1, $p1sk, $hPk($p2a));
  $db1 = $mkEntry($aidD, $slD(2), $slD(1), 1, str_repeat("b1", 32), $k1, $p1sk, $hPk($p2b));
  $da2 = $mkEntry($aidD, $slD(3), $slD(2), 2, str_repeat("a2", 32), $k2a, $p2a, $hPk($p3a));
  [, $rd1] = $postTicketAndLock($u1, $sk1, $pk1, $aidD, $q, $mD1, [$de0["hex"], $da1["hex"]]);
  [, $rd3a] = $postTicketAndLock($u3, $sk3, $pk3, $aidD, $q, $mD1, [$de0["hex"], $da1["hex"]]);
  [, $rd2] = $postTicketAndLock($u2, $sk2, $pk2, $aidD, $q, $mD1, [$de0["hex"], $db1["hex"]]);
  [, $rd3b] = $postTicketAndLock($u3b, $sk3, $pk3, $aidD, $q, $mD1, [$de0["hex"], $db1["hex"]]);
  $qcDualA = ["slot" => bin2hex($da1["slot"]), "child_lock" => str_repeat("a1", 32), "receipts" => [$rd1["receipts"][1], $rd3a["receipts"][1]]];
  $qcDualB = ["slot" => bin2hex($db1["slot"]), "child_lock" => str_repeat("b1", 32), "receipts" => [$rd2["receipts"][1], $rd3b["receipts"][1]]];
  [$cDualEnt, $vDualEnt] = $postLockOnly($u1, $pk1, $aidD, $mD1, [$db1["hex"], $da2["hex"]], [$qcDualA, $qcDualB]);
  $pDDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidD) . pack("P", 1) . pack("P", 2) . "\x03\x04" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . $encSrv($s4) . pack("v", 0) . pack("v", $q) . pack("P", $now - 2) . "\x00", true);
  $propD = ["anchor_id" => $aidD, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => [$s1, $s2, $s3, $s4], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pDDig, $cSk)), "cosigner_cosigs" => []];
  [, $fd1] = $req("POST", "$u1/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propD, "current_manifest" => $mD1]), ["Content-Type: application/json"]);
  [, $fd2] = $req("POST", "$u2/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propD, "current_manifest" => $mD1]), ["Content-Type: application/json"]);
  $snapsD = [$fd1["snapshot_export"], $fd2["snapshot_export"]];
  $qcsD = [$qcDualA, $qcDualB];
  $acksD = []; $ishD = "";
  foreach ([$u1, $u2, $u3, $u4] as $uD) {
    [, $ivD] = $req("POST", "$uD/sync.php?lock_import", json_encode(["anchor_id" => $aidD, "active_manifest" => $mD1, "proposal" => $propD, "snapshots" => $snapsD, "quorum_certificates" => $qcsD]), ["Content-Type: application/json"]);
    $acksD[] = $ivD["import_ack"]; $ishD = $ivD["import_ack"]["imported_state_hash"];
  }
  [, $csd1] = $req("POST", "$u1/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidD, "proposal" => $propD, "imported_state_hash" => $ishD, "import_acks" => $acksD]), ["Content-Type: application/json"]);
  [, $csd2] = $req("POST", "$u2/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidD, "proposal" => $propD, "imported_state_hash" => $ishD, "import_acks" => $acksD]), ["Content-Type: application/json"]);
  $mD2 = ["revision" => 2, "threshold" => 3, "servers" => [$s1, $s2, $s3, $s4], "successors" => [], "authority" => $mD1["authority"], "migration_chain" => [["anchor_id" => $aidD, "genesis_manifest" => $mD1, "proposal" => $propD, "imported_state_hash" => $ishD, "import_acks" => $acksD, "commit_sigs" => [$csd1["committee_signature"], $csd2["committee_signature"]]]], "issued_at_ms" => $propD["proposed_at"] * 1000, "retain_until_quarter" => $q];
  $req("POST", "$u4/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidD, "new_manifest" => $mD2, "import_snapshots" => $snapsD, "import_quorum_certificates" => $qcsD]), ["Content-Type: application/json"]);
  $mD4 = ["servers" => [$s1, $s2, $s3, $s4]];
  [$cDualCon, $vDualCon] = $postLockOnly($u4, $pk4, $aidD, $mD4, [$da1["hex"], $da2["hex"]], [$qcDualA, $qcDualB]);
  [$cDualConAfter, $vDualConAfter] = $postLockOnly($u4, $pk4, $aidD, $mD4, [$da1["hex"]], [$qcDualA]);

  echo json_encode([
    "pre_q_cnts" => [
      count($b4Pre["conflicts"][bin2hex($a1["slot"])]["entries"] ?? []),
      count($b4Pre["conflicts"][bin2hex($a2V["slot"])]["entries"] ?? []),
      count($b4Pre["conflicts"][bin2hex($b2["slot"])]["entries"] ?? []),
      count($b4Pre["conflicts"][bin2hex($a3["slot"])]["entries"] ?? []),
      isset($b4Pre["slots"][bin2hex($a2V["slot"])]) || isset($b4Pre["slots"][bin2hex($b2["slot"])]) || isset($b4Pre["slots"][bin2hex($a3["slot"])]),
    ],
    "b3" => $cB3,
    "evil" => [$cEvil, $vEvil["status"] ?? "", $vEvil["conflict"]["entry_index"] ?? -1, $vEvil["conflict"]["receipt"]["kind"] ?? "", ($vEvil["conflict"]["competing_entry"] ?? "") === $a2V["hex"]],
    "evil_diff" => [$cEvilDiff, $vEvilDiff["error"] ?? ""],
    "heal" => [$cHeal, $vHeal["status"] ?? "", $vHeal["receipts"][0]["kind"] ?? "", $vHeal["receipts"][1]["kind"] ?? "", $vHeal["receipts"][2]["kind"] ?? ""],
    "post_promoted" => [
      isset($b4Post["slots"][bin2hex($a2V["slot"])]) && !isset($b4Post["conflicts"][bin2hex($a2V["slot"])]),
      isset($b4Post["slots"][bin2hex($a3["slot"])]) && !isset($b4Post["conflicts"][bin2hex($a3["slot"])]),
    ],
    "sub_a3_blocked" => $cSubA3Blocked,
    "sub_a3" => [$cSubA3, $vSubA3["status"] ?? "", $vSubA3["receipts"][0]["kind"] ?? ""],
    "sub_a2" => [$cSubA2, $vSubA2["status"] ?? "", $vSubA2["receipts"][0]["kind"] ?? ""],
    "dual_ent" => [$cDualEnt, $vDualEnt["status"] ?? "", $vDualEnt["conflict"]["receipt"]["kind"] ?? ""],
    "dual_con" => [$cDualCon, $vDualCon["status"] ?? "", $vDualCon["conflict"]["entry_index"] ?? -1, $vDualCon["conflict"]["receipt"]["kind"] ?? ""],
    "dual_con_after" => [$cDualConAfter, $vDualConAfter["status"] ?? ""],
  ]);
' "$K1_PORT1" "$K1_S1_SK" "$K1_S1_PK" "$K1_PORT2" "$K1_S2_SK" "$K1_S2_PK" "$K1_PORT3" "$K1_S3_SK" "$K1_S3_PK" "$K1_PORT3B" "$K1_PORT4" "$K1_S4_SK" "$K1_S4_PK" "$TMP_DIR")"
kill "$K1_PID1" "$K1_PID2" "$K1_PID3" "$K1_PID3B" "$K1_PID4" 2>/dev/null || true
assert_contains "$K1_OUT" '"pre_q_cnts":[2,1,1,1,false]' "K1 PHP: rotation quarantines A2/B2/A3 as 1-entry conflicts"
assert_contains "$K1_OUT" '"b3":422' "K1 PHP: [B3] under quarantined B2 rejected with 422"
assert_contains "$K1_OUT" '"evil":[200,"conflict",1,"conflict_seen",true]' "K1 PHP: [A1, A2_evil] with QC(A1) rejected at idx 1 with conflict_seen(A2_victim)"
assert_contains "$K1_OUT" '"evil_diff":[409,"output_branch_already_claimed"]' "K1 PHP: [A1, A2_evil_diff_slot] rejected with 409 output_branch_already_claimed"
assert_contains "$K1_OUT" '"heal":[200,"ok","conflict_seen","first_write","first_write"]' "K1 PHP: [A1, A2_victim, A3] with QC(A1) promotes A2_victim & A3 to first_write"
assert_contains "$K1_OUT" '"post_promoted":[true,true]' "K1 PHP: A2_victim and A3 moved cleanly into slots"
assert_contains "$K1_OUT" '"sub_a3_blocked":422' "R1-F5 PHP: [A3] with only QC(A2_victim) fails 422 while ancestor slot_1 is unresolved"
assert_contains "$K1_OUT" '"sub_a3":[200,"ok","first_write"]' "K1 PHP: [A3] with [QC(A1), QC(A2_victim)] heals and promotes cleanly"
assert_contains "$K1_OUT" '"sub_a2":[200,"ok","first_write"]' "K1 PHP: retrying [A2_victim] with QC(A1) promotes cleanly"
assert_contains "$K1_OUT" '"dual_ent":[200,"conflict","conflict_seen"]' "K1 PHP: dual QCs on LOCK_ENTRIES rejected with conflict_seen"
assert_contains "$K1_OUT" '"dual_con":[200,"conflict",0,"conflict_seen"]' "K1 PHP: dual QCs on LOCK_CONFLICTS rejected with conflict_seen"
assert_contains "$K1_OUT" '"dual_con_after":[200,"conflict"]' "H3-4 PHP: DualQcLocked blocks subsequent single-QC healing retry"

echo "--- Test Phase 1 Hardening: SignCommit state lock (K3), stateless ?lock_import + T-K4-5 flood, cold-empty H4-1 ---"
read -r P1_S1_SK P1_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P1_S2_SK P1_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P1_S3_SK P1_S3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P1_S4_SK P1_S4_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P1_S5_SK P1_S5_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r P1_S6_SK P1_S6_PK <<< "$("$SERVER_BIN" sign-test keygen)"
P1_PORT1="$(pick_free_port)"; start_php_server "$TMP_DIR/p1_doc1" "$P1_S1_PK" 50000 8 "$P1_PORT1" "$TMP_DIR/p1_php1.log" 0; P1_PID1="$PHP_PID"; PHP_PID=""
P1_PORT2="$(pick_free_port)"; start_php_server "$TMP_DIR/p1_doc2" "$P1_S2_PK" 50000 8 "$P1_PORT2" "$TMP_DIR/p1_php2.log" 0; P1_PID2="$PHP_PID"; PHP_PID=""
P1_PORT3="$(pick_free_port)"; start_php_server "$TMP_DIR/p1_doc3" "$P1_S3_PK" 50000 8 "$P1_PORT3" "$TMP_DIR/p1_php3.log" 0; P1_PID3="$PHP_PID"; PHP_PID=""
P1_PORT4="$(pick_free_port)"; start_php_server "$TMP_DIR/p1_doc4" "$P1_S4_PK" 50000 8 "$P1_PORT4" "$TMP_DIR/p1_php4.log" 0; P1_PID4="$PHP_PID"; PHP_PID=""
P1_PORT5="$(pick_free_port)"; start_php_server "$TMP_DIR/p1_doc5" "$P1_S5_PK" 50000 8 "$P1_PORT5" "$TMP_DIR/p1_php5.log" 0; P1_PID5="$PHP_PID"; PHP_PID=""
P1_PORT6="$(pick_free_port)"; start_php_server "$TMP_DIR/p1_doc6" "$P1_S6_PK" 50000 8 "$P1_PORT6" "$TMP_DIR/p1_php6.log" 0; P1_PID6="$PHP_PID"; PHP_PID=""
P1_OUT="$(php -r '
  error_reporting(E_ALL);
  [, $p1, $sk1, $pk1, $p2, $sk2, $pk2, $p3, $sk3, $pk3, $p4, $sk4, $pk4, $p5, $sk5, $pk5, $p6, $sk6, $pk6, $tmpDir] = $argv;
  $urls = [
    "http://127.0.0.1:$p1",
    "http://127.0.0.1:$p2",
    "http://127.0.0.1:$p3",
    "http://127.0.0.1:$p4",
    "http://127.0.0.1:$p5",
    "http://127.0.0.1:$p6",
  ];
  $req = static function (string $m, string $u, string $b = "", array $h = []): array {
    $c = curl_init($u);
    curl_setopt_array($c, [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h, CURLOPT_POSTFIELDS => $b]);
    $out = curl_exec($c); $code = curl_getinfo($c, CURLINFO_HTTP_CODE); curl_close($c);
    return [$code, json_decode((string)$out, true)];
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  $mkSrv = static function (string $u, string $ask, string $apk) use ($req): array {
    [, $st] = $req("GET", "$u/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$u/sync.php"; $ru = "$u/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => "creator"];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
  $mkRoot = static function (string $aidHex, string $slot32, string $c32, $sendSk, $sendPk, string $recvH32, $cMigSk): array {
    $a32 = hex2bin($aidHex); $par32 = str_repeat("\0", 32);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot32 . $par32 . "\x00" . pack("V", 0) . $c32 . $sendPk . $recvH32 . "\x00" . str_repeat("\0", 32), true);
    $cSig = sodium_crypto_sign_detached($cd, $sendSk);
    $rmSig = sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot32 . $sendPk, true), $cMigSk);
    $wire = "HMLK\x01" . $slot32 . $par32 . "\x00" . pack("V", 0) . $c32 . $sendPk . $recvH32 . "\x00" . str_repeat("\0", 32) . $cSig . "\x01" . $rmSig . str_repeat("\x30", 361) . pack("P", 0);
    return ["hex" => bin2hex($wire), "slot" => $slot32, "childLock" => $c32];
  };
  $mkChild = static function (string $aidHex, string $slot32, string $par32, string $c32, $sendSk, $sendPk, string $recvH32): array {
    $a32 = hex2bin($aidHex);
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot32 . $par32 . "\x00" . pack("V", 1) . $c32 . $sendPk . $recvH32 . "\x00" . str_repeat("\0", 32), true);
    $cSig = sodium_crypto_sign_detached($cd, $sendSk);
    $wire = "HMLK\x01" . $slot32 . $par32 . "\x00" . pack("V", 1) . $c32 . $sendPk . $recvH32 . "\x00" . str_repeat("\0", 32) . $cSig . "\x00" . str_repeat("\0", 64) . str_repeat("\x31", 361) . pack("P", 0);
    return ["hex" => bin2hex($wire), "slot" => $slot32, "childLock" => $c32];
  };
  $postTicket = static function (string $u, string $ask, string $apk, string $aidHex, int $q, ?string $boundHex = null) use ($req): array {
    $tb = json_encode(["anchor_id" => $aidHex, "retain_until_quarter" => $q, "bound_root_slot" => $boundHex, "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($ask) . hex2bin($apk)));
    [, $tkt] = $req("POST", "$u/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    return $tkt["ticket"];
  };

  [$cSk, , $cHex] = $kp("P1_C"); [$gSk, $gPk32, $gHex] = $kp("P1_COS");
  [$oSk, $oPk] = $kp("P1_OWN"); [$rSk, $rPk] = $kp("P1_RCV");
  $srvs = [
    $mkSrv($urls[0], $sk1, $pk1),
    $mkSrv($urls[1], $sk2, $pk2),
    $mkSrv($urls[2], $sk3, $pk3),
    $mkSrv($urls[3], $sk4, $pk4),
    $mkSrv($urls[4], $sk5, $pk5),
    $mkSrv($urls[5], $sk6, $pk6),
  ];
  $q = (int)gmdate("Y") * 4 + intdiv((int)gmdate("n") - 1, 3) + 8; $now = time();
  $hPk = static fn(string $pk) => hash("sha3-256", $pk, true);

  // Part A: K3-1..2 + K4-1..3 + T-K4-5 (5-server Rev-1 [s1,s2,s3,s5,s6] Q=3 -> [s1,s2,s3,s4,s5] Q=3)
  $rev1Srvs = [$srvs[0], $srvs[1], $srvs[2], $srvs[4], $srvs[5]];
  $rev1Urls = [$urls[0], $urls[1], $urls[2], $urls[4], $urls[5]];
  $rev1Sks = [$sk1, $sk2, $sk3, $sk5, $sk6];
  $rev1Pks = [$pk1, $pk2, $pk3, $pk5, $pk6];
  $aidA = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x03\x05" . $encSrv($rev1Srvs[0]) . $encSrv($rev1Srvs[1]) . $encSrv($rev1Srvs[2]) . $encSrv($rev1Srvs[3]) . $encSrv($rev1Srvs[4]) . pack("v", 1) . $encSrv($srvs[3]) . hex2bin($cHex) . "\x00" . pack("P", ($now - 60) * 1000) . pack("v", $q), true));
  $mA1 = ["revision" => 1, "threshold" => 3, "servers" => $rev1Srvs, "successors" => [$srvs[3]], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 60) * 1000, "retain_until_quarter" => $q];
  $roots = [];
  foreach ($rev1Urls as $i => $u) {
    $sl = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidA) . str_repeat(chr(0x60 + $i), 32), true);
    $rt = $mkRoot($aidA, $sl, str_repeat(chr(0x70 + $i), 32), $oSk, $oPk, $hPk($oPk), $cSk);
    $roots[] = $rt;
    $tkt = $postTicket($u, $rev1Sks[$i], $rev1Pks[$i], $aidA, $q);
    $bHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidA) . hex2bin($rev1Srvs[$i]["lock_pub"]));
    [$bc, ] = $req("POST", "$u/sync.php?lock", json_encode(["anchor_id" => $aidA, "bucket" => $bHex, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$rt["hex"]], "manifest" => $mA1, "genesis_ticket" => $tkt, "known_head_receipt" => null]), ["Content-Type: application/json"]);
    if ($bc !== 200) exit(2);
  }
  $rev2Srvs = [$srvs[0], $srvs[1], $srvs[2], $srvs[3], $srvs[4]];
  $pADig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidA) . pack("P", 1) . pack("P", 2) . "\x03\x05" . $encSrv($rev2Srvs[0]) . $encSrv($rev2Srvs[1]) . $encSrv($rev2Srvs[2]) . $encSrv($rev2Srvs[3]) . $encSrv($rev2Srvs[4]) . pack("v", 0) . pack("v", $q) . pack("P", $now - 5) . "\x00", true);
  $propA = ["anchor_id" => $aidA, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 3, "new_servers" => $rev2Srvs, "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 5, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pADig, $cSk)), "cosigner_cosigs" => []];
  $snapsA = [];
  foreach ($rev1Urls as $u) {
    [$fc, $fv] = $req("POST", "$u/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propA, "current_manifest" => $mA1]), ["Content-Type: application/json"]);
    if ($fc !== 200) exit(3);
    $snapsA[] = $fv["snapshot_export"];
  }
  $h1Snaps = [$snapsA[0], $snapsA[1], $snapsA[2]];
  $acksH1 = []; $h1 = "";
  foreach ([$urls[0], $urls[1], $urls[2], $urls[3], $urls[4]] as $u) {
    [$ic, $iv] = $req("POST", "$u/sync.php?lock_import", json_encode(["anchor_id" => $aidA, "active_manifest" => $mA1, "proposal" => $propA, "snapshots" => $h1Snaps, "quorum_certificates" => []]), ["Content-Type: application/json"]);
    if ($ic !== 200) exit(4);
    $acksH1[] = $iv["import_ack"]; $h1 = $iv["import_ack"]["imported_state_hash"];
  }
  // K4-1: stateless ?lock_import leaves s4 completely untouched (lock_freeze GET returns 404 before Finalize)
  [$stBefore4, ] = $req("GET", "{$urls[3]}/sync.php?lock_freeze&anchor_id={$aidA}");
  // K3-1..2 on s1: sign_commit(H1) idempotent retry, conflicting H2 (409 commit_state_hash_conflict), lock_freeze exposes H1
  [$cSc1, ] = $req("POST", "{$urls[0]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidA, "proposal" => $propA, "imported_state_hash" => $h1, "import_acks" => $acksH1]), ["Content-Type: application/json"]);
  [$cScRetry, $vScRetry] = $req("POST", "{$urls[0]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidA, "proposal" => $propA, "imported_state_hash" => $h1, "import_acks" => $acksH1]), ["Content-Type: application/json"]);
  $acksH2 = []; $h2 = "";
  foreach ([$urls[0], $urls[1], $urls[2], $urls[3], $urls[4]] as $u) {
    [, $ivH2] = $req("POST", "$u/sync.php?lock_import", json_encode(["anchor_id" => $aidA, "active_manifest" => $mA1, "proposal" => $propA, "snapshots" => [$snapsA[0], $snapsA[1], $snapsA[3]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
    $acksH2[] = $ivH2["import_ack"];
    $h2 = $ivH2["import_ack"]["imported_state_hash"];
  }
  [$cScConf, $vScConf] = $req("POST", "{$urls[0]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidA, "proposal" => $propA, "imported_state_hash" => $h2, "import_acks" => $acksH2]), ["Content-Type: application/json"]);
  [, $fzSt1] = $req("GET", "{$urls[0]}/sync.php?lock_freeze&anchor_id={$aidA}");

  [, $c2] = $req("POST", "{$urls[1]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidA, "proposal" => $propA, "imported_state_hash" => $h1, "import_acks" => $acksH1]), ["Content-Type: application/json"]);
  [, $c3] = $req("POST", "{$urls[2]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidA, "proposal" => $propA, "imported_state_hash" => $h1, "import_acks" => $acksH1]), ["Content-Type: application/json"]);
  $mA2 = ["revision" => 2, "threshold" => 3, "servers" => $rev2Srvs, "successors" => [], "authority" => $mA1["authority"], "migration_chain" => [["anchor_id" => $aidA, "genesis_manifest" => $mA1, "proposal" => $propA, "imported_state_hash" => $h1, "import_acks" => $acksH1, "commit_sigs" => [$vScRetry["committee_signature"], $c2["committee_signature"], $c3["committee_signature"]]]], "issued_at_ms" => $propA["proposed_at"] * 1000, "retain_until_quarter" => $q];
  // K4-3: mismatched snapshots rejected 409 without mutating s4
  [$cFinMismatch, ] = $req("POST", "{$urls[3]}/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidA, "new_manifest" => $mA2, "import_snapshots" => [$snapsA[0], $snapsA[1], $snapsA[3]], "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  [$stAfterMismatch4, ] = $req("GET", "{$urls[3]}/sync.php?lock_freeze&anchor_id={$aidA}");

  // T-K4-5: flood target s4 with 6 distinct valid ?lock_import payloads -> Finalize(H1) STILL succeeds
  $floodSubs = [[0,1,3],[0,1,4],[0,2,3],[0,2,4],[1,2,3],[1,3,4]];
  $floodHashes = [];
  foreach ($floodSubs as [$a, $b, $c]) {
    [$fc, $fv] = $req("POST", "{$urls[3]}/sync.php?lock_import", json_encode(["anchor_id" => $aidA, "active_manifest" => $mA1, "proposal" => $propA, "snapshots" => [$snapsA[$a], $snapsA[$b], $snapsA[$c]], "quorum_certificates" => []]), ["Content-Type: application/json"]);
    if ($fc !== 200) exit(5);
    $fh = $fv["import_ack"]["imported_state_hash"];
    if ($fh === $h1) exit(6);
    $floodHashes[$fh] = true;
  }
  [$cFinFloodOk, $vFinFloodOk] = $req("POST", "{$urls[3]}/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidA, "new_manifest" => $mA2, "import_snapshots" => $h1Snaps, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  $s4Bkt = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidA) . hex2bin($srvs[3]["lock_pub"]));
  $b4Json = json_decode((string)@file_get_contents("$tmpDir/p1_doc4/humoco_sync_data/.locks_meta/buckets/{$s4Bkt}.json"), true) ?? [];

  // Part B: K3-3 veto blocked after SignCommit + T-H4-1 cold-empty migrated cosigner-anchored bucket on s6 ([s1]->[s1,s6])
  $aidB = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x01\x01" . $encSrv($srvs[0]) . pack("v", 1) . $encSrv($srvs[5]) . hex2bin($cHex) . "\x01" . hex2bin($gHex) . pack("P", ($now - 60) * 1000) . pack("v", $q), true));
  $mB1 = ["revision" => 1, "threshold" => 1, "servers" => [$srvs[0]], "successors" => [$srvs[5]], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => [$gHex]], "migration_chain" => [], "issued_at_ms" => ($now - 60) * 1000, "retain_until_quarter" => $q];
  $hbDig = hash("sha256", "HUMOCO_CREATOR_HB_V1" . hex2bin($aidB) . pack("P", $now - 20), true);
  [$cHb, ] = $req("POST", "{$urls[0]}/sync.php?lock_freeze", json_encode(["action" => "heartbeat", "heartbeat" => ["anchor_id" => $aidB, "timestamp_secs" => $now - 20, "sig" => bin2hex(sodium_crypto_sign_detached($hbDig, $cSk))], "current_manifest" => $mB1]), ["Content-Type: application/json"]);
  if ($cHb !== 200) exit(7);
  $pBDig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidB) . pack("P", 1) . pack("P", 2) . "\x02\x02" . $encSrv($srvs[0]) . $encSrv($srvs[5]) . pack("v", 0) . pack("v", $q) . pack("P", $now - 5) . "\x00", true);
  $propB = ["anchor_id" => $aidB, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$srvs[0], $srvs[5]], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 5, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pBDig, $cSk)), "cosigner_cosigs" => [["cosigner_index" => 0, "sig" => bin2hex(sodium_crypto_sign_detached($pBDig, $gSk))]]];
  [, $fb1] = $req("POST", "{$urls[0]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propB, "current_manifest" => $mB1]), ["Content-Type: application/json"]);
  $snapsB = [$fb1["snapshot_export"]];
  $acksB = []; $ishB = "";
  foreach ([$urls[0], $urls[5]] as $u) {
    [, $ivB] = $req("POST", "$u/sync.php?lock_import", json_encode(["anchor_id" => $aidB, "active_manifest" => $mB1, "proposal" => $propB, "snapshots" => $snapsB, "quorum_certificates" => []]), ["Content-Type: application/json"]);
    $acksB[] = $ivB["import_ack"]; $ishB = $ivB["import_ack"]["imported_state_hash"];
  }
  [, $cb1] = $req("POST", "{$urls[0]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidB, "proposal" => $propB, "imported_state_hash" => $ishB, "import_acks" => $acksB]), ["Content-Type: application/json"]);
  // K3-3: after SignCommit, cosigner cannot veto (committed_state_hash guard fires before timelock check)
  $vDig = hash("sha256", "HUMOCO_MIGRATION_VETO_V1" . hex2bin($aidB) . pack("P", 1) . $pBDig . $gPk32 . pack("P", $now), true);
  [$cVetoBlocked, $vVetoBlocked] = $req("POST", "{$urls[0]}/sync.php?lock_freeze", json_encode(["action" => "veto", "veto" => ["anchor_id" => $aidB, "from_rev" => 1, "proposal_hash" => bin2hex($pBDig), "vetoer_pub" => $gHex, "vetoed_at" => $now, "sig" => bin2hex(sodium_crypto_sign_detached($vDig, $gSk))]]), ["Content-Type: application/json"]);
  $mB2 = ["revision" => 2, "threshold" => 2, "servers" => [$srvs[0], $srvs[5]], "successors" => [], "authority" => $mB1["authority"], "migration_chain" => [["anchor_id" => $aidB, "genesis_manifest" => $mB1, "proposal" => $propB, "imported_state_hash" => $ishB, "import_acks" => $acksB, "commit_sigs" => [$cb1["committee_signature"]]]], "issued_at_ms" => $propB["proposed_at"] * 1000, "retain_until_quarter" => $q];
  [$cFinCold, ] = $req("POST", "{$urls[5]}/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidB, "new_manifest" => $mB2, "import_snapshots" => $snapsB, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  if ($cFinCold !== 200) exit(8);
  $r0Sl = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidB) . str_repeat("\x91", 32), true);
  $r0 = $mkRoot($aidB, $r0Sl, str_repeat("\x92", 32), $oSk, $oPk, $hPk($rPk), $cSk);
  $r1Sl = hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidB) . str_repeat("\x93", 32), true);
  $r1 = $mkChild($aidB, $r1Sl, $r0Sl, str_repeat("\x94", 32), $rSk, $rPk, $hPk($oPk));
  $bktCold = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidB) . hex2bin($srvs[5]["lock_pub"]));
  $tktCold = $postTicket($urls[5], $sk6, $pk6, $aidB, $q, bin2hex($r0Sl));
  [$cColdAdmit, ] = $req("POST", "{$urls[5]}/sync.php?lock", json_encode(["anchor_id" => $aidB, "bucket" => $bktCold, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$r0["hex"]], "manifest" => $mB2, "genesis_ticket" => $tktCold, "known_head_receipt" => null]), ["Content-Type: application/json"]);
  [$cColdNext, ] = $req("POST", "{$urls[5]}/sync.php?lock", json_encode(["anchor_id" => $aidB, "bucket" => $bktCold, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$r1["hex"]], "known_head_receipt" => null]), ["Content-Type: application/json"]);

  echo json_encode([
    "k3" => [$cSc1, $cScRetry, $cScConf, $vScConf["error"] ?? "", ($vScConf["committed_state_hash"] ?? "") === $h1, ($fzSt1["committed_state_hash"] ?? "") === $h1, $cVetoBlocked, str_contains((string)($vVetoBlocked["error"] ?? ""), "commit already signed")],
    "k4" => [$stBefore4, $cFinMismatch, $stAfterMismatch4, count($floodHashes), $cFinFloodOk, $vFinFloodOk["bucket_freeze_state"] ?? "", count($b4Json["slots"] ?? []), isset($b4Json["slots"][bin2hex($roots[0]["slot"])]), !isset($b4Json["slots"][bin2hex($roots[3]["slot"])])],
    "h4_1" => [$cColdAdmit, $cColdNext],
  ]);
' "$P1_PORT1" "$P1_S1_SK" "$P1_S1_PK" "$P1_PORT2" "$P1_S2_SK" "$P1_S2_PK" "$P1_PORT3" "$P1_S3_SK" "$P1_S3_PK" "$P1_PORT4" "$P1_S4_SK" "$P1_S4_PK" "$P1_PORT5" "$P1_S5_SK" "$P1_S5_PK" "$P1_PORT6" "$P1_S6_SK" "$P1_S6_PK" "$TMP_DIR")"
for p1_pid in "$P1_PID1" "$P1_PID2" "$P1_PID3" "$P1_PID4" "$P1_PID5" "$P1_PID6"; do
  if kill -0 "$p1_pid" 2>/dev/null; then
    kill "$p1_pid"
  fi
done
assert_contains "$P1_OUT" '"k3":[200,200,409,"commit_state_hash_conflict",true,true,409,true]' "K3-1..3 PHP: SignCommit locks H1, conflicts with 409, blocks Veto"
assert_contains "$P1_OUT" '"k4":[404,409,404,6,200,"active",3,true,true]' "T-K4-1..3 + T-K4-5 PHP: stateless ?lock_import + 6-import flood before Finalize(H1) succeeds"
assert_contains "$P1_OUT" '"h4_1":[200,200]' "T-H4-1 PHP: cold-empty migrated Rev-2 bucket admits ticket & persists ticket_admitted"

echo "--- Test Review Parity & 3-Way Rival: Rust<->PHP conflict-union hash, Stage 2b inherited DualQcLocked & 3-way distinct-slot scan ---"
read -r RV_S1_SK RV_S1_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r RV_S2_SK RV_S2_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r RV_S3_SK RV_S3_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r RV_S4_SK RV_S4_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r RV_S5_SK RV_S5_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r RV_S6_SK RV_S6_PK <<< "$("$SERVER_BIN" sign-test keygen)"
read -r RV_RS_SK RV_RS_PK <<< "$("$SERVER_BIN" sign-test keygen)"

RV_PORT1="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc1" "$RV_S1_PK" 50000 8 "$RV_PORT1" "$TMP_DIR/rv_php1.log" 0; RV_PID1="$PHP_PID"; PHP_PID=""
RV_PORT2="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc2" "$RV_S2_PK" 50000 8 "$RV_PORT2" "$TMP_DIR/rv_php2.log" 0; RV_PID2="$PHP_PID"; PHP_PID=""
curl -sf "http://127.0.0.1:${RV_PORT2}/sync.php?lock_selftest" >/dev/null
mkdir -p "$TMP_DIR/rv_doc2b/humoco_sync_data"
cp "$TMP_DIR/rv_doc2/humoco_sync_data/.lock_key.php" "$TMP_DIR/rv_doc2b/humoco_sync_data/.lock_key.php"
RV_PORT2B="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc2b" "$RV_S2_PK" 50000 8 "$RV_PORT2B" "$TMP_DIR/rv_php2b.log" 0; RV_PID2B="$PHP_PID"; PHP_PID=""
RV_PORT3="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc3" "$RV_S3_PK" 50000 8 "$RV_PORT3" "$TMP_DIR/rv_php3.log" 0; RV_PID3="$PHP_PID"; PHP_PID=""
curl -sf "http://127.0.0.1:${RV_PORT3}/sync.php?lock_selftest" >/dev/null
mkdir -p "$TMP_DIR/rv_doc3b/humoco_sync_data"
cp "$TMP_DIR/rv_doc3/humoco_sync_data/.lock_key.php" "$TMP_DIR/rv_doc3b/humoco_sync_data/.lock_key.php"
RV_PORT3B="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc3b" "$RV_S3_PK" 50000 8 "$RV_PORT3B" "$TMP_DIR/rv_php3b.log" 0; RV_PID3B="$PHP_PID"; PHP_PID=""
RV_PORT4="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc4" "$RV_S4_PK" 50000 8 "$RV_PORT4" "$TMP_DIR/rv_php4.log" 0; RV_PID4="$PHP_PID"; PHP_PID=""
RV_PORT5="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc5" "$RV_S5_PK" 50000 8 "$RV_PORT5" "$TMP_DIR/rv_php5.log" 0; RV_PID5="$PHP_PID"; PHP_PID=""
RV_PORT6="$(pick_free_port)"; start_php_server "$TMP_DIR/rv_doc6" "$RV_S6_PK" 50000 8 "$RV_PORT6" "$TMP_DIR/rv_php6.log" 0; RV_PID6="$PHP_PID"; PHP_PID=""

RV_RUST_PORT="$(pick_free_port)"
mkdir -p "$TMP_DIR/rv_rust"
cat > "$TMP_DIR/rv_rust/config.toml" <<EOF
[server]
bind = "127.0.0.1:${RV_RUST_PORT}"
public_base_url = "http://127.0.0.1:${RV_RUST_PORT}"
data_dir = "humoco_sync_data"
db_path = "${TMP_DIR}/rv_rust/db.redb"
admin_pubkey = "${RV_RS_PK}"
trusted_proxy_hops = 0
[security]
ip_requests_per_minute = 5000
pubkey_requests_per_minute = 5000
[lock]
enabled = true
proposal_timelock_secs = 0
EOF
"$SERVER_BIN" serve --config "$TMP_DIR/rv_rust/config.toml" > "$TMP_DIR/rv_rust.log" 2>&1 &
RV_PID_RUST="$!"
rv_rust_up=0
for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${RV_RUST_PORT}/sync.php?lock_selftest" >/dev/null 2>&1; then
    rv_rust_up=1
    break
  fi
  sleep 0.1
done
[[ "$rv_rust_up" -eq 1 ]] || { if [[ -f "$TMP_DIR/rv_rust.log" ]]; then cat "$TMP_DIR/rv_rust.log" >&2; fi; fail "Rust parity server failed to start"; }

RV_OUT="$(php -r '
  error_reporting(E_ALL);
  [, $p1, $sk1, $pk1, $p2, $sk2, $pk2, $p2b, $p3, $sk3, $pk3, $p3b, $p4, $sk4, $pk4, $p5, $sk5, $pk5, $p6, $sk6, $pk6, $pRust, $skRust, $pkRust, $tmpDir] = $argv;
  $u = [
    "s1" => "http://127.0.0.1:$p1",
    "s2" => "http://127.0.0.1:$p2",
    "s2b" => "http://127.0.0.1:$p2b",
    "s3" => "http://127.0.0.1:$p3",
    "s3b" => "http://127.0.0.1:$p3b",
    "s4" => "http://127.0.0.1:$p4",
    "s5" => "http://127.0.0.1:$p5",
    "s6" => "http://127.0.0.1:$p6",
    "rust" => "http://127.0.0.1:$pRust",
  ];
  $req = static function (string $m, string $url, string $b = "", array $h = []): array {
    $c = curl_init($url);
    curl_setopt_array($c, [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => $h, CURLOPT_POSTFIELDS => $b]);
    $out = curl_exec($c); $code = curl_getinfo($c, CURLINFO_HTTP_CODE); curl_close($c);
    return [$code, json_decode((string)$out, true)];
  };
  $kp = static function (string $s): array { $k = sodium_crypto_sign_seed_keypair(hash("sha256", $s, true)); return [sodium_crypto_sign_secretkey($k), sodium_crypto_sign_publickey($k), bin2hex(sodium_crypto_sign_publickey($k))]; };
  $mkSrv = static function (string $url, string $ask, string $apk) use ($req): array {
    [, $st] = $req("GET", "$url/sync.php?lock_selftest"); $lp = $st["lock_pub"]; $wu = "$url/sync.php"; $ru = "$url/humoco_sync_data"; $ia = 1794916800;
    return ["write_url" => $wu, "read_url" => $ru, "admin_pub" => $apk, "lock_pub" => $lp, "locator_issued_at" => $ia, "locator_sig" => bin2hex(sodium_crypto_sign_detached("HUMOCO-LOCK-DELEGATE-V1\n{$apk}\n{$lp}\n{$wu}\n{$ru}\n{$ia}", hex2bin($ask) . hex2bin($apk))), "nominated_by" => "creator"];
  };
  $encSrv = static fn(array $s): string => hex2bin($s["admin_pub"]) . hex2bin($s["lock_pub"]) . "\x00";
  $mkEntry = static function (string $aidHex, string $slot32, string $par32, int $ob, int $d, string $c32, $sendSk, $sendPk, string $recvH32, $cMigSk = null, ?string $chgH32 = null): array {
    $a32 = hex2bin($aidHex);
    $chgPart = $chgH32 !== null ? ("\x01" . $chgH32) : ("\x00" . str_repeat("\0", 32));
    $cd = hash("sha256", "HUMOCO_CAUSAL_OUTPUT_V1" . $a32 . $slot32 . $par32 . chr($ob) . pack("V", $d) . $c32 . $sendPk . $recvH32 . $chgPart, true);
    $cSig = sodium_crypto_sign_detached($cd, $sendSk);
    $rmf = $cMigSk !== null ? "\x01" . sodium_crypto_sign_detached(hash("sha256", "HUMOCO_ROOT_MIG_AUTH_V1" . $a32 . $slot32 . $sendPk, true), $cMigSk) : "\x00" . str_repeat("\0", 64);
    $wire = "HMLK\x01" . $slot32 . $par32 . chr($ob) . pack("V", $d) . $c32 . $sendPk . $recvH32 . $chgPart . $cSig . $rmf . str_repeat("\x30", 361) . pack("P", 0);
    return ["hex" => bin2hex($wire), "slot" => $slot32, "childLock" => $c32];
  };
  $postLock = static function (string $url, string $ask, string $apk, string $aidHex, int $q, array $m, array $entries, array $qcs = []) use ($req): array {
    [, $st] = $req("GET", "$url/sync.php?lock_selftest"); $bkt = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidHex) . hex2bin($st["lock_pub"]));
    $tb = json_encode(["anchor_id" => $aidHex, "retain_until_quarter" => $q, "bound_root_slot" => bin2hex(substr(hex2bin($entries[0]), 5, 32)), "pow_timestamp" => null, "pow_nonce" => null]);
    $ts = time(); $n = bin2hex(random_bytes(16));
    $tsig = bin2hex(sodium_crypto_sign_detached("HUMOCO-DROP-REQ-V1\nPOST\nlock_ticket\n{$ts}\n{$n}\n" . hash("sha256", $tb), hex2bin($ask) . hex2bin($apk)));
    [, $tkt] = $req("POST", "$url/sync.php?lock_ticket", $tb, ["Content-Type: application/json", "X-Drop-Pubkey: $apk", "X-Drop-Timestamp: $ts", "X-Drop-Nonce: $n", "X-Drop-Signature: $tsig"]);
    return $req("POST", "$url/sync.php?lock", json_encode(["anchor_id" => $aidHex, "bucket" => $bkt, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => $entries, "manifest" => $m, "genesis_ticket" => $tkt["ticket"], "known_head_receipt" => null, "quorum_certificates" => $qcs]), ["Content-Type: application/json"]);
  };

  $s1 = $mkSrv($u["s1"], $sk1, $pk1); $s2 = $mkSrv($u["s2"], $sk2, $pk2);
  $s3 = $mkSrv($u["s3"], $sk3, $pk3); $s4 = $mkSrv($u["s4"], $sk4, $pk4);
  $s5 = $mkSrv($u["s5"], $sk5, $pk5); $s6 = $mkSrv($u["s6"], $sk6, $pk6);
  $sR = $mkSrv($u["rust"], $skRust, $pkRust);
  $q = (int)gmdate("Y") * 4 + intdiv((int)gmdate("n") - 1, 3) + 8; $now = time();
  $hPk = static fn(string $pk) => hash("sha3-256", $pk, true);
  [$cSk, , $cHex] = $kp("RV_C"); [$k0, $p0] = $kp("RV_R0"); [$k1, $p1sk] = $kp("RV_R1");
  [, $p2a] = $kp("RV_R2A"); [, $p2b] = $kp("RV_R2B"); [, $p2c] = $kp("RV_R2C");

  // Part A: Rust<->PHP conflict-union imported_state_hash + Stage 2b inherited DualQcLocked + singleton non-forging
  $aidP = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 2) . $encSrv($s4) . $encSrv($sR) . hex2bin($cHex) . "\x00" . pack("P", ($now - 30) * 1000) . pack("v", $q), true));
  $mP1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s4, $sR], "authority" => ["creator_mig_pub" => $cHex, "cosigner_mig_pubs" => []], "migration_chain" => [], "issued_at_ms" => ($now - 30) * 1000, "retain_until_quarter" => $q];
  $slP = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aidP) . str_repeat(chr($t), 32), true);
  $rP = $mkEntry($aidP, $slP(1), str_repeat("\0", 32), 0, 0, str_repeat("\x10", 32), $k0, $p0, $hPk($p1sk), $cSk, $hPk($p1sk));
  $x1 = $mkEntry($aidP, $slP(2), $slP(1), 0, 1, str_repeat("\xa1", 32), $k1, $p1sk, $hPk($p2a));
  $y1 = $mkEntry($aidP, $slP(3), $slP(1), 0, 1, str_repeat("\xb1", 32), $k1, $p1sk, $hPk($p2b));
  $z1 = $mkEntry($aidP, $slP(4), $slP(1), 1, 1, str_repeat("\xc1", 32), $k1, $p1sk, $hPk($p2c));
  [, $rx1] = $postLock($u["s1"], $sk1, $pk1, $aidP, $q, $mP1, [$rP["hex"], $x1["hex"]]);
  [, $rx3] = $postLock($u["s3"], $sk3, $pk3, $aidP, $q, $mP1, [$rP["hex"], $x1["hex"]]);
  [, $ry2] = $postLock($u["s2"], $sk2, $pk2, $aidP, $q, $mP1, [$rP["hex"], $y1["hex"], $z1["hex"]]);
  [, $ry3b] = $postLock($u["s3b"], $sk3, $pk3, $aidP, $q, $mP1, [$rP["hex"], $y1["hex"]]);
  $qcX1 = ["slot" => bin2hex($x1["slot"]), "child_lock" => str_repeat("a1", 32), "receipts" => [$rx1["receipts"][1], $rx3["receipts"][1]]];
  $qcY1 = ["slot" => bin2hex($y1["slot"]), "child_lock" => str_repeat("b1", 32), "receipts" => [$ry2["receipts"][1], $ry3b["receipts"][1]]];

  $pP12Dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidP) . pack("P", 1) . pack("P", 2) . "\x02\x02" . $encSrv($s4) . $encSrv($sR) . pack("v", 1) . $encSrv($s5) . pack("v", $q) . pack("P", $now - 5) . "\x00", true);
  $propP12 = ["anchor_id" => $aidP, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s4, $sR], "new_successors" => [$s5], "retain_until_quarter" => $q, "proposed_at" => $now - 5, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pP12Dig, $cSk)), "cosigner_cosigs" => []];
  [, $fp1] = $req("POST", "{$u["s1"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propP12, "current_manifest" => $mP1]), ["Content-Type: application/json"]);
  [, $fp2] = $req("POST", "{$u["s2"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propP12, "current_manifest" => $mP1]), ["Content-Type: application/json"]);
  $snapsP12 = [$fp1["snapshot_export"], $fp2["snapshot_export"]];
  [$ciPhp12, $viPhp12] = $req("POST", "{$u["s4"]}/sync.php?lock_import", json_encode(["anchor_id" => $aidP, "active_manifest" => $mP1, "proposal" => $propP12, "snapshots" => $snapsP12, "quorum_certificates" => [$qcX1, $qcY1]]), ["Content-Type: application/json"]);
  [$ciRust12, $viRust12] = $req("POST", "{$u["rust"]}/sync.php?lock_import", json_encode(["anchor_id" => $aidP, "active_manifest" => $mP1, "proposal" => $propP12, "snapshots" => $snapsP12, "quorum_certificates" => [$qcX1, $qcY1]]), ["Content-Type: application/json"]);
  $ishPhp12 = $viPhp12["import_ack"]["imported_state_hash"] ?? "";
  $ishRust12 = $viRust12["import_ack"]["imported_state_hash"] ?? "";
  $acksP12 = [$viPhp12["import_ack"], $viRust12["import_ack"]];
  [, $cs1] = $req("POST", "{$u["s1"]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidP, "proposal" => $propP12, "imported_state_hash" => $ishPhp12, "import_acks" => $acksP12]), ["Content-Type: application/json"]);
  [, $cs2] = $req("POST", "{$u["s2"]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aidP, "proposal" => $propP12, "imported_state_hash" => $ishPhp12, "import_acks" => $acksP12]), ["Content-Type: application/json"]);
  $mP2 = ["revision" => 2, "threshold" => 2, "servers" => [$s4, $sR], "successors" => [$s5], "authority" => $mP1["authority"], "migration_chain" => [["anchor_id" => $aidP, "genesis_manifest" => $mP1, "proposal" => $propP12, "imported_state_hash" => $ishPhp12, "import_acks" => $acksP12, "commit_sigs" => [$cs1["committee_signature"], $cs2["committee_signature"]]]], "issued_at_ms" => $propP12["proposed_at"] * 1000, "retain_until_quarter" => $q];
  $req("POST", "{$u["s4"]}/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidP, "new_manifest" => $mP2, "import_snapshots" => $snapsP12, "import_quorum_certificates" => [$qcX1, $qcY1]]), ["Content-Type: application/json"]);
  $req("POST", "{$u["rust"]}/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aidP, "new_manifest" => $mP2, "import_snapshots" => $snapsP12, "import_quorum_certificates" => [$qcX1, $qcY1]]), ["Content-Type: application/json"]);
  $b4PHex = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aidP) . hex2bin($s4["lock_pub"]));
  $b4PJson = json_decode((string)@file_get_contents("$tmpDir/rv_doc4/humoco_sync_data/.locks_meta/buckets/{$b4PHex}.json"), true) ?? [];

  // Rev 2 -> Rev 3 import carrying inherited DualQcLocked branch (x1, y1) with ONLY [qcX1] (y1 omitted):
  // Stage 2b must NOT prune y1 into Single(x1); PHP & Rust imported_state_hash must stay identical!
  $pP23Dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aidP) . pack("P", 2) . pack("P", 3) . "\x02\x02" . $encSrv($s5) . $encSrv($sR) . pack("v", 0) . pack("v", $q) . pack("P", $now - 2) . "\x00", true);
  $propP23 = ["anchor_id" => $aidP, "from_rev" => 2, "to_rev" => 3, "new_threshold" => 2, "new_servers" => [$s5, $sR], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 2, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($pP23Dig, $cSk)), "cosigner_cosigs" => []];
  [, $fp4] = $req("POST", "{$u["s4"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propP23, "current_manifest" => $mP2]), ["Content-Type: application/json"]);
  [, $fpR] = $req("POST", "{$u["rust"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $propP23, "current_manifest" => $mP2]), ["Content-Type: application/json"]);
  $snapsP23 = [$fp4["snapshot_export"], $fpR["snapshot_export"]];
  [$ciPhp23, $viPhp23] = $req("POST", "{$u["s5"]}/sync.php?lock_import", json_encode(["anchor_id" => $aidP, "active_manifest" => $mP2, "proposal" => $propP23, "snapshots" => $snapsP23, "quorum_certificates" => [$qcX1]]), ["Content-Type: application/json"]);
  [$ciRust23, $viRust23] = $req("POST", "{$u["rust"]}/sync.php?lock_import", json_encode(["anchor_id" => $aidP, "active_manifest" => $mP2, "proposal" => $propP23, "snapshots" => $snapsP23, "quorum_certificates" => [$qcX1]]), ["Content-Type: application/json"]);

  // Part B: PHP 3-way distinct-slot rival scan (N=3, threshold=2 via cloned s2b/s3b; ca < cb < cc on branch 0)
  $aid3 = bin2hex(hash("sha256", "HUMOCO_ANCHOR_MANIFEST_V1\x00" . pack("P", 1) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s3) . pack("v", 1) . $encSrv($s6) . hex2bin($cHex) . "\x00" . pack("P", ($now - 25) * 1000) . pack("v", $q), true));
  $m3_1 = ["revision" => 1, "threshold" => 2, "servers" => [$s1, $s2, $s3], "successors" => [$s6], "authority" => $mP1["authority"], "migration_chain" => [], "issued_at_ms" => ($now - 25) * 1000, "retain_until_quarter" => $q];
  $sl3 = static fn(int $t) => hash("sha256", "HUMOCO_SYNC_SLOT_V1" . hex2bin($aid3) . str_repeat(chr($t), 32), true);
  $r3 = $mkEntry($aid3, $sl3(1), str_repeat("\0", 32), 0, 0, str_repeat("\x11", 32), $k0, $p0, $hPk($p1sk), $cSk);
  $cands = [];
  for ($i = 0; $i < 3; $i++) {
    $cands[] = $mkEntry($aid3, $sl3(2 + $i), $sl3(1), 0, 1, str_repeat(chr(0xd0 + $i), 32), $k1, $p1sk, $hPk($p2a));
  }
  usort($cands, static fn($a, $b) => strcmp($a["slot"], $b["slot"]));
  [$ca, $cb, $cc] = $cands;
  $postLock($u["s1"], $sk1, $pk1, $aid3, $q, $m3_1, [$r3["hex"], $ca["hex"]]);
  [, $rb2] = $postLock($u["s2"], $sk2, $pk2, $aid3, $q, $m3_1, [$r3["hex"], $cb["hex"]]);
  [, $rb3] = $postLock($u["s3b"], $sk3, $pk3, $aid3, $q, $m3_1, [$r3["hex"], $cb["hex"]]);
  [, $rc2] = $postLock($u["s2b"], $sk2, $pk2, $aid3, $q, $m3_1, [$r3["hex"], $cc["hex"]]);
  [, $rc3] = $postLock($u["s3"], $sk3, $pk3, $aid3, $q, $m3_1, [$r3["hex"], $cc["hex"]]);
  $qcB = ["slot" => bin2hex($cb["slot"]), "child_lock" => bin2hex($cb["childLock"]), "receipts" => [$rb2["receipts"][1], $rb3["receipts"][1]]];
  $qcC = ["slot" => bin2hex($cc["slot"]), "child_lock" => bin2hex($cc["childLock"]), "receipts" => [$rc2["receipts"][1], $rc3["receipts"][1]]];
  $p3Dig = hash("sha256", "HUMOCO_MIGRATION_PROP_V1" . hex2bin($aid3) . pack("P", 1) . pack("P", 2) . "\x02\x03" . $encSrv($s1) . $encSrv($s2) . $encSrv($s6) . pack("v", 0) . pack("v", $q) . pack("P", $now - 3) . "\x00", true);
  $prop3 = ["anchor_id" => $aid3, "from_rev" => 1, "to_rev" => 2, "new_threshold" => 2, "new_servers" => [$s1, $s2, $s6], "new_successors" => [], "retain_until_quarter" => $q, "proposed_at" => $now - 3, "initiator" => ["kind" => "creator"], "proposer_sig" => bin2hex(sodium_crypto_sign_detached($p3Dig, $cSk)), "cosigner_cosigs" => []];
  [, $f3a] = $req("POST", "{$u["s1"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop3, "current_manifest" => $m3_1]), ["Content-Type: application/json"]);
  [, $f3b] = $req("POST", "{$u["s2"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop3, "current_manifest" => $m3_1]), ["Content-Type: application/json"]);
  [, $f3c] = $req("POST", "{$u["s3"]}/sync.php?lock_freeze", json_encode(["action" => "propose", "proposal" => $prop3, "current_manifest" => $m3_1]), ["Content-Type: application/json"]);
  $snaps3 = [$f3a["snapshot_export"], $f3b["snapshot_export"], $f3c["snapshot_export"]];
  [, $iv3_1] = $req("POST", "{$u["s1"]}/sync.php?lock_import", json_encode(["anchor_id" => $aid3, "active_manifest" => $m3_1, "proposal" => $prop3, "snapshots" => $snaps3, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $iv3_2] = $req("POST", "{$u["s2"]}/sync.php?lock_import", json_encode(["anchor_id" => $aid3, "active_manifest" => $m3_1, "proposal" => $prop3, "snapshots" => $snaps3, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  [, $iv3] = $req("POST", "{$u["s6"]}/sync.php?lock_import", json_encode(["anchor_id" => $aid3, "active_manifest" => $m3_1, "proposal" => $prop3, "snapshots" => $snaps3, "quorum_certificates" => []]), ["Content-Type: application/json"]);
  $ish3 = $iv3["import_ack"]["imported_state_hash"];
  $acks3 = [$iv3_1["import_ack"], $iv3_2["import_ack"], $iv3["import_ack"]];
  [, $cs3_1] = $req("POST", "{$u["s1"]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid3, "proposal" => $prop3, "imported_state_hash" => $ish3, "import_acks" => $acks3]), ["Content-Type: application/json"]);
  [, $cs3_2] = $req("POST", "{$u["s2"]}/sync.php?lock_commit", json_encode(["action" => "sign_commit", "anchor_id" => $aid3, "proposal" => $prop3, "imported_state_hash" => $ish3, "import_acks" => $acks3]), ["Content-Type: application/json"]);
  $m3_2 = ["revision" => 2, "threshold" => 2, "servers" => [$s1, $s2, $s6], "successors" => [], "authority" => $mP1["authority"], "migration_chain" => [["anchor_id" => $aid3, "genesis_manifest" => $m3_1, "proposal" => $prop3, "imported_state_hash" => $ish3, "import_acks" => $acks3, "commit_sigs" => [$cs3_1["committee_signature"], $cs3_2["committee_signature"]]]], "issued_at_ms" => $prop3["proposed_at"] * 1000, "retain_until_quarter" => $q];
  $req("POST", "{$u["s6"]}/sync.php?lock_commit", json_encode(["action" => "finalize", "anchor_id" => $aid3, "new_manifest" => $m3_2, "import_snapshots" => $snaps3, "import_quorum_certificates" => []]), ["Content-Type: application/json"]);
  $bkt6 = hash("sha256", "HUMOCO_SYNC_BUCKET_V1" . hex2bin($aid3) . hex2bin($s6["lock_pub"]));
  [$cTie, $vTie] = $req("POST", "{$u["s6"]}/sync.php?lock", json_encode(["anchor_id" => $aid3, "bucket" => $bkt6, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$cc["hex"]], "quorum_certificates" => [$qcB, $qcC]]), ["Content-Type: application/json"]);
  [$cAfter, $vAfter] = $req("POST", "{$u["s6"]}/sync.php?lock", json_encode(["anchor_id" => $aid3, "bucket" => $bkt6, "recipient_nonce" => bin2hex(random_bytes(32)), "entries" => [$cc["hex"]], "quorum_certificates" => [$qcC]]), ["Content-Type: application/json"]);

  echo json_encode([
    "parity12" => [$ciPhp12, $ciRust12, $ishPhp12 !== "" && $ishPhp12 === $ishRust12, isset($b4PJson["slots"][bin2hex($z1["slot"])]) && !isset($b4PJson["conflicts"][bin2hex($z1["slot"])]), ($b4PJson["conflicts"][bin2hex($x1["slot"])]["provenance"] ?? "") === "dual_qc_locked"],
    "parity23" => [$ciPhp23, $ciRust23, ($viPhp23["import_ack"]["imported_state_hash"] ?? "") !== "" && ($viPhp23["import_ack"]["imported_state_hash"] ?? "") === ($viRust23["import_ack"]["imported_state_hash"] ?? "")],
    "threeway" => [$cTie, $vTie["status"] ?? "", $vTie["conflict"]["receipt"]["kind"] ?? "", ($vTie["conflict"]["competing_entry"] ?? "") === $cb["hex"], $cAfter, $vAfter["status"] ?? ""],
  ]);
' "$RV_PORT1" "$RV_S1_SK" "$RV_S1_PK" "$RV_PORT2" "$RV_S2_SK" "$RV_S2_PK" "$RV_PORT2B" "$RV_PORT3" "$RV_S3_SK" "$RV_S3_PK" "$RV_PORT3B" "$RV_PORT4" "$RV_S4_SK" "$RV_S4_PK" "$RV_PORT5" "$RV_S5_SK" "$RV_S5_PK" "$RV_PORT6" "$RV_S6_SK" "$RV_S6_PK" "$RV_RUST_PORT" "$RV_RS_SK" "$RV_RS_PK" "$TMP_DIR")"
for rv_pid in "$RV_PID1" "$RV_PID2" "$RV_PID2B" "$RV_PID3" "$RV_PID3B" "$RV_PID4" "$RV_PID5" "$RV_PID6" "$RV_PID_RUST"; do
  if kill -0 "$rv_pid" 2>/dev/null; then
    kill "$rv_pid"
  fi
done
assert_contains "$RV_OUT" '"parity12":[200,200,true,true,true]' "Parity PHP<->Rust Rev1->Rev2: conflict-union imported_state_hash, singleton non-forging & DualQcLocked match"
assert_contains "$RV_OUT" '"parity23":[200,200,true]' "Parity PHP<->Rust Rev2->Rev3: inherited DualQcLocked branch exclusion matches"
assert_contains "$RV_OUT" '"threeway":[200,"conflict","conflict_seen",true,200,"conflict"]' "3-way PHP: un-QC'\''d rival ca does not mask cb QC tie against cc"

echo ""
echo "All PHP lock concurrency, rollback, quota & GC tests passed! (${PASS} assertions)"
