#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
PIDS=()

cleanup() {
  set +e
  for p in "${PIDS[@]:-}"; do
    if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null
      wait "$p" 2>/dev/null
    fi
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

ok() {
  echo "OK: $1"
}

pick_free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_http_ready() {
  local port="$1"
  local pid="$2"
  python3 - "$port" "$pid" <<'PY' || fail "PHP server PID $pid failed to become ready on port $port"
import os, socket, sys, time
port, pid = int(sys.argv[1]), int(sys.argv[2])
for _ in range(100):
    try:
        os.kill(pid, 0)
    except OSError:
        sys.exit(1)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
PY
}

# 1. Missing config.php must fail closed with HTTP 503 and create no data_dir
UNCFG_DIR="${TMP_DIR}/unconfigured"
mkdir -p "$UNCFG_DIR"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/lock_rotation.php" "$UNCFG_DIR/"
PORT1="$(pick_free_port)"
php -S "127.0.0.1:${PORT1}" -t "$UNCFG_DIR" "$UNCFG_DIR/sync.php" > "${TMP_DIR}/uncfg.log" 2>&1 &
PID1=$!
PIDS+=("$PID1")
wait_http_ready "$PORT1" "$PID1"
CODE1="$(curl -s -o "${TMP_DIR}/uncfg.body" -w '%{http_code}' "http://127.0.0.1:${PORT1}/sync.php?info")"
[[ "$CODE1" == "503" ]] || fail "Missing config.php expected HTTP 503, got $CODE1"
grep -q "config.example.php" "${TMP_DIR}/uncfg.body" || fail "503 body should mention config.example.php"
! grep -q "$TMP_DIR" "${TMP_DIR}/uncfg.body" || fail "503 body must not leak internal path"
[[ ! -d "${UNCFG_DIR}/d-0000000000000000" && ! -d "${UNCFG_DIR}/data" ]] || fail "Unconfigured server created data dir"
ok "Missing config.php fails closed with 503 without creating data_dir"

# 2. All-zero admin_pubkey placeholder must fail closed with HTTP 503
ZERO_DIR="${TMP_DIR}/zero_cfg"
mkdir -p "$ZERO_DIR"
cp "${ROOT_DIR}/php/sync.php" "${ROOT_DIR}/php/lock_handler.php" "${ROOT_DIR}/php/lock_rotation.php" "$ZERO_DIR/"
cp "${ROOT_DIR}/php/config.example.php" "$ZERO_DIR/config.php"
PORT2="$(pick_free_port)"
php -S "127.0.0.1:${PORT2}" -t "$ZERO_DIR" "$ZERO_DIR/sync.php" > "${TMP_DIR}/zero.log" 2>&1 &
PID2=$!
PIDS+=("$PID2")
wait_http_ready "$PORT2" "$PID2"
CODE2="$(curl -s -o "${TMP_DIR}/zero.body" -w '%{http_code}' "http://127.0.0.1:${PORT2}/sync.php?info")"
[[ "$CODE2" == "503" ]] || fail "All-zero admin_pubkey expected HTTP 503, got $CODE2"
! grep -q "$TMP_DIR" "${TMP_DIR}/zero.body" || fail "503 invalid-pubkey body must not leak internal path"
[[ ! -d "${ZERO_DIR}/d-0000000000000000" ]] || fail "All-zero placeholder config created data_dir"
ok "All-zero placeholder admin_pubkey fails closed with 503 without creating data_dir"

# 3. Release ZIP contains exact 8 files and preserves live config/state/lock_key on overwrite
ZIP_PATH="${TMP_DIR}/release.zip"
bash "${ROOT_DIR}/scripts/build-php-release.sh" "$ZIP_PATH" >/dev/null
EXPECTED_SORTED=$'.htaccess.example\nREADME.md\nconfig.example.php\nindex.html\nlock_handler.php\nlock_rotation.php\nrobots.txt\nsync.php'
ACTUAL_SORTED="$(unzip -Z1 "$ZIP_PATH" | LC_ALL=C sort)"
[[ "$ACTUAL_SORTED" == "$EXPECTED_SORTED" ]] || fail "Unexpected ZIP entries:\n$ACTUAL_SORTED"
ok "build-php-release.sh produces exact 8 overwrite-safe files"

LIVE_DIR="${TMP_DIR}/live"
mkdir -p "${LIVE_DIR}/d-live/.locks_meta"
printf 'custom-config-marker\n' > "${LIVE_DIR}/config.php"
printf 'custom-htaccess-marker\n' > "${LIVE_DIR}/.htaccess"
printf 'custom-members-marker\n' > "${LIVE_DIR}/members.card.php"
printf 'custom-lock-key-marker\n' > "${LIVE_DIR}/d-live/.lock_key.php"
printf 'old-sync-php\n' > "${LIVE_DIR}/sync.php"

HASH_CFG_BEFORE="$(sha256sum "${LIVE_DIR}/config.php" | awk '{print $1}')"
HASH_HT_BEFORE="$(sha256sum "${LIVE_DIR}/.htaccess" | awk '{print $1}')"
HASH_MEM_BEFORE="$(sha256sum "${LIVE_DIR}/members.card.php" | awk '{print $1}')"
HASH_KEY_BEFORE="$(sha256sum "${LIVE_DIR}/d-live/.lock_key.php" | awk '{print $1}')"

unzip -oq "$ZIP_PATH" -d "$LIVE_DIR"

[[ "$(sha256sum "${LIVE_DIR}/config.php" | awk '{print $1}')" == "$HASH_CFG_BEFORE" ]] || fail "config.php modified by update ZIP"
[[ "$(sha256sum "${LIVE_DIR}/.htaccess" | awk '{print $1}')" == "$HASH_HT_BEFORE" ]] || fail ".htaccess modified by update ZIP"
[[ "$(sha256sum "${LIVE_DIR}/members.card.php" | awk '{print $1}')" == "$HASH_MEM_BEFORE" ]] || fail "members.card.php modified by update ZIP"
[[ "$(sha256sum "${LIVE_DIR}/d-live/.lock_key.php" | awk '{print $1}')" == "$HASH_KEY_BEFORE" ]] || fail ".lock_key.php modified by update ZIP"
cmp -s "${LIVE_DIR}/sync.php" "${ROOT_DIR}/php/sync.php" || fail "sync.php was not updated from ZIP"
ok "Extracting update ZIP over live instance preserves config.php, .htaccess, members, and .lock_key.php bit-for-bit"
