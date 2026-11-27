#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PHP_DIR="${ROOT_DIR}/php"

VERSION="$(sed -n "s/^define('HUMOCO_SYNC_SERVER_VERSION', '\([^']*\)');/\1/p" "${PHP_DIR}/sync.php" | head -n 1)"
if [[ -z "$VERSION" ]]; then
  echo "Failed to detect HUMOCO_SYNC_SERVER_VERSION in php/sync.php" >&2
  exit 1
fi

OUT_ZIP="${1:-${ROOT_DIR}/dist/humoco-sync-php-${VERSION}.zip}"
mkdir -p "$(dirname "$OUT_ZIP")"
OUT_ZIP="$(cd "$(dirname "$OUT_ZIP")" && pwd)/$(basename "$OUT_ZIP")"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

# Canonical update-safe PHP file list (never includes config.php, .htaccess, state, members, or data_dir)
cp "${PHP_DIR}/sync.php" "${STAGE_DIR}/sync.php"
cp "${PHP_DIR}/lock_handler.php" "${STAGE_DIR}/lock_handler.php"
cp "${PHP_DIR}/lock_rotation.php" "${STAGE_DIR}/lock_rotation.php"
cp "${PHP_DIR}/config.example.php" "${STAGE_DIR}/config.example.php"
cp "${PHP_DIR}/.htaccess" "${STAGE_DIR}/.htaccess.example"
cp "${PHP_DIR}/README.md" "${STAGE_DIR}/README.md"
cp "${PHP_DIR}/robots.txt" "${STAGE_DIR}/robots.txt"
cp "${PHP_DIR}/index.html" "${STAGE_DIR}/index.html"

chmod 0644 "${STAGE_DIR}/"* "${STAGE_DIR}/.htaccess.example"
rm -f "$OUT_ZIP"

(
  cd "$STAGE_DIR"
  TZ=UTC zip -X -q "$OUT_ZIP" \
    sync.php \
    lock_handler.php \
    lock_rotation.php \
    config.example.php \
    .htaccess.example \
    README.md \
    robots.txt \
    index.html
)

# Guardrail: verify neither config.php nor .htaccess leaked into the archive
ENTRIES="$(unzip -Z1 "$OUT_ZIP")"
if echo "$ENTRIES" | grep -Eq '^(config\.php|\.htaccess)$'; then
  echo "ERROR: release ZIP must never contain config.php or .htaccess" >&2
  exit 1
fi

echo "Built overwrite-safe PHP sync archive: $OUT_ZIP"
