#!/usr/bin/env bash
# Restore an encrypted PackieAI backup and verify its integrity.
#
# Usage (test into a scratch directory first):
#   RESTORE_CONFIRM=yes BACKUP_PASSPHRASE='...' DATA_DIR=/tmp/restore-test \
#     bash deploy/restore.sh backups/packieai-backup-YYYYmmdd-HHMMSS.tar.gz.enc
#
# Live restore procedure:
#   1. Stop the app: docker compose -f deploy/docker-compose.prod.yml stop scam-bot
#      (or: sudo systemctl stop scambot)
#   2. Make a safety copy of the current data directory.
#   3. Run this script with DATA_DIR pointing at the real data directory.
#   4. Start the app and check /health, dashboard login and an evidence hash verify.
#
# The .env file from the archive is written to $RESTORE_ENV_OUT (default:
# $DATA_DIR/restored.env) and is NOT applied automatically. Compare and merge it by hand.
set -euo pipefail
umask 077

BACKUP_FILE="${1:-}"
if [ -z "$BACKUP_FILE" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "Usage: RESTORE_CONFIRM=yes BACKUP_PASSPHRASE='...' bash deploy/restore.sh <backup.tar.gz.enc>" >&2
  exit 1
fi
if [ "${RESTORE_CONFIRM:-}" != "yes" ]; then
  echo "Refusing to restore without RESTORE_CONFIRM=yes (this overwrites files in DATA_DIR)." >&2
  exit 1
fi
if [ -z "${BACKUP_PASSPHRASE:-}" ]; then
  echo "ERROR: set BACKUP_PASSPHRASE." >&2
  exit 1
fi

ROOT="${APP_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
DATA_DIR="${DATA_DIR:-$ROOT/data}"
RESTORE_ENV_OUT="${RESTORE_ENV_OUT:-$DATA_DIR/restored.env}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. Verify backup checksum when present.
if [ -f "$BACKUP_FILE.sha256" ]; then
  EXPECTED="$(cat "$BACKUP_FILE.sha256")"
  ACTUAL="$(sha256sum "$BACKUP_FILE" | awk '{print $1}')"
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "ERROR: backup checksum mismatch. File is corrupt or was changed." >&2
    exit 1
  fi
  echo "Checksum OK"
fi

# 2. Decrypt and extract to a temporary directory first.
openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSPHRASE -in "$BACKUP_FILE" -out "$TMP/plain.tar.gz"
mkdir -p "$TMP/out"
tar -xzf "$TMP/plain.tar.gz" -C "$TMP/out"
test -d "$TMP/out/data" || { echo "ERROR: archive has no data directory" >&2; exit 1; }

# 3. Integrity check on the restored database.
if [ -f "$TMP/out/data/scam_bot.db" ]; then
  python3 - "$TMP/out/data/scam_bot.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
rows = con.execute("PRAGMA integrity_check").fetchall()
con.close()
if rows != [("ok",)]:
    print("ERROR: database integrity check failed:", rows, file=sys.stderr)
    raise SystemExit(1)
print("Database integrity OK")
PY
fi

# 4. Copy into the data directory.
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"
if [ -d "$TMP/out/data" ]; then
  cp -a "$TMP/out/data/." "$DATA_DIR/"
fi
find "$DATA_DIR" -type f -exec chmod 600 {} + 2>/dev/null || true
find "$DATA_DIR" -type d -exec chmod 700 {} + 2>/dev/null || true
if [ -f "$TMP/out/env" ]; then
  cp -a "$TMP/out/env" "$RESTORE_ENV_OUT"
  chmod 600 "$RESTORE_ENV_OUT"
  echo "Config restored to $RESTORE_ENV_OUT (review it, then move it to .env by hand)."
fi
echo "Restore complete into $DATA_DIR. Start the app and verify /health + dashboard + evidence verify."
