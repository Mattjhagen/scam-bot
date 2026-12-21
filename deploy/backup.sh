#!/usr/bin/env bash
# Encrypted backup for PackieAI: SQLite database (online-safe backup), evidence,
# recordings, reports, attachments, exports and .env (configuration).
#
# Usage:
#   BACKUP_PASSPHRASE='long random passphrase' bash deploy/backup.sh
#
# Env:
#   APP_DIR               repo/app dir (default: parent of this script)
#   DATA_DIR              data dir (default: $APP_DIR/data)
#   DB_PATH               SQLite file (default: $DATA_DIR/scam_bot.db)
#   BACKUP_DIR            output dir (default: $APP_DIR/backups)
#   BACKUP_RETENTION_DAYS keep daily backups this many days (default: 30)
#   BACKUP_PASSPHRASE     required; strong passphrase used for AES-256 encryption
#
# The passphrase is never written to disk or printed. Keep it in a password manager.
# A backup is not valid until deploy/restore.sh succeeds with it (test restores regularly).
set -euo pipefail
umask 077

ROOT="${APP_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
DATA_DIR="${DATA_DIR:-$ROOT/data}"
DB_PATH="${DB_PATH:-$DATA_DIR/scam_bot.db}"
BACKUP_DIR="${BACKUP_DIR:-$ROOT/backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"

if [ -z "${BACKUP_PASSPHRASE:-}" ]; then
  echo "ERROR: set BACKUP_PASSPHRASE to a strong passphrase (12+ characters)." >&2
  exit 1
fi
if [ "${#BACKUP_PASSPHRASE}" -lt 12 ]; then
  echo "ERROR: BACKUP_PASSPHRASE is too short (use 12+ characters)." >&2
  exit 1
fi
for cmd in tar openssl sha256sum python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: missing required command: $cmd" >&2; exit 1; }
done

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/stage/data"

# 1. Consistent SQLite copy while the app is running (sqlite backup API).
if [ -f "$DB_PATH" ]; then
  python3 - "$DB_PATH" "$STAGE/stage/data/scam_bot.db" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=30)
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
dst.execute("PRAGMA integrity_check").fetchone()
dst.close()
src.close()
PY
else
  echo "WARN: database not found at $DB_PATH (continuing with other files)" >&2
fi

# 2. Evidence and file storage (outside the web root).
for sub in recordings evidence reports attachments exports; do
  if [ -d "$DATA_DIR/$sub" ]; then
    cp -a "$DATA_DIR/$sub" "$STAGE/stage/data/$sub"
  fi
done

# 3. Configuration (.env has secrets; it is encrypted inside the archive).
TAR_ITEMS=(data BACKUP_INFO.txt)
if [ -f "$ROOT/.env" ]; then
  cp -a "$ROOT/.env" "$STAGE/stage/env"
  chmod 600 "$STAGE/stage/env"
  TAR_ITEMS+=(env)
fi
{
  echo "created_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "hostname=$(hostname)"
  echo "app_dir=$ROOT"
  echo "includes_db=$([ -f "$STAGE/stage/data/scam_bot.db" ] && echo yes || echo no)"
} > "$STAGE/stage/BACKUP_INFO.txt"

# 4. Archive and encrypt with AES-256 (PBKDF2 key derivation).
tar -czf "$STAGE/plain.tar.gz" -C "$STAGE/stage" "${TAR_ITEMS[@]}"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT="$BACKUP_DIR/packieai-backup-$STAMP.tar.gz.enc"
openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:BACKUP_PASSPHRASE -in "$STAGE/plain.tar.gz" -out "$OUT"
chmod 600 "$OUT"
sha256sum "$OUT" | awk '{print $1}' > "$OUT.sha256"
chmod 600 "$OUT.sha256"

# 5. Integrity check: decrypt and list the archive before declaring success.
openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSPHRASE -in "$OUT" | tar -tzf - >/dev/null
echo "Backup created and verified: $OUT ($(du -h "$OUT" | cut -f1))"

# 6. Retention: delete old encrypted backups only.
find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'packieai-backup-*.tar.gz.enc' -o -name 'packieai-backup-*.tar.gz.enc.sha256' \) \
  -mtime "+$RETENTION_DAYS" -delete 2>/dev/null || true
