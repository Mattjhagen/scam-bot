#!/usr/bin/env bash
# Read-only server security audit for PackieAI. Changes nothing.
# Run on the server as root (sudo) so firewall and listening-port data are complete:
#   sudo bash deploy/audit-server.sh | tee audit-$(date +%F).txt
#
# It never prints secret values. It lists .env variable NAMES only.
set -uo pipefail

line() { printf '\n===== %s =====\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

line "System"
uname -a
[ -f /etc/os-release ] && grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release || true
echo "hostname: $(hostname)"
echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "run_as: $(id)"
echo "uptime: $(uptime)"

line "Listening TCP/UDP ports (public exposure)"
if have ss; then
  ss -tulpnH 2>/dev/null | awk '{print $1, $5, $7}' | sort -u || true
elif have netstat; then
  netstat -tulpn 2>/dev/null | grep LISTEN || true
else
  echo "ss/netstat not available"
fi

line "Firewall"
if have ufw; then ufw status verbose 2>/dev/null || true; else echo "ufw not installed"; fi
if have nft; then nft list ruleset 2>/dev/null | head -120 || true; fi
if have iptables; then iptables -S 2>/dev/null | head -120 || true; fi

line "Docker containers and published ports"
if have docker; then
  docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Status}}' 2>/dev/null || echo "docker ps failed (not root or not installed)"
  echo "-- networks --"
  docker network ls 2>/dev/null || true
else
  echo "docker not installed"
fi

line "Services"
if have systemctl; then
  systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null | awk '{print $1, $4}' | head -60 || true
  for svc in scambot caddy docker; do
    if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}.service"; then
      echo "-- $svc --"
      systemctl is-enabled "$svc" 2>/dev/null || true
      systemctl show "$svc" -p User -p Group -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp 2>/dev/null || true
    fi
  done
else
  echo "systemctl not available"
fi

line "SSH configuration (effective, no keys)"
if have sshd; then
  sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitemptypasswords|maxauthtries|allowusers|allowgroups|port|permittunnel|allowtcpforwarding|gatewayports|logingracetime|clientaliveinterval|clientalivecountmax) ' || true
else
  echo "sshd binary not found"
fi
echo "-- authorized key files (counts only) --"
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] && echo "$f: $(grep -cve '^\s*($|#)' "$f" 2>/dev/null || echo 0) keys"
done

line "Users with login shells"
awk -F: '($7 !~ /(nologin|false)$/) {print $1, $3, $7}' /etc/passwd

line "sudo group members"
getent group sudo wheel 2>/dev/null || true

line "TLS certificate (if DOMAIN is set in env)"
if [ -n "${DOMAIN:-}" ]; then
  echo | timeout 8 openssl s_client -servername "$DOMAIN" -connect "$DOMAIN:443" 2>/dev/null \
    | openssl x509 -noout -subject -issuer -dates 2>/dev/null || echo "could not read certificate for $DOMAIN"
else
  echo "DOMAIN not in environment; skipped (run: DOMAIN=your.domain sudo -E bash deploy/audit-server.sh)"
fi

line "Disk and memory"
df -hT 2>/dev/null | grep -Ev '^(tmpfs|devtmpfs|overlay)' | head -20 || true
if have free; then free -h; fi

line "Application directory permissions"
APP_DIR="${APP_DIR:-/opt/scambot}"
for p in "$APP_DIR" "$APP_DIR/.env" "$APP_DIR/data" "$APP_DIR/backups"; do
  if [ -e "$p" ]; then stat -c '%A %U:%G %n' "$p"; else echo "missing: $p"; fi
done

line "Backup files (names/sizes only)"
for d in "$APP_DIR/backups" "${BACKUP_DIR:-}"; do
  [ -n "$d" ] && [ -d "$d" ] && ls -lh "$d" 2>/dev/null | tail -15
done
echo "cron timers (backup jobs):"
crontab -l 2>/dev/null | grep -Ei 'backup' || echo "no root crontab backup entry found"
ls /etc/cron.d 2>/dev/null || true

line ".env variable names (values hidden)"
ENV_FILE="$APP_DIR/.env"
if [ -f "$ENV_FILE" ]; then
  grep -vE '^\s*(#|$)' "$ENV_FILE" | cut -d= -f1 | tr '\n' ' '
  echo
else
  echo "no $ENV_FILE"
fi

line "Recent failed SSH logins (last 20, if journal available)"
journalctl -u ssh -u sshd --since '7 days ago' 2>/dev/null | grep -Ei 'failed|invalid user' | tail -20 || true

echo
echo "Audit complete. Review findings against docs/SECURITY.md."
