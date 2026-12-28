#!/usr/bin/env bash
# Oracle Cloud Always Free VM preparation (Ubuntu 24.04, Ampere ARM or AMD micro).
# Run on the VM as the default user:
#   sudo bash /opt/scambot/deploy/oracle/setup-oracle-vm.sh
# Safe to run more than once.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo bash $0" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-ubuntu}"

echo "==> Adding swap (helps on 1 GB micro instances)"
if ! swapon --show | grep -q '/swapfile'; then
  if [ ! -f /swapfile ]; then
    fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
    chmod 600 /swapfile
    mkswap /swapfile
  fi
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

echo "==> Installing Docker Engine + Compose plugin"
if ! command -v docker >/dev/null 2>&1; then
  apt-get update
  apt-get install -y ca-certificates curl gnupg git
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker
usermod -aG docker "$TARGET_USER" || true

echo "==> Opening ports 80 and 443 (Oracle Ubuntu images block them in iptables)"
for PORT in 80 443; do
  if ! iptables -C INPUT -p tcp --dport "$PORT" -m state --state NEW -j ACCEPT 2>/dev/null; then
    # Insert before the REJECT rule that Oracle ships
    iptables -I INPUT 6 -m state --state NEW -p tcp --dport "$PORT" -j ACCEPT || \
      iptables -I INPUT -m state --state NEW -p tcp --dport "$PORT" -j ACCEPT
  fi
done
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save || true
else
  mkdir -p /etc/iptables
  iptables-save > /etc/iptables/rules.v4 || true
  if ! grep -q 'iptables-restore' /etc/rc.local 2>/dev/null; then
    cat > /etc/rc.local <<'EOF'
#!/bin/sh -e
# Re-open PackieAI web ports after reboot (Oracle Ubuntu image default rules).
for PORT in 80 443; do
  iptables -C INPUT -p tcp --dport $PORT -m state --state NEW -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 6 -m state --state NEW -p tcp --dport $PORT -j ACCEPT || \
    iptables -I INPUT -m state --state NEW -p tcp --dport $PORT -j ACCEPT
done
exit 0
EOF
    chmod +x /etc/rc.local
    systemctl enable rc-local 2>/dev/null || true
  fi
fi

echo "==> Cloning PackieAI to /opt/scambot (if missing)"
if [ ! -d /opt/scambot/.git ]; then
  git clone https://github.com/Mattjhagen/scam-bot.git /opt/scambot
fi
chown -R "$TARGET_USER":"$TARGET_USER" /opt/scambot

echo
echo "==> Done. Architecture: $(uname -m)"
echo "Next steps:"
echo "  1. Log out and back in (Docker group), then: cd /opt/scambot"
echo "  2. cp .env.example .env && nano .env"
echo "     Set: DOMAIN, PUBLIC_HOST, TRACKED_LINK_BASE=https://\$DOMAIN, API_KEY,"
echo "          OPENAI_API_KEY, PHOTON_*, TWILIO_*, TTS_PROVIDER=edge (free) or elevenlabs + ELEVENLABS_API_KEY,"
echo "          STT_PROVIDER=openai (or local), REQUIREMENTS=requirements-lite.txt"
echo "  3. docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
echo "  4. curl -s https://<DOMAIN>/health  -> open https://<DOMAIN>/dashboard/"
