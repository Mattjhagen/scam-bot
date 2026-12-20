#!/usr/bin/env bash
# Install Docker Engine + Compose plugin on Ubuntu/Debian (Dell R510 or a cloud VM).
# Safe to run more than once. Usage:  bash deploy/bootstrap-ubuntu.sh
set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo "==> Installing Docker Engine"
  sudo apt-get update
  sudo apt-get install -y ca-certificates curl gnupg git
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
  sudo apt-get update
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  sudo usermod -aG docker "$USER" || true
  echo "==> Docker installed. Log out and back in (or run 'newgrp docker') so your user can run docker."
fi

echo "==> Docker: $(docker --version 2>/dev/null || echo 'reload your shell first')"
echo
echo "Next steps:"
echo "  1. cp .env.example .env"
echo "  2. Edit .env: set DOMAIN, PUBLIC_HOST, TRACKED_LINK_BASE=https://\$DOMAIN,"
echo "     API_KEY, OPENAI_API_KEY, PHOTON_*, TWILIO_*, TTS_PROVIDER=edge (free) or elevenlabs + ELEVENLABS_API_KEY"
echo "  3. docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
echo "  4. Open https://<DOMAIN>/dashboard/ and enter your API_KEY"
