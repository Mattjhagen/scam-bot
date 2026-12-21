# Running ScamBot / PackieAI

The app is one Python service plus Redis. It runs best on the **Dell R510**
(your own hardware, no monthly cost). A free cloud VM is the fallback if the
R510 is offline.

| Host | Cost | Fits this app? | Notes |
| --- | --- | --- | --- |
| **Dell R510** (Ubuntu 24.04 + Docker) | $0 (power only) | **Yes, best** | Needs a public HTTPS URL: Caddy + port forward, or Cloudflare Tunnel |
| Oracle Cloud Always Free | $0, no end date | Yes (2 Arm OCPU / 12 GB, or 1 GB AMD micro) | Card check; Arm VM has plenty of RAM; idle VMs can be reclaimed |
| AWS Free plan | $0 for up to 6 months ($100-200 credits) | Yes (t4g.micro / t3.micro) | Credits run out; then paid |
| Google Cloud e2-micro | $0 always (3 US regions) | Tight (1 GB RAM) | IPv4 address is billed; use the lite requirements |
| Render (free web service) | $0 | Only a demo | Free service sleeps and has no free persistent disk; bad for Twilio WebSockets and SQLite |
| Azure free account | $0 for 12 months | Yes (B1s) | 12-month limit |

(Free-tier facts checked December 2026. Provider terms change, so confirm on their pricing page.)

## 1. R510 (recommended)

### What the R510 needs
- Ubuntu Server 24.04 (64-bit) on a small SSD (or USB), wired network, fixed LAN IP.
- Any CPU the R510 shipped with (Xeon E55xx/E56xx) is strong enough for personas,
  webhooks, Redis and local `faster-whisper` transcription. The CPUs are old and
  lack AVX, so **do not install Torch/Kokoro** on it. The production compose file
  uses `requirements-lite.txt` and a hosted TTS provider by default.
- 2 GB RAM is enough; 8 GB+ is typical for an R510 and gives lots of headroom.
- A public HTTPS address for Twilio and Photon webhooks (both need HTTPS). Pick one:
  - **Port forward + Caddy** (default stack): forward TCP 80 and 443 on your router
    to the R510, and point a DNS name (for example `scam.packieai.help`) at your
    public IP. Caddy gets the TLS certificate automatically. If your ISP gives a
    changing IP, use a DDNS updater or Cloudflare DNS with a small update script.
  - **Cloudflare Tunnel** (no port forward, works behind CGNAT): use
    `deploy/docker-compose.tunnel.yml`. Create a tunnel in Cloudflare Zero Trust
    with public hostname `scam.yourdomain.com` -> `http://scam-bot:8000`, then put
    the token in `.env` as `TUNNEL_TOKEN`.

### Install steps
```bash
# On the R510
git clone https://github.com/Mattjhagen/scam-bot.git
cd scam-bot
bash deploy/bootstrap-ubuntu.sh      # installs Docker + Compose
cp .env.example .env
nano .env                            # fill in the values below
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build
```

Set these in `.env` for the R510:
```ini
DOMAIN=scam.packieai.help
PUBLIC_HOST=scam.packieai.help
TRACKED_LINK_BASE=https://scam.packieai.help
ENV=production
API_KEY=<long random string>
OPENAI_API_KEY=<key>
PHOTON_API_KEY=<pho_sk_...>
PHOTON_PROJECT_ID=<pho_prj_...>
PHOTON_WEBHOOK_SECRET=<whsec_...>
TWILIO_ACCOUNT_SID=<sid>
TWILIO_AUTH_TOKEN=<token>
TWILIO_PHONE_NUMBER=+1...
# Free TTS needs no key; for paid voices use TTS_PROVIDER=elevenlabs + ELEVENLABS_API_KEY / ELEVENLABS_VOICE_ID
TTS_PROVIDER=edge
EDGE_TTS_VOICE=en-US-GuyNeural
STT_PROVIDER=local
REQUIREMENTS=requirements-lite.txt
```

Then check it:
```bash
curl -s https://scam.packieai.help/health
```
Open `https://scam.packieai.help/dashboard/` and enter your `API_KEY`.

Point your providers at it:
- **Photon** (iMessage + WhatsApp): webhook URL `https://scam.packieai.help/webhooks/photon`,
  event `message.received`, API version `2026-07-01`.
- **Twilio**: Voice webhook `https://scam.packieai.help/telephony/voice` (POST).
  Media stream is `wss://scam.packieai.help/telephony/media-stream`.

If you use Cloudflare Tunnel instead of Caddy:
```bash
echo 'TUNNEL_TOKEN=<token>' >> .env
docker compose -f deploy/docker-compose.tunnel.yml --env-file .env up -d --build
```

### No-Docker option (systemd)
```bash
sudo useradd -r -s /usr/sbin/nologin scambot
sudo mkdir -p /opt/scambot && sudo cp -r . /opt/scambot && sudo chown -R scambot:scambot /opt/scambot
cd /opt/scambot && sudo -u scambot python3 -m venv .venv
sudo -u scambot .venv/bin/pip install -r requirements-lite.txt
sudo cp deploy/systemd/scambot.service /etc/systemd/system/scambot.service
sudo systemctl daemon-reload && sudo systemctl enable --now scambot
```
Put a reverse proxy (Caddy or nginx) in front for HTTPS.

### Day-2 commands
```bash
docker compose -f deploy/docker-compose.prod.yml --env-file .env logs -f scam-bot
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build   # update
docker compose -f deploy/docker-compose.prod.yml --env-file .env down
```
Data lives in the `scambot-data` Docker volume (SQLite database, exports,
attachments). Back it up with:
```bash
docker run --rm -v deploy_scambot-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/scambot-data-$(date +%F).tgz -C /data .
```

## 2. Oracle Cloud Always Free (step by step)

Oracle Always Free gives one Ampere A1 (Arm) VM up to 2 OCPU / 12 GB, or AMD
micro VMs (1 GB), with 200 GB disk and 10 TB outbound per month. Always free,
no end date. A card check is needed at signup, and Oracle can reclaim idle VMs,
so check the instance now and then.

### 2.1 Create the VM
1. Oracle Cloud console -> **Compute -> Instances -> Create instance**.
2. **Image**: Canonical **Ubuntu 24.04**.
3. **Shape**: `VM.Standard.A1.Flex` (Arm), 1 OCPU / 6 GB is plenty (you can go up
   to 2 OCPU / 12 GB inside Always Free). On a small budget, `VM.Standard.E2.1.Micro`
   (AMD, 1 GB) also works with the lite settings below.
4. **Networking**: use the default VCN, make sure **Assign a public IPv4 address** is on.
5. **SSH keys**: download the private key (you need it to log in).
6. **Advanced options -> Management -> Cloud-init script**: paste the whole file
   `deploy/oracle/cloud-init.yaml`. It installs Docker, adds swap, opens the
   firewall ports and clones the repo to `/opt/scambot`.
7. Create the instance and wait until it is **Running**. Copy the **Public IP address**.

### 2.2 Open the web ports in the VCN
Oracle blocks traffic in two places. Cloud-init fixes the firewall inside the VM;
you still must allow it in the network:
1. Instance page -> **Primary VNIC -> Subnet -> Default Security List** (or the
   NSG attached to the VNIC).
2. **Add Ingress Rules** (twice, stateless not needed):
   - Source CIDR `0.0.0.0/0`, IP Protocol **TCP**, Destination Port Range **80**
   - Source CIDR `0.0.0.0/0`, IP Protocol **TCP**, Destination Port Range **443**
3. Keep the existing SSH (22) rule so you can still log in.

### 2.3 Give it a name and HTTPS
TLS certificates need a hostname, not a bare IP.
- **Best**: in Cloudflare (or your DNS host) add an **A record** such as
  `scam.packieai.help` -> your Oracle public IP (DNS only / grey cloud is simplest
  for Caddy; orange cloud also works but set SSL mode to **Full (strict)**).
- **No domain yet**: use a free wildcard DNS name that encodes the IP, for example
  `168-138-10-20.sslip.io` (replace dots with dashes). Caddy will get a certificate for it.

### 2.4 Finish the setup on the VM
```bash
chmod 600 ~/Downloads/ssh-key-*.key          # on your computer
ssh -i ~/Downloads/ssh-key-*.key ubuntu@<PUBLIC_IP>

# if you did NOT use cloud-init, run this once:
# sudo bash /usr/local/sbin/scambot-init.sh   (copy from the cloud-init file)
# or: git clone https://github.com/Mattjhagen/scam-bot.git /opt/scambot &&
#     sudo bash /opt/scambot/deploy/oracle/setup-oracle-vm.sh

cd /opt/scambot
cp .env.example .env
nano .env
```

Set in `.env` (lite settings for ARM / small RAM):
```ini
DOMAIN=scam.packieai.help
PUBLIC_HOST=scam.packieai.help
TRACKED_LINK_BASE=https://scam.packieai.help
ENV=production
API_KEY=<long random string>
OPENAI_API_KEY=<key>
PHOTON_API_KEY=<pho_sk_...>
PHOTON_PROJECT_ID=<pho_prj_...>
PHOTON_WEBHOOK_SECRET=<whsec_...>
TWILIO_ACCOUNT_SID=<sid>
TWILIO_AUTH_TOKEN=<token>
TWILIO_PHONE_NUMBER=+1...
# Free TTS needs no key; for paid voices use TTS_PROVIDER=elevenlabs + ELEVENLABS_API_KEY / ELEVENLABS_VOICE_ID
TTS_PROVIDER=edge
EDGE_TTS_VOICE=en-US-GuyNeural
STT_PROVIDER=openai
OPENAI_TRANSCRIBE_MODEL=whisper-large-v3-turbo
REQUIREMENTS=requirements-lite.txt
```

Then start it (if `docker` says permission denied, log out and back in first):
```bash
docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build
curl -s https://scam.packieai.help/health
```

Open `https://scam.packieai.help/dashboard/`, enter your `API_KEY`, then set the
Photon webhook to `https://scam.packieai.help/webhooks/photon` and the Twilio
voice webhook to `https://scam.packieai.help/telephony/voice`.

## 3. Other free cloud hosts

Any Ubuntu 24.04 VM with 1 GB+ RAM works with `requirements-lite.txt`.
On a 1 GB machine also set `STT_PROVIDER=openai` (Groq Whisper free tier) and `TTS_PROVIDER=edge` (or `TTS_PROVIDER=gtts`)
(or `gtts`) so nothing heavy runs locally.

- **Dell R510** section above is still the best long-term home; Oracle Always
  Free is the always-on backup.
- **AWS Free plan**: launch `t4g.micro` or `t3.micro` with Ubuntu 24.04, allow
  ports 80/443 in the security group, assign an Elastic IP, then the same steps.
- **Google Cloud e2-micro**: pick `us-west1`, `us-central1` or `us-east1` to stay
  free; Ubuntu 24.04; allow 80/443; same steps.
- **Render**: free web services sleep and have no free persistent disk. It can
  host a demo, but the honeypot needs an always-on server for Twilio WebSockets
  and SQLite, so prefer the R510 or a free VM.

## 4. Security notes
- Keep `API_KEY` long and random. The dashboard and all `/api/*` routes need it.
- Redis is not published to the host in these compose files; keep it that way.
- Only use numbers and channels you own. See the legal notes in the main README.


## Security and backups

- Run `sudo DOMAIN=$DOMAIN bash deploy/audit-server.sh` to inventory listening ports, firewall rules, Docker port mappings and SSH settings (read-only; secret values are hidden).
- Follow the server firewall / SSH / backup runbook in [docs/SECURITY.md](../docs/SECURITY.md).
- Back up: `BACKUP_PASSPHRASE='strong passphrase' bash deploy/backup.sh` (encrypted archive in `backups/`).
- Test a restore into a scratch dir first: `RESTORE_CONFIRM=yes BACKUP_PASSPHRASE='...' DATA_DIR=/tmp/restore-test bash deploy/restore.sh backups/<file>.enc`.
- Docker stacks now use a pinned private network; only Caddy publishes ports 80/443. The app trusts forwarded headers only from the pinned Caddy/cloudflared IP.
