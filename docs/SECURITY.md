# PackieAI Security Audit and Hardening Report

Date: 2026-12-21
Scope: PackieAI repository (`Mattjhagen/scam-bot`) and its deployment definitions.

> **Important scope limit.** This audit ran in a cloud development workspace. It could not
> connect to your live production server. The server, firewall, SSH, DNS, TLS certificate and
> running containers on the real host are **not verified** here. Section 8 gives the read-only
> audit script and the exact server checks. Do not mark the server hardened until those checks
> pass on the live host.

## 1. Infrastructure discovered (from the repository and this workspace)

| Item | Found |
| --- | --- |
| Workspace (audit sandbox) | Linux 7.0.0-38-generic Ubuntu, x86_64, non-root user, no public ingress. Not the production server. |
| Production options in repo | (A) Dell R510 or VM with Ubuntu 24.04 + Docker Compose + Caddy, automatic HTTPS. (B) Same host with Cloudflare Tunnel instead of Caddy (no inbound ports). (C) Oracle Cloud Always Free Ubuntu VM (cloud-init / setup script opens 80/443 in iptables). (D) Optional systemd + venv without Docker. |
| Application directory | `/opt/scambot` (Docker mounts `/app`), data volume `scambot-data` -> `/app/data`. |
| Backend framework | FastAPI (Python 3.12), Uvicorn. |
| Frontend | Single static dashboard page (`src/static/index.html`), served by FastAPI at `/dashboard`. No frontend build chain. |
| Database | SQLite (`/app/data/scam_bot.db`), SQLAlchemy ORM. No database port is opened. |
| Cache / rate limit | Redis 7 container on the internal Docker network only (not published). App falls back to in-memory limiter if Redis is down. |
| Reverse proxy | Caddy 2 (default stack) or Cloudflare Tunnel -> `scam-bot:8000`. |
| Public endpoints intended | TCP 80 and 443 only (Caddy), or no inbound ports (tunnel). App port 8000 and Redis are `expose` only (not published). |
| Services | `scam-bot` (Uvicorn), `redis`, `caddy` or `cloudflared`; optional `scambot.service` under systemd. |
| Service account | Docker image uses non-root `scambot` user. systemd unit uses `User=scambot`. |
| File storage | `/app/data/{recordings,evidence,reports,attachments,exports}`. Outside the web root (`src/static`). |
| Secrets | Environment variables from `.env` (not tracked, in `.gitignore`). AI provider keys stored Fernet-encrypted in the database. |
| DNS / TLS | Not in repo; managed by domain/DNS provider and Caddy ACME or Cloudflare. **Not verified.** |
| Monitoring / backups | No monitoring stack in repo. Encrypted backup scripts added by this change. Security event log + dashboard added by this change. |

### Publicly exposed endpoints (application view)

Public (no API key) by design:
- `GET /health` (minimal status)
- `POST /webhooks/photon` (HMAC signature verified; unsigned rejected in production unless `ALLOW_UNSIGNED_WEBHOOKS=true`)
- `POST /telephony/*` (Twilio signature verified; destroyed in production if `TWILIO_AUTH_TOKEN` is unset)
- `WS /telephony/media-stream` (Twilio media stream - see remaining risk R5)
- `GET /t/{token}`, `/t/{token}.png`, `/t/{token}/photo.jpg` (tracked-link page for scammers)
- `GET /`, `GET /favicon.ico`, `/dashboard` static assets (no data; data APIs need auth)
- `POST /api/scam-reports` (public report intake, rate limited 5/hour per IP)

Admin (require `X-API-Key`, plus Cloudflare Access JWT when the Access gate is configured):
`/api/*` admin, conversations, contacts, cases, evidence, intel, reports, community, settings,
synthetic personas, security dashboard, exports.

## 2. Vulnerabilities found and remediation status

Severity: CRITICAL / HIGH / MEDIUM / LOW.

| # | Severity | Finding | Status |
| --- | --- | --- | --- |
| 1 | HIGH | No rate limit or request-size limit on public webhooks and most API routes; floods could exhaust SQLite, AI credits and workers. | **Fixed**: middleware rate limits per IP and bucket (`/api`, `/webhooks`, `/telephony`, tracked, uploads) + request body cap (413) + Caddy body cap 12 MB. |
| 2 | HIGH | Evidence uploads checked only the file extension. Spoofed PDFs, HTML, SVG, script files and executables could be stored and served with client-supplied MIME type. | **Fixed**: allowlist by extension + magic-byte signature validation, HTML/SVG/XML/script/executable rejection, safe filename, server-chosen MIME, forced `Content-Disposition: attachment`, `nosniff`; evidence files stored outside web root with SHA-256 names and mode 0600. |
| 3 | HIGH | `/api/attachments/{id}` used the path parameter directly in file paths (path traversal) and served client-controlled `content_type` inline. | **Fixed**: ID regex allowlist, realpath containment check, size cap, magic-based MIME, attachment download only, mode 0600. |
| 4 | HIGH | API key compared with `!=`; empty `API_KEY` left all admin APIs open; production did not require an API key; `/health` returned database exception text. | **Fixed**: constant-time compare, production refuses protected routes with 503 if key unset, startup validation errors if `API_KEY` missing, health hides error details. |
| 5 | HIGH | Unsigned Photon webhooks and unsigned Twilio webhooks were accepted when secrets were missing. | **Fixed**: production rejects unsigned Photon webhooks (403) unless explicit dev override; Twilio validation fails closed in production; bad signatures logged. |
| 6 | HIGH | AI provider Base URL allowed arbitrary targets (SSRF to cloud metadata/private services), and connection test followed redirects. | **Fixed**: metadata/link-local targets always blocked (IPv4, IPv6, AWS IPv6 metadata), localhost/private only for `ollama`/`custom`, remote providers must use HTTPS, test request `follow_redirects=False`, response size cap. |
| 7 | HIGH | URL inspection SSRF guard missed carrier-grade NAT `100.64/10`, IPv4-mapped IPv6 and did not use `is_global`; embedded credentials allowed. | **Fixed**: `is_global` check, all DNS answers must be public, length/credential/port checks, every redirect re-checked, blocked attempts logged. DNS rebinding residual risk R4. |
| 8 | HIGH | Prompt injection had no explicit rule, no untrusted-data marker and no output secret-leak filter. | **Fixed**: system prompt rules 10-14 (untrusted messages, no tools/files/db/shell/environment, no other contacts, never output secrets/code), all inbound content in prompts/history marked untrusted, output validator rejects secret/system-prompt/code/command leaks and falls back safely, injection attempts logged label-only. |
| 9 | MEDIUM | No security headers/CSP/HSTS; permissive CORS (`*` methods/headers, `http://` allowed host, credentials true). | **Fixed**: CSP, HSTS, `nosniff`, `DENY`, `no-referrer`, Permissions-Policy, COOP, no-store on API/dashboard; CORS limited to `https://PUBLIC_HOST` (plus localhost outside production), explicit methods/headers, no credentials. |
| 10 | MEDIUM | Tracked-link evidence trusted client `X-Forwarded-For`/`CF-Connecting-IP` headers, so scammers could poison location/IP evidence. | **Fixed**: default uses uvicorn-validated peer IP; proxy headers trusted only when `TRUST_PROXY_HEADERS=true` and compose pins the proxy IP with `--forwarded-allow-ips`. |
| 11 | MEDIUM | Docker Compose app container ran with default capabilities/writable root FS; network not pinned; forwarded headers not restricted. | **Fixed in config**: pinned private network (172.30.0.0/24 prod, 172.31.0.0/24 tunnel), read-only root with `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges`, pids limit, nothing but Caddy published. |
| 12 | MEDIUM | systemd unit had only `NoNewPrivileges` and `PrivateTmp`; bound 0.0.0.0. | **Fixed in unit**: loopback bind, `ProtectSystem=strict`, `ProtectHome`, `PrivateDevices`, key/kernel/control-group protections, address family restriction, empty capability set, UMask 0077, `ReadWritePaths` only `/opt/scambot/data`. |
| 13 | MEDIUM | `/` listed every route to unauthenticated visitors; CORS/http and verbose errors. | **Fixed**: production `/` returns only service + status. Route list remains only in non-production. |
| 14 | MEDIUM | No application security events or admin security view. | **Added**: `security_events` table, audit events for failed auth, access denied, rate limits, bad webhook signatures, blocked uploads/attachments, SSRF blocks, prompt-injection attempts; `GET /api/security/overview` + `/api/security/events` and a **Security** dashboard tab. Events store labels only, no keys/passwords/message bodies. |
| 15 | MEDIUM | No backup or restore procedure. | **Added** `deploy/backup.sh` (online SQLite backup, data dirs + `.env`, AES-256 via OpenSSL, checksum, decrypt verification, retention) and `deploy/restore.sh` (checksum, decrypt, DB integrity check, scratch-target support). Local backup + restore test passed. Live schedule not installed (R3). |
| 16 | LOW | Tracked photo page label was only partly escaped. | **Fixed**: HTML-escaped label and length cap. |
| 17 | LOW | No audit of secret exposure in Git history. | **Checked**: scanned all 57 commits (OpenAI/AWS/GitHub/Slack/Twilio/ElevenLabs/private-key patterns) -> **0 hits**. Only `.env.example` with blank values is tracked; `.env` is gitignored. |
| 18 | LOW | `synthetic` test record IDs could coincide with real case IDs in test assumption. | Test corrected to assert no persona data appears in case/contact APIs and real row counts/IDs are unchanged. |

### Verified protections already present (kept)
- SQLAlchemy ORM parameterized queries used across routes (no raw SQL string building).
- No `subprocess`, `os.system`, `eval`/`exec`, `pickle` or `shell=True` in application code.
- Dashboard escapes dynamic text with `esc()` before `innerHTML`.
- Evidence vault SHA-256 hash + chain of custody + access log; verify detects tampering.
- Contact memory retrieval is scoped by `contact_id` / that contact's conversations only; investigation data is not passed to the model prompt.
- AI provider keys encrypted at rest (Fernet) and masked in API responses; never in frontend.
- Swagger `/docs` and `/redoc` disabled in production.
- Docker image already ran as non-root `scambot`.

## 3. Authentication and administrative access findings

- Admin API authentication: shared `X-API-Key` header (constant-time check) on every admin router.
- Dashboard visitor gate: Cloudflare Access JWT (`CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`) middleware verifies RS256 signature, audience, issuer and expiry; public prefixes skipped only for `/health`, `/webhooks/`, `/t/`, `/telephony/`.
- **If the Cloudflare Access env vars are not set, the dashboard page and API rely on the API key alone.** The static page holds no data, and all data APIs reject requests without the key, but customer-facing dashboard sign-in is then OFF. Set both env vars in production.
- No local password database, no built-in MFA, no CSRF token: the design has no cookie session; API calls authenticate with a header (`X-API-Key`) which browsers do not attach cross-site, so classic CSRF is not applicable to API routes. Cloudflare Access provides the browser login/MFA layer.
- Login rate limiting/account lockout is handled by Cloudflare Access; application login rate limit is not applicable. Failed API auth is rate limited and logged.
- Single-operator model: one API key, all contacts/cases visible to that admin. There is no separate role or per-contact user account, so contact-level authorization is enforced at the single-admin boundary, not between multiple users.

## 4. Database and evidence security findings

- SQLite file inside data volume; no network database port. DB credentials/minimum DB roles do not apply to SQLite; protection relies on file permissions, OS account and volume access.
- Evidence files stored under `EVIDENCE_DIR` (outside `src/static`), hash-named, mode 0600, directory mode 0700, download checks realpath containment, server-selected MIME, attachment disposition.
- Evidence verify recomputes SHA-256 (tamper detection). Access and downloads are logged in `evidence_access_logs` and `chain_of_custody_events`.
- Synthetic persona tables remain separate from Contact/Conversation/Case/Evidence (tested).

## 5. AI prompt-injection findings

- System prompt is a separate `system` role message; inbound scammer text is always in `user` role messages, now prefixed with an explicit untrusted-data marker, in both the message and stored history.
- The conversational AI has no tool/function calling, no shell, no file access, no database API and no environment access. It only calls the configured OpenAI-compatible chat completion endpoint.
- Output validation rejects replies containing internal terms, system-prompt talk, environment/secret names, token-like strings, shell commands, code/markup, or other-contact data; failed draft is retried once and replaced with a safe in-character fallback.
- Injection attempts are detected and logged as `prompt_injection_suspected` with matched labels only (no message body). They are not blocked at input because the honeypot purpose is to keep the scammer engaged; the model is instructed to stay in character.
- Secrets are never included in the model prompt or conversation context.

## 6. Deployment changes made

- `deploy/Caddyfile`: security headers, server header removed, body cap 12 MB, HTTPS redirect/TLS kept automatic, dial/response timeouts.
- `deploy/docker-compose.prod.yml` and `deploy/docker-compose.tunnel.yml`: pinned private networks, only Caddy publishes 80/443, app read-only + tmpfs, dropped capabilities, no-new-privileges, pids limit, proxy IP pinning, forwarded-header trust only from pinned proxy IP, extra data dir env vars.
- `Dockerfile`: non-root `scambot` with nologin shell, no bytecode, data dir 0700, default forwarded IP trust loopback only.
- `deploy/systemd/scambot.service`: hardened unit, loopback bind; put Caddy/nginx in front for HTTPS.
- `deploy/backup.sh`, `deploy/restore.sh`, `deploy/audit-server.sh`: new.
- `src/core/security.py`, `src/core/file_safety.py`, `src/api/security_routes.py`: new.
- `src/core/models.py`: `SecurityEvent` table.
- `src/config.py`, `src/main.py`, `src/api/routes.py`, `src/api/messaging_routes.py`, `src/api/platform_routes.py`, `src/api/settings_routes.py`, `src/api/admin_routes.py`, `src/core/ai_config.py`, `src/evidence/vault.py`, `src/intelligence/domain_intel.py`, `src/messaging/personas.py`, `src/messaging/agent.py`, `src/memory/response_validator.py`, `src/nlp/generate_reply.py`, `src/static/index.html`, `.env.example`, `README.md`, `deploy/README.md`, `conftest.py`, `src/tests/test_hardening.py`, existing tests (`test_settings.py`, `test_honeypot.py`, `test_synthetic.py`).

## 7. Tests executed (actual results)

Environment: `ENV=testing API_KEY=test-api-key .venv/bin/python -m pytest ... -q` in the cloud workspace. External HTTP calls are mocked; no production data touched.

- New `src/tests/test_hardening.py`: **19 passed**. Covers security headers/HSTS/CSP, CORS rejection, request size 413, API auth + audit logging without secrets, production missing-key 503, rate limit 429 + Retry-After + log, production root minimal, upload allowlist/signature/spoof/HTML/SVG/executable rejection, valid PDF stored 0600 and downloaded as attachment/MIME, filename sanitization, attachment traversal block, SSRF private/metadata/CGNAT/IPv4-mapped/IPv6/mixed-DNS/credentials/schemes, SSRF logging, AI Base URL metadata/redirect blocks, prompt directive, injection detection, output leak validator, agent injection attempt -> safe fallback + audit event + no secret in prompt, unsigned webhook rejected in production, bad signature logged, security dashboard auth + no secret leakage.
- Earlier suite (hardening, synthetic, settings, memory, honeypot, platform, api, persona, scam detector): **142 passed, 1 skipped**.
- After the last prompt-marker change, `test_persona.py` + `test_hardening.py`: **20 passed, 1 skipped**.
- Dashboard JavaScript: extracted `<script>` blocks passed `node --check`.
- `deploy/backup.sh` + `deploy/restore.sh` local test with temp SQLite DB, evidence file and `.env`: backup encrypted (plaintext strings absent from ciphertext, 0 matches), checksum OK, DB integrity OK, restored row and evidence file match, `.env` restored separately. `bash -n` passed on all three scripts.
- `deploy/audit-server.sh`: syntax checked; **not run on the live server**.
- Not run: `pip-audit` / dependency CVE scan, `docker compose config` / image build (no Docker in this workspace), browser click-through of the Security tab, live webhook/Twilio end-to-end test, live firewall/SSH/TLS checks.

## 8. Server checks you must run on the live host

### 8.1 Read-only inventory first

```bash
cd /opt/scambot
sudo DOMAIN=scam.packieai.help bash deploy/audit-server.sh | tee audit-$(date +%F).txt
```

Expected:
- Listening public ports: only 22 (SSH), 80, 443 (or none for tunnel mode). **No 6379, 8000, 3000, 5432.**
- `docker ps`: only Caddy has `0.0.0.0:80->80`, `0.0.0.0:443->443`. `scam-bot` shows `8000/tcp` (internal), redis has no ports.
- SSH: `permitrootlogin no`, `passwordauthentication no`, `pubkeyauthentication yes`, small `maxauthtries`.
- Backups directory contains encrypted `packieai-backup-*.tar.gz.enc` with recent timestamp.

### 8.2 Firewall (default deny inbound; keep SSH open)

Before changing anything, confirm you have a second SSH session open. Adjust `SSH_PORT` if not 22.

On the host (UFW; Docker note: published Docker ports bypass UFW unless only Caddy ports are published, which the fixed compose does):

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH admin'
sudo ufw allow 80/tcp comment 'HTTP redirect'
sudo ufw allow 443/tcp comment 'HTTPS'
sudo ufw --force enable
sudo ufw status verbose
```

For Oracle Cloud: also fix the VCN Security List / NSG in the Oracle console to allow only 22, 80, 443 inbound. The repo's cloud-init/iptables rules only add rules; verify with `sudo iptables -S` and `sudo nft list ruleset`.

If you use Cloudflare Tunnel: do not open 80/443 at all; allow only SSH (and restrict it to your management IP/VPN if possible). Outbound 443 must work for tunnel and AI APIs.

If the host runs Docker with an old compose file that published 8000/6379, switch to the new compose file and confirm ports are gone.

### 8.3 SSH hardening (preserve a working session)

```bash
# In a new file under /etc/ssh/sshd_config.d/ (worked example; test first!)
sudo tee /etc/ssh/sshd_config.d/99-packieai.conf >/dev/null <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 4
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowTcpForwarding no
EOF
sudo sshd -t && sudo systemctl reload ssh
# Open a NEW SSH session in another terminal and confirm login works before closing the old one.
```

Optional: install fail2ban for SSH and 429 abuse monitoring (`apt install fail2ban`), and restrict SSH with cloud firewall to your admin IP.

### 8.4 Application environment (`.env` on server)

```bash
chmod 600 /opt/scambot/.env
# Required in production:
#   ENV=production
#   DEBUG=false
#   API_KEY=<48+ random chars>
#   PHOTON_WEBHOOK_SECRET=<from Photon>
#   CF_ACCESS_TEAM_DOMAIN=<team>.cloudflareaccess.com
#   CF_ACCESS_AUD=<Access app audience tag>
#   PUBLIC_HOST=scam.packieai.help
#   ALLOW_UNSIGNED_WEBHOOKS=false
```

Generate a strong API key: `openssl rand -hex 32`. Expose only port 8000 inside Docker; if using systemd, bind loopback and put Caddy in front.

### 8.5 Backups schedule and restore test

```bash
# Root-only passphrase file (or use systemd credentials / a secrets manager)
sudo install -m 600 /dev/null /root/.packieai-backup-pass
sudo sh -c 'printf "%s" "<long random passphrase>" > /root/.packieai-backup-pass'
# Nightly cron (03:15), log to syslog/journal
(sudo crontab -l 2>/dev/null; echo '15 3 * * * cd /opt/scambot && BACKUP_PASSPHRASE="$(cat /root/.packieai-backup-pass)" bash deploy/backup.sh >> /var/log/packieai-backup.log 2>&1') | sudo crontab -
```

Copy the encrypted archives off-site (another disk / object storage / rsync). Test restore at least monthly, and after every upgrade:

```bash
sudo RESTORE_CONFIRM=yes BACKUP_PASSPHRASE="$(cat /root/.packieai-backup-pass)" DATA_DIR=/tmp/restore-test \
  bash deploy/restore.sh /opt/scambot/backups/<latest>.enc
# Check output: Checksum OK, Database integrity OK. Delete /tmp/restore-test after.
```

A backup is not valid until this restore test succeeds on the live backup.

### 8.6 Monitoring

- Open the dashboard **Security** tab as admin. Check failed auth, rate-limit blocks, blocked uploads, bad webhook signatures, prompt-injection alerts, disk usage, backup status.
- On the host: `sudo journalctl -u docker -f` or `docker compose -f deploy/docker-compose.prod.yml logs -f scam-bot | grep -Ei 'security|webhook|blocked|ratelimit'`.
- Watch listening ports for drift: `sudo ss -tulpnH`.
- Watch file changes in the app dir: `sudo apt install auditd` and add a watch on `/opt/scambot/.env` and `/opt/scambot/deploy`, or use `aide`.
- Optional: fail2ban jail for Caddy access logs (429/403 floods), and Cloudflare WAF/rate-limit rules in front.

## 9. Remaining risks and recommended next steps

| ID | Severity | Risk | Recommendation |
| --- | --- | --- | --- |
| R1 | **HIGH** | Live server firewall, SSH, Docker port mappings, TLS certificate, DNS and update status are not verified from this workspace. | Run `deploy/audit-server.sh` and section 8 checks on the host. Fix any extra open port. |
| R2 | **HIGH** | Dashboard sign-in gate is OFF unless `CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD` are set. API data still requires `API_KEY`, and the static UI page holds no data. | Enable Cloudflare Access and set both variables; verify in Settings tab that gate status is ON. |
| R3 | **HIGH** | Backups are not yet scheduled or copied off-site on the live server, and no live restore test has run. | Install the cron job, copy encrypted backups off-site, run the restore test, document the result. |
| R4 | MEDIUM | DNS rebinding window: URL inspection checks resolved IPs, then httpx resolves again when connecting. A hostile DNS server with very short TTL could answer differently. | Add egress filtering so the app container/host cannot reach RFC1918/link-local/metadata ranges (Docker network / iptables OUTPUT rules / cloud egress firewall), or move URL inspection into a separate worker with no internal network access. |
| R5 | MEDIUM | `WS /telephony/media-stream` cannot check a Twilio request signature at connect time (Twilio media streams do not sign the WebSocket upgrade). An attacker could open a socket and trigger session/TTS work (rate limited, but possible). | Restrict telephony paths at the proxy to Twilio IP ranges if static IPs are available, or add a signed short-lived token to the stream URL in `/telephony/voice`, validate it before `accept()`, and firewall the rest. |
| R6 | MEDIUM | SQLite database and evidence files are not encrypted at rest; no separate DB roles. | Use full-disk/volume encryption on the host, keep volume permissions 0700/0600, restrict host access. For multi-host scale move to PostgreSQL with least-privilege users. |
| R7 | MEDIUM | Single shared admin API key; no per-operator identity/role in app audit logs. App-level contact isolation between multiple human users does not exist. | For multiple operators, add user accounts/roles (admin vs read-only) mapped to Cloudflare Access email, and log the actor email. |
| R8 | MEDIUM | No malware scanner (ClamAV) on attachments; uploads are validated by type/signature and never executed, but a valid PDF/image with an exploit is stored as-is for evidence. | Run ClamAV on an isolated worker copy (never on the original evidence file), and record the scan result as a note; keep the original hash intact. |
| R9 | LOW | Dependency CVE scan not run here. | Add `pip-audit -r requirements.txt` to CI/weekly job and rebuild images on security updates. |
| R10 | LOW | Container images `redis:7-alpine`, `caddy:2-alpine`, `cloudflare/cloudflared:latest` are not digest-pinned. | Pin digests and update deliberately. |
| R11 | LOW | CSP allows `'unsafe-inline'` scripts/styles because the dashboard uses inline handlers and styles. This is required for the current single-file UI and still blocks external script origins and framing. | Move dashboard JS/CSS to external files with nonces/hashes, then drop `unsafe-inline`. |
| R12 | LOW | Rate limiter falls back to per-process memory if Redis is down (single Uvicorn worker in compose, so still effective; restarts reset counters). | Keep Redis internal, monitor it; run a single app worker or use Redis-backed limits for multi-worker. |
| R13 | LOW | Twilio voice webhook falls back to signature-off in development/testing when `TWILIO_AUTH_TOKEN` is unset. Production fails closed. | Always keep `TWILIO_AUTH_TOKEN` set in production. |

## 10. Secret rotation procedure

Rotate immediately if any secret was ever pasted into chat, logs, a screenshot or a commit:

1. `API_KEY`: generate new (`openssl rand -hex 32`), update server `.env`, restart app, enter the new key in the dashboard Settings. Old key stops working at restart. Note: changing `API_KEY` also changes the default encryption key for stored AI keys unless `SETTINGS_SECRET_KEY` is set — set `SETTINGS_SECRET_KEY` separately and re-enter AI keys after rotation.
2. `PHOTON_WEBHOOK_SECRET` / `PHOTON_API_KEY`: rotate in Photon dashboard, update `.env` + webhook config, restart, verify signed webhook returns 200.
3. `TWILIO_AUTH_TOKEN`: rotate in Twilio console, update `.env`, restart, test a call webhook.
4. `OPENAI_API_KEY` / provider keys / `ELEVENLABS_API_KEY` / `VIRUSTOTAL_API_KEY` / `URLSCAN_API_KEY`: revoke and recreate at provider, update `.env` or Settings.
5. Backup passphrase: create new passphrase, take a new encrypted backup, verify restore with it, keep old passphrase until the old backup expires.
6. `CF_ACCESS_*`: rotate Access application/AUD in Cloudflare if exposed, update `.env`, restart.

Never run `git add .env`; check `git status` before commits. No secrets were found in Git history as of 2026-12-21.

## 11. Acceptance checklist status

| Criterion | Status |
| --- | --- |
| Public attack surface inventoried | Repo/config: yes. Live host: **run audit script** (R1). |
| Only required ports public | Config: yes (80/443 Caddy, or tunnel). Live: **verify** (R1). |
| Admin functions require auth | Yes: API key on all admin routers; CF Access gate available (enable it, R2). |
| App not running as root | Yes: Docker `scambot` user, systemd `User=scambot`. Live: verify with `ps -o user` / unit file. |
| Incoming content untrusted | Yes: validation, untrusted markers, output checks. |
| API server-side authorization | Yes (single admin key). Per-user roles: future (R7). |
| SQL/command injection verified | Parameterized ORM; no shell/eval usage; tests pass. |
| Prompt injection cannot add privileges | Yes: no tools, output validator, tests. |
| AI cannot execute commands | Yes: chat completion only. |
| Malicious URLs cannot reach internal services | Yes for private/loopback/link-local/metadata; DNS rebinding residual (R4). |
| Attachments cannot execute | Yes: signature checks, forced download, no execution; malware scan optional (R8). |
| Secrets not exposed to frontend/AI | Yes: masked keys, encrypted at rest, not in prompts, audit log labels only. |
| Contact memories/evidence isolated | Yes: single-admin boundary; contact-scoped prompts/queries; tested synthetic isolation. |
| Rate limits protect expensive operations | Yes: API/webhook/telephony/uploads/URL inspection/report/enrich/community. |
| Security events logged | Yes: `security_events` + Security dashboard tab. |
| Backups recoverable | Script tested locally; live backup + restore test required (R3). |
| Automated security tests pass | Yes: `test_hardening.py` 19 passed; full relevant suite 142 passed, 1 skipped. |
| Existing functionality operational | Existing test suites pass. Live webhooks/dashboard not tested from this workspace. |
