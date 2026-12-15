# ProfileLock Deployment Security Checklist

Tick every item before exposing the system to anyone other than yourself. Items marked (verify) cannot be
checked by the automated tests and need a person.

## 1. Secrets
- [ ] Rotate the Meta **access token** and **app secret** that were in the original ZIP's `.env`. Generate a new System User token in Meta Business settings and revoke the old one.
- [ ] `META_WHATSAPP_WEBHOOK_VERIFY_TOKEN` is a new random value, **different** from `META_APP_SECRET` (the app refuses to start otherwise).
- [ ] Secrets live in a secrets manager or the service's environment, never in code, README, ZIP or Git.
- [ ] `.env` is not inside any ZIP, backup folder shared with others, or cloud-synced public folder.
- [ ] `PROFILOCK_ENV=production`, with two **different** Fernet keys in `PROFILOCK_KEY` and `PROFILOCK_SNAPSHOT_KEY`.
- [ ] A copy of both Fernet keys is stored separately from the database backup. Losing the key makes face templates unreadable; leaking it with the database exposes them.

## 2. Network and TLS
- [ ] Streamlit listens on `127.0.0.1` only (set in `.streamlit/config.toml`).
- [ ] A reverse proxy (nginx, Caddy) terminates TLS 1.2+ and forwards to Streamlit, including WebSocket upgrade.
- [ ] Proxy adds these headers (Streamlit does not send them):
  `Strict-Transport-Security: max-age=31536000`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, and a CSP such as
  `default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss:; frame-ancestors 'none'`
  (Streamlit needs inline scripts and styles, so test your CSP in a browser before enforcing it) (verify).
- [ ] Only the webhook path `/webhooks/whatsapp` is exposed to the internet, through the tunnel or proxy. The Streamlit app is **not** exposed to the internet.
- [ ] `PROFILOCK_ALLOW_REMOTE_CLIENTS=false` (the default). Only change it behind an authenticated network.
- [ ] Meta webhook callback URL uses HTTPS and the new verify token.

## 3. Application settings
- [ ] `PROFILOCK_FACE_THRESHOLD` chosen from measured accuracy on your own cameras (default 0.42, floor 0.363) (verify).
- [ ] `PROFILOCK_SESSION_MAX_SECONDS` set to a value you accept (default 1800).
- [ ] `PROFILOCK_DEMO_USER_PASSWORD` is empty in production (no demo account).
- [ ] Debug features are off: `showErrorDetails = "none"` and `gatherUsageStats = false` (set in config.toml).
- [ ] WhatsApp message templates are approved by Meta and match the names in `.env`.

## 4. Host and storage
- [ ] The `data/` folder is readable only by the service account (Windows: remove inherited ACLs and grant only that account; Linux: the app sets `chmod 600` on the database) (verify).
- [ ] Disk encryption is on (BitLocker, FileVault or LUKS).
- [ ] OS and Python are patched; run as a non-administrator account.
- [ ] No snapshots or databases are copied into Git, chat tools or screenshots.

## 5. Backup and recovery
- [ ] Back up the whole `data/` folder while the app is stopped, **or** use SQLite's online backup (`sqlite3 profilock.db ".backup backup.db"`). Copying only the `.db` file while the app runs can miss data in the `-wal` file.
- [ ] Encrypt backups and store them off the machine. Backups contain encrypted face templates and incident records.
- [ ] Apply the same retention to backups as to live data. Snapshot images expire after `PROFILOCK_SNAPSHOT_RETENTION_DAYS`, but older backups still hold them until they are deleted.
- [ ] Practise a restore on a spare machine and confirm login works (verify). **Untested in this audit.**

## 6. Monitoring and maintenance
- [ ] `log.txt` is monitored; it records failed logins, lockouts, privacy events and re-enrolments (no passwords or biometric data).
- [ ] Re-run `pip-audit -r constraints.txt` at least monthly and after every dependency change.
- [ ] CI runs `python -m pytest`, `bandit -r app.py profilock_alerts profilock_security` and Semgrep.
- [ ] Re-test (or re-audit) after any change to auth, camera, storage or WhatsApp code.

## 7. Privacy and compliance
- [ ] Users are told what is captured (face template, intruder snapshots, WhatsApp number) and consent to it.
- [ ] A process exists to delete a user's face template, snapshots and WhatsApp link on request.
- [ ] A retention period is defined for incident records (not enforced by the code today).
- [ ] The demo uses fictional banking data only. A real banking deployment needs a new audit.

## 8. Known limitations to communicate
- Liveness is a head-turn check, **not** presentation-attack detection. Video replay and masks can pass.
- Protection applies to ProfileLock's own page only, not the operating system, other windows or notifications.
