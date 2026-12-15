<div align="center">

# 🔐 ProfiLock

### Banking Made Smarter. Security Made Stronger.

Real-time shoulder-surfing defence for web banking: face login with liveness, an auto-hiding privacy lock, encrypted incident snapshots and opt-in WhatsApp alerts.

![Python](https://img.shields.io/badge/Python-3.12%2B-1769AA?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![OpenCV](https://img.shields.io/badge/Vision-OpenCV-5C3EE8?logo=opencv&logoColor=white)
![Tests](https://img.shields.io/badge/tests-106%20passed-2EA44F)
![pip-audit](https://img.shields.io/badge/pip--audit-no%20known%20vulns-2EA44F)
![Status](https://img.shields.io/badge/status-prototype-F0A500)

</div>

> ⚠️ **Prototype with fictional banking data only.**
> Liveness is a head-turn check, **not** certified presentation-attack detection. Protection covers this app's own page only, not the whole screen or the operating system. Read [Limitations](#-limitations) and the [Security Audit Report](SECURITY_AUDIT_REPORT.md) before relying on it for anything.

<!-- Add a screenshot or GIF of the privacy-lock overlay here (fictional data only):
![ProfiLock privacy lock](docs/privacy-lock.gif)
-->

---

## 📑 Table of contents

- [What is ProfiLock?](#-what-is-profilock)
- [Features](#-features)
- [How it works](#-how-it-works)
- [Tech stack](#-tech-stack)
- [Quick start](#-quick-start)
- [WhatsApp alerts setup](#-whatsapp-alerts-setup)
- [Configuration](#-configuration)
- [Testing](#-testing)
- [Security](#-security)
- [Limitations](#-limitations)
- [Project structure](#-project-structure)
- [Team](#-team)
- [License](#-license)

---

## 🛡️ What is ProfiLock?

**Shoulder surfing** is when someone nearby watches your screen while you use sensitive information, such as internet banking. ProfiLock is a prototype banking interface that checks who is in front of the screen using the webcam, and **hides sensitive content the moment someone else appears** or the verified user is no longer there.

It began as a real-time shoulder-surfing detector (Haar Cascade face counting with alerts) and was extended into a full authenticated banking prototype with face verification, liveness, a privacy lock, incident recording and WhatsApp notifications.

---

## ✨ Features

### 🔑 Authentication
- **Three-layer login:** password (Argon2id) → live face match → head-turn liveness (turn one way and back)
- **One-time face enrolment** with 10 samples, stored as an encrypted template (no raw photo files)
- **Password-gated re-enrolment** that must match the existing face
- **Escalating lockout** after failed attempts (1, 2, 4 … up to 60 minutes)
- Absolute **session lifetime** (default 30 minutes) and a fresh session ID on every login

### 👁️ Real-time privacy protection
Banking content is replaced by a **"Your Privacy Is Protected"** overlay when:

| Trigger | Meaning |
|---|---|
| Multiple faces detected | An additional person is near the screen |
| Primary user not detected | The verified user left the frame |
| Face covered / partially visible | Identity cannot be reliably checked |
| Identity not verified | The face does not match the account holder |
| Camera blocked, frozen or interrupted | Monitoring is not possible, so the screen stays locked |

- Content returns only after **safe conditions plus fresh liveness verification**
- Configurable restore cooldown (1–10 s) and optional alert tone
- **Auto-logout** after 60 seconds away from the screen
- While locked, match scores and notification text are withheld and settings are unavailable

### 🚨 Incident recording and alerts
- **One incident per continuous extra-face episode**, with user ID, session ID, UTC timestamp, face count and an encrypted JPEG snapshot
- The detector re-arms after 2 seconds of clear frames
- **Security Center** shows live monitoring status and incident history
- **Opt-in WhatsApp alerts** (Meta Cloud API) verified by a one-time code
- Separate consent for snapshot sharing, reply **STOP** or use **Disconnect WhatsApp** at any time
- Per-user cooldown, durable retry queue and delivery tracking (Queued → Accepted → Sent → Delivered → Read)
- Snapshots expire automatically (default 7 days)

### 🏦 Banking simulation
Overview · My Accounts · Fund Transfer (IMPS / NEFT / UPI) · Payments · Beneficiaries · Transaction History · Account Statements (CSV export) · Cards · Services · Notifications · Settings · Light and dark theme

---

## ⚙️ How it works

```
Webcam
  → YuNet face detection
  → SFace recognition (cosine similarity vs. enrolled template)
  → Privacy-lock state machine
  → Hide / restore banking content
  → Incident gate (one per episode)
  → Encrypted snapshot in SQLite
  → Alert service → WhatsApp Cloud API
  → Security Center
```

The webcam is read by the machine running Streamlit, so **the camera belongs to the server, not the browser**. Remote browsers are refused by default.

---

## 🧰 Tech stack

| Layer | Technology |
|---|---|
| UI | Streamlit |
| Computer vision | OpenCV, YuNet (detection), SFace (recognition), ONNX models |
| Storage | SQLite (WAL), Fernet-encrypted face templates and snapshots |
| Passwords | Argon2id (legacy PBKDF2 hashes verified, then upgraded) |
| Alerts | Starlette companion service, Meta WhatsApp Cloud API, HMAC-verified webhooks |
| Testing and scanning | pytest, Streamlit `AppTest`, Bandit, Semgrep, pip-audit |

---

## 🚀 Quick start

**Requirements:** Python 3.12+ and a webcam.

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
.venv\Scripts\activate              # Linux/macOS: source .venv/bin/activate

# 2. Install pinned dependencies
pip install -r requirements.txt -c constraints.txt

# 3. Create your local environment file
copy .env.example .env              # Linux/macOS: cp .env.example .env

# 4. Run the app (localhost only)
python -m streamlit run app.py --server.address 127.0.0.1
```

Open **http://127.0.0.1:8501**, register an account, enrol your face and sign in.

Local detection and incident recording work **without** any Meta setup. Use `PROFILOCK_CAMERA` in `.env` if your camera is not index `0`.

**Windows shortcut:** `start_demo.ps1` starts both the alert service and the app (it reads `.env` and contains no secrets).

---

## 💬 WhatsApp alerts setup

WhatsApp alerts are optional and disabled by default (`PROFILOCK_WHATSAPP_ENABLED=false`).

1. Create a Meta app and WhatsApp Business Account, then get your phone number ID, WABA ID and a token
2. Get two **Utility** templates approved: `profilock_security_alert` (text) and optionally `profilock_security_alert_image` (image)
3. Fill in the Meta values in `.env`, then set `PROFILOCK_WHATSAPP_ENABLED=true`
4. Run the companion service:

   ```bash
   python alert_service.py --host 127.0.0.1 --port 8000
   ```

5. Route public HTTPS for `/webhooks/whatsapp` to port 8000 and register the webhook in the Meta dashboard
6. In ProfiLock, open **Settings → WhatsApp security alerts** and verify your number

📖 Full step-by-step guide: **[SETUP.md](SETUP.md)**

---

## 🔧 Configuration

Key settings in `.env` (see [`.env.example`](.env.example) for all of them):

| Variable | Default | Purpose |
|---|---|---|
| `PROFILOCK_ENV` | `development` | `production` refuses to start without two distinct Fernet keys |
| `PROFILOCK_FACE_THRESHOLD` | `0.42` | Minimum cosine similarity (floor 0.363, max 0.70); users can only make it stricter |
| `PROFILOCK_SESSION_MAX_SECONDS` | `1800` | Absolute session lifetime (300–43200) |
| `PROFILOCK_SNAPSHOT_RETENTION_DAYS` | `7` | Days before encrypted snapshots expire |
| `PROFILOCK_ALERT_COOLDOWN_SECONDS` | `120` | Minimum gap between WhatsApp messages per user |
| `PROFILOCK_ALERT_MAX_ATTEMPTS` | `5` | Retry limit for a failed alert |
| `PROFILOCK_ALLOW_REMOTE_CLIENTS` | `false` | Keep `false` unless behind an authenticated network |
| `PROFILOCK_DEMO_USER_PASSWORD` | *(empty)* | Optional demo account; none is created when blank |

---

## 🧪 Testing

```bash
pip install -r requirements-dev.txt
python -m pytest
```

| Suite | Tests | Covers |
|---|---|---|
| `test_security_app.py` | 31 | Login, lockout, wrong face, photo and photo-swap attacks, privacy lock |
| `test_security_unit.py` | 39 | Passwords, liveness, thresholds, injection handling, webhooks |
| `test_alerts.py` | 25 | Retries, duplicates, consent, status handling, expiry |
| `test_regression.py` | 10 | Registration validation, enrolment, all pages in light and dark |
| `test_streamlit.py` | 1 | End-to-end banking and snapshot flow |

**Result: 106 passed.** Static analysis: Bandit 0 medium findings, pip-audit reports no known vulnerabilities on the 12 pinned packages. Full details: [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md).

---

## 🔒 Security

- Streamlit is bound to `127.0.0.1`, with XSRF protection on and error details hidden
- Face templates and snapshots are Fernet-encrypted; **production mode requires keys from the environment**
- Webhook payloads are HMAC-verified and responses carry strict security headers
- CSV exports neutralise spreadsheet formula injection; logs are sanitised
- The privacy lock fails closed: if the camera or detector fails, content stays hidden

> **Never commit or share** `.env`, `data/` or key files. Rotate any Meta token or app secret that has ever been shared, and follow the **[Deployment Security Checklist](DEPLOYMENT_SECURITY_CHECKLIST.md)** before exposing anything beyond your own machine.

---

## ⚠️ Limitations

- Video replay or a realistic 3D mask can pass the head-turn liveness check
- Protection applies to ProfiLock's own page only, not other windows, notifications or the OS
- Face-recognition accuracy (false accept and reject rates) has not been measured on a dataset; tune the threshold on your own cameras
- Incident-record retention is not enforced by the code
- Credential rotation, Windows folder ACLs, the model-download path, backup restore and the full re-enrolment UI path were **not tested** in the audit
- The banking data is simulated. A real banking deployment needs a new audit

---

## 📁 Project structure

```
ProfileLock/
├── app.py                      # Streamlit app: UI, login, privacy lock
├── alert_service.py            # WhatsApp alert worker and webhook
├── profilock_security/         # passwords, liveness, policy
├── profilock_alerts/           # config, detection, store, webhook, whatsapp
├── models/                     # YuNet and SFace ONNX models
├── tests/                      # 106 automated tests
├── test-results/               # Bandit, Semgrep, pip-audit, pytest output
├── .streamlit/config.toml      # hardened Streamlit settings
├── .env.example                # configuration template (no secrets)
├── requirements.txt            # dependencies
├── constraints.txt             # tested version pins
├── requirements-dev.txt        # test and scan tools
├── start_demo.ps1              # Windows launcher
├── SETUP.md                    # WhatsApp and deployment guide
├── SECURITY_AUDIT_REPORT.md    # findings, fixes and test results
└── DEPLOYMENT_SECURITY_CHECKLIST.md
```

---

## 👥 Team

**Tech Trojans**

- Lakshya Bhatodra
- Aastha Rathore
- Ashmit Yadav
- Anisha Bairagi
- Khushi Chouhan

---

## 📄 License

No license has been chosen yet. Add a `LICENSE` file (for example MIT) before publishing. If you redistribute the bundled YuNet and SFace ONNX models, check their upstream OpenCV Zoo licenses.
