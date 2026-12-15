# ProfiLock

> **Security hardening release.** Read [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md) for findings, fixes, test
> results and remaining risks, and [DEPLOYMENT_SECURITY_CHECKLIST.md](DEPLOYMENT_SECURITY_CHECKLIST.md) before deploying.
> Liveness is a head-turn check, **not** certified presentation-attack detection. Protection covers this app's own
> page only, not the whole screen. Never commit or zip `.env`, `data/` or key files.

Quick start (local only):

```
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt -c constraints.txt
copy .env.example .env             # then fill in your own values
python -m streamlit run app.py
```

Run the security and regression tests: `pip install -r requirements-dev.txt` then `python -m pytest`.

Run the existing Streamlit banking app with `python -m streamlit run app.py`.
The [WhatsApp setup and deployment guide](SETUP.md) covers the additive database
upgrade, Meta configuration, automated tests and the companion alert service.
The [environment template](.env.example) starts with local security recording enabled.

## Original Real-Time Shoulder Surfing Detection System

DHANANJAY is a computer vision-based prototype that detects additional people around a user and raises a potential shoulder-surfing alert.

### Features

- Real-time webcam monitoring
- Face detection using OpenCV
- Face count monitoring
- Threat status indication
- Visual alerts
- Audible alarm
- Activity logging
- Streamlit dashboard

### Tech Stack

- Python
- OpenCV
- Streamlit
- Haar Cascade
- Pygame

### How It Works

Webcam
→ Face Detection
→ Face Count Analysis
→ Threat Status
→ Alert
→ Activity Logging

### Future Scope

- Person tracking
- Head orientation detection
- Risk scoring
- Smarter threat detection
- Automatic privacy mode

### Team

**Tech Trojans**

- Lakshya Bhatodra
- Aastha Rathore
- Ashmit Yadav
- Anisha Bairagi
- Khushi Chouhan
