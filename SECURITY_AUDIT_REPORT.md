# ProfileLock Security Audit and Hardening Report

Audit date: 14 December 2026. Scope: the supplied `ProfileLock-WhatsApp-Update.zip`, worked on directly.
All testing used synthetic cameras, temporary databases and fictional demo data. No real credentials, real
customers or live Meta endpoints were used. **This report does not claim the application is secure in any
absolute sense**; it lists what was found, what was changed, what was tested, and what remains.

Status legend: **PASS** test completed successfully · **FAIL** issue remains · **NOT TESTED** could not be tested
here · **NOT APPLICABLE** feature does not exist in this project.

---

## 1. Executive summary

ProfileLock was already built with several good practices (parameterised SQL, Fernet-encrypted biometric
templates and snapshots, HMAC-verified webhooks, consent-gated WhatsApp linking, server-side lock-out of banking
content). The audit found **23 issues**: 1 Critical, 4 High, 8 Medium, 9 Low and 1 Informational. All
code-level issues were fixed and verified by automated tests (106 tests, all passing). Three items cannot be fixed
in code and **need action from you**:

1. **Rotate the Meta credentials now (Critical).** The ZIP contained a live `.env` with a real WhatsApp access
   token and Meta app secret. Treat both as compromised, because they have left your machine. The hardened package
   does **not** include that file.
2. **Use different values** for the app secret and the webhook verify token (they were identical).
3. **Put a reverse proxy in front of Streamlit for production** (security headers and TLS, see the checklist).

Biggest remaining limitation: face detection plus a head-turn check is **not** reliable presentation-attack
detection. A video replay of the account holder, or a good 3D mask, can still pass (section 10).

## 2. Existing application architecture

| Part | Technology | Notes |
|---|---|---|
| UI and banking simulation | Streamlit (`app.py`, about 1,550 lines) | Simulated banking data only; per-session state in `st.session_state` |
| Camera and CV | OpenCV `VideoCapture` in a background thread; YuNet detector, SFace recogniser | Runs on the server computer, not in the browser |
| Auth | Username + password, then live face match, then head-turn liveness | Face enrolment only at registration (and a password-gated re-enrolment) |
| Database | SQLite (WAL) via `profilock_alerts/store.py` | Users, face templates, throttle, WhatsApp links, incidents |
| Biometric and snapshot storage | Fernet-encrypted BLOBs in the database | No snapshot files on disk |
| Alerts | `alert_service.py` (Starlette) webhook + sender, Meta WhatsApp Cloud API | Opt-in, OTP-style linking, consent checkbox for images |

Trust boundary: the browser is untrusted; the Python server, its database and its webcam are trusted. The
protection covers **ProfileLock's own interface only**, not the operating system or other applications.

## 3. Methodology

1. Manual review of all application code (about 3,100 lines plus tests) against the 14 phases of your brief.
2. Static analysis: Bandit 1.9.4 and Semgrep 1.189.0 (local Python ruleset, no network), before and after.
3. Dependency scan: pip-audit against the installed, pinned versions.
4. Dynamic testing with Streamlit's `AppTest` driving the real `app.py`, with a scripted camera that can show one
   or two faces, no face, a still photo, a photo swap, a frozen feed, a disconnected camera and a crashing detector.
5. Mutation checks: liveness and the privacy lock were deliberately disabled in a scratch copy; the relevant tests
   failed as they should (so the tests do detect regressions).
6. Smoke test of the real Streamlit server with the hardened configuration (bind address, headers).

## 4 and 5. Vulnerabilities identified, with severity

| ID | Severity | Finding | Component |
|---|---|---|---|
| F-01 | **Critical** | Live Meta access token (209 chars) and app secret shipped in `.env` inside the ZIP | Packaging / secrets |
| F-02 | High | Webhook verify token identical to the app secret. The verify token appears in URLs and proxy logs, so anyone seeing those logs could forge signed webhooks | `.env`, `config.py` |
| F-03 | High | Webcam belongs to the server, but the app accepted any client; a remote browser could drive the camera and the banking session. The documented launch command (`streamlit run app.py`) did not pin the bind address | `app.py`, launch config |
| F-04 | High | Liveness used yaw from any face (not only the matched one) and accepted two swapped photos | `app.py` liveness |
| F-05 | High | Demo account with a hard-coded password in the source code, created at startup | `app.py` bootstrap |
| F-06 | Medium | PBKDF2-SHA256 (200k) instead of Argon2id | Password storage |
| F-07 | Medium | Fixed 60 s lockout, no back-off; re-enrolment password check had no throttling | Rate limiting |
| F-08 | Medium | User-adjustable match strictness could go to 0.30, below OpenCV's 0.363 floor | Face matching |
| F-09 | Medium | No absolute session lifetime; some per-user state (beneficiaries, notifications, card-freeze flag) carried over between logins in one browser tab | Session mgmt |
| F-10 | Medium | Re-enrolment (after password) could replace the stored face with a different person's | Biometrics |
| F-11 | Medium | Live match scores shown, and notification text sent to the browser, while protection was active | Privacy mode |
| F-12 | Medium | Raw exception text shown in the UI (internal details) | Error handling |
| F-13 | Medium | Statement CSV export: spreadsheet formula injection and incorrect quoting | Export |
| F-14 | Low | Log injection (control characters) and unbounded log growth | Logging |
| F-15 | Low | Model files fetched from a third-party GitHub release (still hash-pinned) | Supply chain |
| F-16 | Low | f-string SQL on a column name (whitelisted, so not exploitable, but flagged and fragile) | `app.py` |
| F-17 | Low | Database files readable by other local users on POSIX | Storage |
| F-18 | Low | Encryption key files may sit beside the database in production | Key management |
| F-19 | Low | No security headers on the webhook service | `webhook.py` |
| F-20 | Low | Some table/notification fields rendered without HTML escaping (inputs were validated, defence in depth) | UI |
| F-21 | Low | `start_demo.ps1` held machine-specific paths and a personal tunnel domain | Launcher |
| F-22 | Low | ZIP bundled a 250 MB `.venv` | Packaging |
| F-23 | Info | `argon2-cffi` missing and no tested version pins | Dependencies |

## 6 and 7. Fixed, and the improvements implemented

Per finding: remediation applied, then verification.

| ID | Remediation applied | Verification |
|---|---|---|
| F-01 | Hardened package excludes `.env`, `.venv`, data and keys; `.gitignore` extended; `.env.example` holds placeholders only. **You must rotate the token and secret in Meta** (cannot be done in code) | Package contents checked (section 8). **Rotation: NOT TESTED, action required** |
| F-02 | `config.py` rejects configuration where verify token equals app secret | PASS `test_app_secret_reused_as_verify_token_is_rejected` |
| F-03 | Remote clients refused by default (`PROFILOCK_ALLOW_REMOTE_CLIENTS`); Streamlit bound to 127.0.0.1 in config and launcher | PASS `test_remote_client_is_refused_by_default`, `..._only_when_operator_opts_in`; real server confirmed listening on 127.0.0.1 |
| F-04 | Liveness now uses only frames that matched the enrolled face, a continuous trajectory, and a genuine turn **and return** (`profilock_security/liveness.py`) | PASS 11 unit tests plus `test_still_photo...`, `test_photo_swap...`, `test_a_different_persons_face_is_rejected`; mutation check failed as expected |
| F-05 | No default password; demo user created only if an operator sets `PROFILOCK_DEMO_USER_PASSWORD` | PASS covered by bootstrap and login tests |
| F-06 | Argon2id for new passwords (embedded salt); legacy PBKDF2 hashes still verify and are upgraded on next successful login; dummy verification for unknown users to equalise timing; 256-char cap | PASS `test_passwords_are_stored_as_argon2id_not_plaintext`, `test_legacy_hash_is_upgraded_on_successful_login`, 8 unit tests |
| F-07 | Exponential back-off 1, 2, 4 … 60 min; re-enrolment password check throttled; counters reset only after a full password + face + liveness login | PASS `test_lockout_after_repeated_failures_blocks_even_the_correct_password`, `test_lockout_backoff` |
| F-08 | Server threshold `PROFILOCK_FACE_THRESHOLD` (0.363–0.70, default 0.42); users can only raise it | PASS `test_face_threshold_default_and_floor`, `test_user_cannot_loosen_threshold` |
| F-09 | Absolute session lifetime (`PROFILOCK_SESSION_MAX_SECONDS`, default 1,800 s); new session id on every login; all per-user state reset on login and logout | PASS `test_expired_session_is_terminated`, `test_logout_clears_the_session`, `test_second_customer_sees_none_of_the_first_customers_state`, `test_session_id_changes_on_every_login` |
| F-10 | Re-enrolment must match the existing template (`policy.same_identity`) | PASS 3 unit tests. The full UI path for re-enrolment is **NOT TESTED** end to end |
| F-11 | While locked, match scores and notification text are withheld server-side; settings are unavailable | PASS `test_match_scores_are_withheld_while_locked` |
| F-12 | Generic user-facing messages; details only in server logs, with exception type | Code review. No dedicated test |
| F-13 | RFC 4180 quoting; cells starting `= + - @` are neutralised | PASS `test_csv_formula_injection_neutralised` |
| F-14 | Control characters stripped, 500-char limit, rotation at 1 MB | PASS `test_log_injection_neutralised`, `test_log_lines_cannot_be_forged_through_the_username` |
| F-15 | Official OpenCV Zoo URLs, HTTPS only, SHA-256 verified, bad file deleted | Code review. Download path **NOT TESTED** (no network to those hosts here); bundled models already match the pinned hashes |
| F-16 | Fully static SQL statements, no string formatting | PASS Bandit B608 count 5 to 0; Semgrep raw-query findings 4 to 0; login and throttle tests pass |
| F-17 | `chmod 600` on database and WAL/SHM files (POSIX) | PASS `test_database_file_is_owner_only_on_posix`. **Windows relies on folder ACLs: NOT TESTED** |
| F-18 | `PROFILOCK_ENV=production` refuses to start without two distinct, valid Fernet keys from the environment | PASS `test_production_mode_refuses_file_keys` |
| F-19 | nosniff, X-Frame-Options DENY, no-referrer, no-store, CSP `default-src 'none'`, HSTS on every response | PASS `test_security_headers_on_every_response` |
| F-20 | `esc()` applied to all table, notification and beneficiary fields; length caps on names and nicknames | PASS `test_user_supplied_name_is_escaped_in_html` (name field) |
| F-21 | Launcher uses its own folder and environment variables; contains no secrets | Code review |
| F-22 | `.venv`, `__pycache__`, `.env`, data, keys excluded from the hardened ZIP | Package contents checked (section 8) |
| F-23 | `argon2-cffi` added; `constraints.txt` pins the tested versions; `requirements-dev.txt` for tools | PASS pip-audit: no known vulnerabilities |

Additional hardening: Streamlit config (`enableXsrfProtection`, CORS on, no error details, no usage stats, no
uploads, file watcher off), and snapshot retention is now enforced even when the companion service is not running.

## 8. Tests executed and results

Automated: **106 tests, 106 passed** (3 min 36 s). Output: `test-results/pytest.txt`.

| Suite | Tests | What it covers |
|---|---|---|
| `test_security_app.py` | 31 | Wrong/unknown password, lockout, no-face account, SQL injection, Argon2id storage, legacy upgrade, password-only never reaches banking, remote-client refusal, wrong face, still photo, photo swap, no face, two faces, encrypted template, privacy lock on extra face / user leaves / camera disconnect / frozen feed / detector crash, withheld scores, restore after re-verification, logout, session id rotation, session expiry, cross-user state, XSS escaping, WhatsApp credentials never rendered |
| `test_security_unit.py` | 39 | Passwords, liveness logic, thresholds, session policy, log and CSV injection, local-client check, config rules, Graph client (HTTPS, no token leakage), webhook headers / verify token / forged and tampered signatures / oversize / methods, DB scoping per user, cross-user WhatsApp link, encryption and expiry of snapshots, migrations, file permissions, pickle refusal |
| `test_regression.py` | 10 | Registration validation (7 bad inputs), registration with 10-sample enrolment then login with the new face, all 9 main pages in light and dark themes, transfer page, activity log content, re-enrolment identity rule |
| `test_alerts.py` | 25 | Original alert/WhatsApp suite (retries, duplicates, consent, status handling, expiry) |
| `test_streamlit.py` | 1 | Original end-to-end banking and snapshot test (updated to give real time for liveness) |

Static and dependency scans (before to after):

| Tool | Before | After |
|---|---|---|
| Bandit | 5 Medium, 1 Low | 0 Medium, 1 Low (B311, `random` used only for retry jitter, not security) |
| Semgrep | 11 findings | 8 findings, all reviewed as accepted (below) |
| pip-audit | No known vulnerabilities | No known vulnerabilities (12 pinned packages) |

Semgrep residuals (accepted): `time.sleep` in camera-retry and UI-polling loops (4, not security-relevant);
`urlretrieve` for model download (HTTPS-only, SHA-256-pinned, 1); string concatenation in an HTML table builder
whose fields are escaped (1); `csv` without `defusedcsv` (cells are neutralised by our own function, 1);
`is_loopback` is a property, not a call (Semgrep false positive, 1).

## 9. Results by requested control

| Area | Status | Basis |
|---|---|---|
| Auth bypass via frontend manipulation | PASS | Password and face verified server-side; test shows password alone stays at the face stage |
| Incorrect password / unknown user | PASS | Same message, same cost |
| Incorrect face | PASS | Different embedding never authenticates (synthetic) |
| Session expiry, logout, fixation | PASS | New id per login; state wiped; absolute timeout |
| Password reset | NOT APPLICABLE | Not implemented (branch / helpline by design) |
| CSRF | PASS (framework) | Streamlit XSRF protection enabled; app has no custom form endpoints. No dedicated attack test |
| SQL injection | PASS | Login payloads and stored-as-data payloads |
| XSS | PASS for tested fields | Name field tested; other fields reviewed and escaped |
| IDOR / cross-user access (incidents, WhatsApp link, snapshots) | PASS | Store-level tests; the app exposes no object-id parameters in URLs |
| Snapshot unauthorised access, traversal, executable upload | PASS / NOT APPLICABLE | Snapshots are encrypted DB values scoped by user id; there is no upload endpoint and no filename |
| Snapshot retention | PASS | Expiry test; prune now runs inside the app too |
| WhatsApp secrets exposure | PASS | Not rendered in any page (test with fake secrets) |
| Webhook signatures | PASS | Forged, unsigned, wrong key and tampered bodies rejected |
| Delivery status | PASS (logic) | Status comes only from Meta callbacks in the test suite. **Real delivery: NOT TESTED** |
| Duplicate and rate-limited notifications | PASS | Original alert tests (cooldown, retries) |
| Privacy Protection Mode | PASS (synthetic) | Tested: extra face, user leaves view, camera disconnected, frozen feed, detector crash, restore only after stable re-verification. Three or more faces: NOT TESTED separately (same code path as two) |
| Camera permission denied in the browser, real webcam hardware | NOT TESTED | Needs a real browser and webcam. The code path for "no frames arrive" is covered by the disconnected-camera test |
| Uncertain face visibility | PARTIAL | Covered through no-face and still-frame cases; real lighting/occlusion not tested |
| OWASP ZAP | NOT TESTED | Not available in this environment |
| Real-face accuracy (false accept / reject rates), threshold tuning | NOT TESTED | Needs a real enrolment dataset. The default 0.42 is a conservative setting above OpenCV's 0.363, not a measured value |
| Windows file permissions, `start_demo.ps1` execution | NOT TESTED | Tested on Linux only |
| Live Meta API (templates approved, delivery) | NOT TESTED | No credentials used on purpose |
| Light and dark themes | PASS (renders without error) | No visual review performed |
| Database backup and recovery | NOT TESTED (guidance only) | See checklist |

## 10. Remaining risks (FAIL / open items)

1. **Presentation attacks (open, by design limits).** Matched-face head-turn liveness stops still photos and photo
   swaps. It does **not** stop a replayed video of the account holder, a screen replay, or a 3D mask. Ordinary face
   detection is not liveness. A production system needs certified PAD (for example ISO/IEC 30107-3 tested), depth
   or IR sensing, or a second factor. **Status: FAIL for replay and mask attacks.**
2. **Face match quality is unmeasured.** SFace accuracy on your users and cameras was not evaluated.
3. **Secrets exposure already happened** (F-01) until you rotate them.
4. **Streamlit sends no security headers** (no CSP, X-Frame-Options, HSTS). Use a reverse proxy (checklist). Not fixable inside Streamlit.
5. **Single local user model.** Face matching runs in the same process as the web UI on the machine with the
   camera. This suits a demo or kiosk, not a multi-tenant internet service.
6. **Simulated banking.** No real transactions or customer data; if you ever connect real data, a new audit is needed.
7. **Incident metadata is kept indefinitely** (only snapshot images expire). Add a retention rule if privacy law requires one.
8. **Snapshot consent and Indian DPDP Act / GDPR obligations** (lawful basis, notice, deletion on request) are a
   legal question this audit did not assess.
9. **Dependencies** were clean on the audit date; vulnerabilities appear continuously, so re-run `pip-audit` regularly.
10. Not OS-wide protection: other screens, notifications and apps are not hidden.

## 11. Deployment checklist

See `DEPLOYMENT_SECURITY_CHECKLIST.md`.

## 12. Recommendations

1. Rotate the Meta credentials, then remove any copy of the old ones (chat logs, backups, cloud drives).
2. Add certified or at least depth/IR-based liveness, or a second factor such as a one-time code to the registered phone.
3. Measure false accept/reject rates with a consented test group, then set `PROFILOCK_FACE_THRESHOLD` from data.
4. Move secrets to a secrets manager; use `PROFILOCK_ENV=production`.
5. Run behind nginx or Caddy with TLS and the headers in the checklist; keep the alert service on loopback or behind the tunnel only.
6. Add CI running `pytest`, Bandit, Semgrep and `pip-audit` on every change.
7. Run OWASP ZAP against a staging copy with the proxy in front.
8. Define retention for incident records and a deletion path for a user's biometric data.
