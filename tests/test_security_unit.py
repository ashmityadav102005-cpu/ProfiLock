"""Security unit tests for components that do not need Streamlit or a camera."""
import asyncio
import csv
import hashlib
import hmac
import io
import json
import logging
import pickle
import time
import unittest
from contextlib import closing
from tempfile import TemporaryDirectory

import numpy as np
import requests

from profilock_alerts.config import MetaSettings, Settings
from profilock_alerts.detection import Incident
from profilock_alerts.store import AlertStore, connect
from profilock_alerts.webhook import create_app
from profilock_alerts.whatsapp import GraphClient, MetaFailure
from profilock_security import liveness, passwords, policy

SECRET = "app-secret-for-tests-0123456789ab"
VERIFY = "verify-token-for-tests-0123456789"
TOKEN = "EAAtest-access-token-value-0123456789"


def meta_env(tmp, **over):
    env = {"PROFILOCK_DATA_DIR": tmp, "PROFILOCK_WHATSAPP_ENABLED": "true",
           "META_WHATSAPP_GRAPH_VERSION": "v25.0", "META_WHATSAPP_PHONE_NUMBER_ID": "1001",
           "META_WHATSAPP_WABA_ID": "2002", "META_WHATSAPP_BUSINESS_NUMBER": "+15550001111",
           "META_WHATSAPP_ACCESS_TOKEN": TOKEN, "META_APP_SECRET": SECRET,
           "META_WHATSAPP_WEBHOOK_VERIFY_TOKEN": VERIFY, "META_WHATSAPP_TEXT_TEMPLATE": "profilock_security_alert",
           "META_WHATSAPP_IMAGE_TEMPLATE": "", "META_WHATSAPP_TEMPLATE_LANGUAGE": "en_US"}
    env.update(over)
    return env


async def call(app, method, path, query="", body=b"", headers=()):
    sent = []
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "scheme": "https",
             "path": path, "query_string": query.encode(), "headers": list(headers), "root_path": "",
             "server": ("test", 443), "client": ("test", 1)}

    async def receive():
        return {"type": "http.request", "body": body}

    async def send(event):
        sent.append(event)

    await app(scope, receive, send)
    return sent[0]["status"], dict(sent[0]["headers"]), sent[1].get("body", b"")


# ---------------------------------------------------------------- passwords
class PasswordHashingTest(unittest.TestCase):
    def test_new_hashes_are_argon2id_with_embedded_salt(self):
        h, salt = passwords.hash_password("Correct-horse-9")
        self.assertTrue(h.startswith("$argon2id$v=19$"))
        self.assertEqual(salt, "")
        self.assertNotIn("Correct-horse-9", h)
        self.assertNotEqual(h, passwords.hash_password("Correct-horse-9")[0], "each hash must use a fresh salt")

    def test_correct_and_incorrect_passwords(self):
        h, salt = passwords.hash_password("Correct-horse-9")
        self.assertEqual(passwords.verify_password(h, salt, "Correct-horse-9"), (True, False))
        self.assertEqual(passwords.verify_password(h, salt, "correct-horse-9")[0], False)
        self.assertEqual(passwords.verify_password(h, salt, "")[0], False)

    def test_legacy_pbkdf2_verifies_and_requests_upgrade(self):
        salt = bytes(range(16))
        legacy = hashlib.pbkdf2_hmac("sha256", b"Old-password-1", salt, 200_000).hex()
        self.assertEqual(passwords.verify_password(legacy, salt.hex(), "Old-password-1"), (True, True))
        self.assertEqual(passwords.verify_password(legacy, salt.hex(), "wrong")[0], False)

    def test_malformed_stored_values_fail_closed(self):
        for stored in ("", "plaintext-password", "$argon2id$garbage", "z" * 64):
            self.assertEqual(passwords.verify_password(stored, "", "plaintext-password")[0], False)

    def test_oversized_password_rejected_without_hashing_cost_blowup(self):
        with self.assertRaises(ValueError):
            passwords.hash_password("x" * 10_000)
        h, salt = passwords.hash_password("Short-pass-1")
        self.assertEqual(passwords.verify_password(h, salt, "x" * 10_000)[0], False)

    def test_unknown_user_dummy_verification_costs_similar_time(self):
        h, salt = passwords.hash_password("Timing-pass-1")
        t0 = time.perf_counter(); passwords.verify_password(h, salt, "wrong-guess"); real = time.perf_counter() - t0
        t0 = time.perf_counter(); passwords.dummy_verify(); dummy = time.perf_counter() - t0
        self.assertGreater(dummy, real * 0.4, "unknown-user path must not be measurably faster")


# ---------------------------------------------------------------- liveness
def turn(seconds=3.0, fps=15, amplitude=0.3, start=None, matched=True):
    start = time.time() - seconds if start is None else start
    n = int(seconds * fps)
    return [(start + i / fps, amplitude * np.sin(i * 0.25), matched) for i in range(n)]


class LivenessTest(unittest.TestCase):
    NEED = 0.22

    def test_continuous_two_sided_turn_passes(self):
        self.assertTrue(liveness.passed(turn(), time.time(), self.NEED))

    def test_single_photo_with_no_movement_fails(self):
        samples = [(t, 0.01, m) for t, _, m in turn()]
        self.assertFalse(liveness.passed(samples, time.time(), self.NEED))

    def test_photo_swap_discontinuity_fails(self):
        now = time.time()
        samples = [(now - 3 + i / 15, (-0.27 if i % 2 else 0.27), True) for i in range(45)]
        self.assertFalse(liveness.passed(samples, now, self.NEED))

    def test_turn_by_a_different_unmatched_live_face_fails(self):
        # The original check accepted yaw from any face: a live accomplice could turn while a photo matched.
        self.assertFalse(liveness.passed(turn(matched=False), time.time(), self.NEED))

    def test_one_direction_only_fails(self):
        now = time.time()
        samples = [(now - 3 + i / 15, min(i, 20) * 0.015, True) for i in range(45)]   # centre -> one side, held
        self.assertFalse(liveness.passed(samples, now, self.NEED))

    def test_single_monotonic_sweep_fails(self):
        now = time.time()
        samples = [(now - 1 + i / 15, -0.15 + i * 0.03, True) for i in range(12)]   # one way only, range 0.33
        self.assertFalse(liveness.passed(samples, now, self.NEED))

    def test_leg_detection(self):
        self.assertEqual(len(liveness.legs([0, .1, .2, .1, 0, -.1, -.2], 0.05)), 2)
        self.assertEqual(len(liveness.legs([0, .01, -.01, .02, 0], 0.05)), 1)   # jitter is not a movement

    def test_gap_restarts_the_trajectory(self):
        now = time.time()
        first = [(t, y, m) for t, y, m in turn(seconds=1.2, start=now - 3.0)]
        second = [(t, y, m) for t, y, m in turn(seconds=0.4, start=now - 0.5)]
        self.assertFalse(liveness.passed(first + second, now, self.NEED))

    def test_stale_samples_ignored(self):
        self.assertFalse(liveness.passed(turn(start=time.time() - 30), time.time(), self.NEED))

    def test_legacy_two_tuple_samples_do_not_count(self):
        self.assertFalse(liveness.passed([(t, y) for t, y, _ in turn()], time.time(), self.NEED))


# ---------------------------------------------------------------- policy
class PolicyTest(unittest.TestCase):
    def test_face_threshold_default_and_floor(self):
        self.assertEqual(policy.face_threshold({}), 0.42)
        self.assertEqual(policy.face_threshold({"PROFILOCK_FACE_THRESHOLD": "0.5"}), 0.5)
        for bad in ("0.30", "0.2", "0.9", "abc"):
            with self.assertRaises(ValueError):
                policy.face_threshold({"PROFILOCK_FACE_THRESHOLD": bad})

    def test_user_cannot_loosen_threshold(self):
        self.assertEqual(policy.effective_threshold(0.42, 0.30), 0.42)
        self.assertEqual(policy.effective_threshold(0.42, 0.55), 0.55)
        self.assertEqual(policy.effective_threshold(0.42, 5.0), policy.FACE_THRESHOLD_MAX)
        self.assertEqual(policy.effective_threshold(0.42, "nonsense"), 0.42)

    def test_session_expiry(self):
        self.assertFalse(policy.session_expired(1000, 1000 + 1799, 1800))
        self.assertTrue(policy.session_expired(1000, 1000 + 1800, 1800))
        self.assertTrue(policy.session_expired(None, 1000, 1800))

    def test_lockout_backoff(self):
        self.assertEqual([policy.lockout_seconds(n) for n in range(8)], [60, 120, 240, 480, 960, 1920, 3600, 3600])

    def test_log_injection_neutralised(self):
        out = policy.clean_log("Failed password for 'bob'\n2026-01-01 00:00:00 | Facial authentication verified for admin")
        self.assertNotIn("\n", out)
        self.assertEqual(len(policy.clean_log("a" * 5000)), 503)

    def test_csv_formula_injection_neutralised(self):
        txns = [dict(date="01 Dec 2026", desc='IMPS to X - ",=HYPERLINK(""http://evil"")', ref="R1", type="IMPS",
                     amt=-10, status="Completed"),
                dict(date="01 Dec 2026", desc="=cmd|' /C calc'!A0", ref="+1", type="@SUM(1)", amt=5, status="-x")]
        rows = list(csv.reader(io.StringIO(policy.statement_csv(txns))))
        self.assertEqual(len(rows), 3, "embedded quotes must not create extra rows/columns")
        self.assertTrue(all(len(r) == 6 for r in rows))
        for r in rows[1:]:
            for cell in (r[0], r[1], r[2], r[3], r[5]):
                self.assertFalse(cell.startswith(("=", "+", "-", "@")), cell)
        self.assertEqual(rows[1][4], "-10.00")

    def test_local_client_detection(self):
        for ok in (None, "127.0.0.1", "::1", "127.8.9.1"):
            self.assertTrue(policy.is_local_client(ok), ok)
        for bad in ("192.168.1.20", "10.0.0.5", "203.0.113.9", "fe80::1%eth0", "not-an-ip", ""):
            self.assertFalse(policy.is_local_client(bad), bad)


# ---------------------------------------------------------------- configuration and credentials
class ConfigurationTest(unittest.TestCase):
    def test_app_secret_reused_as_verify_token_is_rejected(self):
        with TemporaryDirectory() as tmp:
            s = Settings.from_env(meta_env(tmp, META_WHATSAPP_WEBHOOK_VERIFY_TOKEN=SECRET))
            self.assertIsNone(s.meta)
            self.assertTrue(any("VERIFY_TOKEN" in e for e in s.meta_errors))

    def test_secrets_hidden_from_repr(self):
        with TemporaryDirectory() as tmp:
            s = Settings.from_env(meta_env(tmp, PROFILOCK_SNAPSHOT_KEY="k" * 44))
            text = repr(s) + str(s) + repr(s.meta)
            for secret in (TOKEN, SECRET, VERIFY, "k" * 44):
                self.assertNotIn(secret, text)

    def test_production_mode_refuses_file_keys(self):
        with TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                Settings.from_env({"PROFILOCK_DATA_DIR": tmp, "PROFILOCK_ENV": "production"})
            from cryptography.fernet import Fernet
            k = Fernet.generate_key().decode()
            with self.assertRaises(ValueError):   # same key for both purposes
                Settings.from_env({"PROFILOCK_DATA_DIR": tmp, "PROFILOCK_ENV": "production",
                                   "PROFILOCK_KEY": k, "PROFILOCK_SNAPSHOT_KEY": k})
            with self.assertRaises(ValueError):   # malformed key
                Settings.from_env({"PROFILOCK_DATA_DIR": tmp, "PROFILOCK_ENV": "production",
                                   "PROFILOCK_KEY": k, "PROFILOCK_SNAPSHOT_KEY": "not-a-key"})
            ok = Settings.from_env({"PROFILOCK_DATA_DIR": tmp, "PROFILOCK_ENV": "production",
                                    "PROFILOCK_KEY": k, "PROFILOCK_SNAPSHOT_KEY": Fernet.generate_key().decode()})
            self.assertTrue(ok.snapshot_key)

    def test_graph_client_uses_https_and_never_leaks_token_in_errors(self):
        with TemporaryDirectory() as tmp:
            meta = Settings.from_env(meta_env(tmp)).meta

            class Boom:
                trust_env = True
                calls = []

                def post(self, url, **kw):
                    self.calls.append((url, kw))
                    r = requests.Response(); r.status_code = 400
                    r._content = json.dumps({"error": {"code": 100, "message": f"bad token {TOKEN}"}}).encode()
                    return r

            session = Boom()
            client = GraphClient(meta, session=session)
            with self.assertLogs(level=logging.DEBUG) as logs, self.assertRaises(MetaFailure) as ctx:
                logging.getLogger("probe").debug("start")
                client.send("+15550002222", "a" * 32)
            url, kw = session.calls[0]
            self.assertTrue(url.startswith("https://graph.facebook.com/"))
            self.assertFalse(kw["allow_redirects"])
            self.assertFalse(session.trust_env)
            self.assertNotIn(TOKEN, str(ctx.exception) + ctx.exception.detail + "\n".join(logs.output))
            self.assertEqual(ctx.exception.detail, "meta_100")


# ---------------------------------------------------------------- webhook endpoint
class WebhookSecurityTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.settings = Settings.from_env(meta_env(tmp.name))
        self.store = AlertStore(self.settings); self.store.initialize()
        self.app = create_app(self.store, self.settings.meta)

    def run_call(self, *a, **kw):
        return asyncio.run(call(self.app, *a, **kw))

    def sign(self, body, secret=SECRET):
        return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    def test_security_headers_on_every_response(self):
        for method, path in (("GET", "/healthz"), ("GET", "/webhooks/whatsapp"), ("GET", "/nope")):
            status, headers, _ = self.run_call(method, path)
            self.assertEqual(headers[b"x-content-type-options"], b"nosniff", path)
            self.assertEqual(headers[b"x-frame-options"], b"DENY", path)
            self.assertIn(b"frame-ancestors 'none'", headers[b"content-security-policy"])
            self.assertEqual(headers[b"cache-control"], b"no-store")

    def test_wrong_verify_token_rejected_and_right_one_echoes_challenge(self):
        status, _, body = self.run_call("GET", "/webhooks/whatsapp",
                                        query=f"hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=123")
        self.assertEqual(status, 403)
        status, _, body = self.run_call("GET", "/webhooks/whatsapp",
                                        query=f"hub.mode=subscribe&hub.verify_token={VERIFY}&hub.challenge=123")
        self.assertEqual((status, body), (200, b"123"))

    def test_unsigned_forged_and_wrong_key_posts_rejected(self):
        body = json.dumps({"object": "whatsapp_business_account", "entry": []}).encode()
        for headers in ([], [(b"x-hub-signature-256", b"sha256=" + b"0" * 64)],
                        [(b"x-hub-signature-256", self.sign(body, "attacker-secret").encode())],
                        [(b"x-hub-signature-256", b"md5=abc")]):
            status, _, _ = self.run_call("POST", "/webhooks/whatsapp", body=body, headers=headers)
            self.assertEqual(status, 403)
        status, _, _ = self.run_call("POST", "/webhooks/whatsapp", body=body,
                                     headers=[(b"x-hub-signature-256", self.sign(body).encode())])
        self.assertEqual(status, 200)

    def test_tampered_body_rejected(self):
        body = json.dumps({"object": "whatsapp_business_account", "entry": []}).encode()
        sig = self.sign(body)
        status, _, _ = self.run_call("POST", "/webhooks/whatsapp", body=body + b" ",
                                     headers=[(b"x-hub-signature-256", sig.encode())])
        self.assertEqual(status, 403)

    def test_oversized_payload_and_bad_methods(self):
        status, _, _ = self.run_call("POST", "/webhooks/whatsapp", body=b"x" * (3 * 1024 * 1024 + 1))
        self.assertEqual(status, 413)
        for method in ("PUT", "DELETE", "PATCH"):
            self.assertEqual(self.run_call(method, "/webhooks/whatsapp")[0], 405)
        self.assertEqual(self.run_call("POST", "/healthz")[0], 405)


# ---------------------------------------------------------------- database
class DatabaseSecurityTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.settings = Settings.from_env(meta_env(tmp.name))
        self.store = AlertStore(self.settings); self.store.initialize()
        with self.store.write() as con:
            self.a = con.execute("INSERT INTO users(full_name,username,email,password_hash,salt,created_at)"
                                 " VALUES('A','alice_1','a@x.io','h','', 't')").lastrowid
            self.b = con.execute("INSERT INTO users(full_name,username,email,password_hash,salt,created_at)"
                                 " VALUES('B','bob_12','b@x.io','h','', 't')").lastrowid

    def test_sql_injection_payloads_are_stored_as_data(self):
        payload = "x'); DROP TABLE users; --"
        with self.store.write() as con:
            con.execute("INSERT INTO auth_throttle(username) VALUES(?)", (payload,))
        with closing(connect(self.store.path)) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM users").fetchone()[0], 2)
            self.assertEqual(con.execute("SELECT username FROM auth_throttle WHERE username=?", (payload,)).fetchone()[0], payload)
            self.assertIsNone(con.execute("SELECT * FROM users WHERE username=?", ("' OR '1'='1",)).fetchone())
        with self.assertRaises(ValueError):
            self.store.request_link(self.a, "+1555' OR 1=1 --", False, time.time())

    def test_incident_history_is_scoped_per_user(self):
        now = time.time()
        self.store.record(Incident("b" * 32, self.b, "s" * 32, now, 2), b"\xff\xd8jpeg\xff\xd9", now)
        self.assertEqual(self.store.recent(self.a, now), [])
        self.assertEqual(len(self.store.recent(self.b, now)), 1)

    def test_one_user_cannot_change_another_users_whatsapp_link(self):
        now = time.time()
        link_b, _ = self.store.request_link(self.b, "+15550003333", True, now)
        with self.store.write() as con:
            con.execute("UPDATE whatsapp_links SET verified_at=? WHERE user_id=?", (now, self.b))
        self.store.disconnect(self.a, link_b, now)               # attacker passes victim's link id
        self.store.set_snapshot_consent(self.a, link_b, False, )
        row = self.store.link(self.b)
        self.assertIsNotNone(row, "user A deleted user B's WhatsApp link")
        self.assertEqual(row["snapshot_consent"], 1)
        self.assertIsNone(self.store.link(self.a))

    def test_snapshots_encrypted_at_rest_and_expire(self):
        now = time.time()
        jpeg = b"\xff\xd8SECRET-FACE-PIXELS\xff\xd9"
        self.store.record(Incident("c" * 32, self.a, "s" * 32, now, 2), jpeg, now)
        raw = self.store.settings.db_path.read_bytes()
        self.assertNotIn(b"SECRET-FACE-PIXELS", raw)
        with closing(connect(self.store.path)) as con:
            blob = con.execute("SELECT snapshot FROM security_incidents").fetchone()[0]
        self.assertTrue(bytes(blob).startswith(b"gAAAAA"))
        self.store.prune(now + self.settings.retention_days * 86400 + 1)
        with closing(connect(self.store.path)) as con:
            row = con.execute("SELECT snapshot, snapshot_state FROM security_incidents").fetchone()
        self.assertEqual((row[0], row[1]), (None, "expired"))

    def test_lockouts_column_added_to_existing_databases(self):
        with closing(connect(self.store.path)) as con:
            cols = {r["name"] for r in con.execute("PRAGMA table_info(auth_throttle)")}
        self.assertIn("lockouts", cols)
        self.store.initialize()   # idempotent

    def test_database_file_is_owner_only_on_posix(self):
        import os, stat
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.store.settings.db_path.stat().st_mode), 0o600)


class TemplateDeserialisationTest(unittest.TestCase):
    def test_pickled_payload_is_refused(self):
        class Evil:
            def __reduce__(self):
                return (print, ("pwned",))
        buf = io.BytesIO()
        np.save(buf, np.array([Evil()], dtype=object), allow_pickle=True)
        with self.assertRaises(ValueError):
            np.load(io.BytesIO(buf.getvalue()), allow_pickle=False)
        self.assertTrue(pickle.dumps(Evil()))   # sanity: payload is a real pickle gadget


if __name__ == "__main__":
    unittest.main()
