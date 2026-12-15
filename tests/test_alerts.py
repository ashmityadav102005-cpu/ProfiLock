import asyncio
import hashlib
import hmac
import json
import sqlite3
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlencode

import requests

from profilock_alerts.config import Settings
from profilock_alerts.detection import Incident, IncidentGate
from profilock_alerts.store import AlertStore, CLAIM_TTL, VERIFY_TTL, connect
from profilock_alerts.webhook import create_app
from profilock_alerts.whatsapp import AlertWorker, GraphClient

PHONE = "16505550101"
JPEG = b"\xff\xd8test JPEG fixture\xff\xd9"


def response(status, body=None, headers=None):
    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(body).encode()
    result.headers.update(headers or {})
    return result


def acceptance(message="wamid.example", state="accepted"):
    return response(200, {"messages": [{"id": message, "message_status": state}]})


class FakeHTTPSession:
    def __init__(self, *responses):
        self.actions = list(responses)
        self.calls = []

    def post(self, url, **params):
        self.calls.append((url, params))
        if not self.actions:
            raise AssertionError("Unexpected network request")
        action = self.actions.pop(0)
        if isinstance(action, Exception):
            raise action
        return action() if callable(action) else action


async def http(app, method, path, *, query="", body=b"", headers=()):
    sent = []
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": method, "scheme": "https", "path": path, "query_string": query.encode(),
        "headers": list(headers), "root_path": "", "server": ("test", 443), "client": ("test", 123),
    }

    async def receive():
        return {"type": "http.request", "body": body}

    async def send(event):
        sent.append(event)

    await app(scope, receive, send)
    return sent[0]["status"], sent[1].get("body", b"")


class AlertsTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.now = 1_800_000_000
        self.clock = lambda: self.now
        self.env = {
            "PROFILOCK_DATA_DIR": temp.name, "PROFILOCK_WHATSAPP_ENABLED": "true",
            "META_WHATSAPP_GRAPH_VERSION": "v25.0", "META_WHATSAPP_PHONE_NUMBER_ID": "1001",
            "META_WHATSAPP_WABA_ID": "1002", "META_WHATSAPP_BUSINESS_NUMBER": "+16505550100",
            "META_WHATSAPP_ACCESS_TOKEN": "test-token", "META_APP_SECRET": "test-signing-secret",
            "META_WHATSAPP_WEBHOOK_VERIFY_TOKEN": "test-verification-token-12345",
            "META_WHATSAPP_TEMPLATE_LANGUAGE": "en_US", "META_WHATSAPP_TEXT_TEMPLATE": "security_alert",
            "META_WHATSAPP_IMAGE_TEMPLATE": "security_image",
        }
        self.settings = Settings.from_env(self.env)
        self.store = AlertStore(self.settings)
        self.store.initialize()
        with self.store.write() as con:
            for username in ("one", "two"):
                con.execute("INSERT INTO users(full_name,username,email,password_hash,salt,created_at)"
                            " VALUES(?,?,?,?,?,?)", ("Example", username, "test@example.org", "-", "-", "-"))
        self.app = create_app(self.store, self.settings.meta, clock=self.clock)

    def get(self, *, token=None, challenge="012345"):
        query = urlencode({"hub.mode": "subscribe", "hub.verify_token": token or self.settings.meta.verify_token,
                           "hub.challenge": challenge})
        return asyncio.run(http(self.app, "GET", "/webhooks/whatsapp", query=query))

    def post(self, payload, *, unsigned=False, source="1001", account="1002"):
        data = {
            "object": "whatsapp_business_account",
            "entry": [{"id": account, "changes": [{"field": "messages",
                       "value": {"metadata": {"phone_number_id": source}, **payload}}]}],
        }
        body = json.dumps(data).encode()
        signature = "sha256=" + hmac.new(self.settings.meta.app_secret.encode(), body, hashlib.sha256).hexdigest()
        headers = [] if unsigned else [(b"x-hub-signature-256", signature.encode())]
        return asyncio.run(http(self.app, "POST", "/webhooks/whatsapp", body=body, headers=headers))[0]

    def inbound(self, title, body, phone=PHONE, *, wa_user_id=None, at=None, **options):
        event = {"id": "wamid." + title, "timestamp": str(self.now if at is None else at), "type": "text",
                 "text": {"body": body}, "from": phone, "from_user_id": wa_user_id}
        return self.post({"messages": [event]}, **options)

    def share_contact(self, title, phone, wa_user_id, origin="contact_request"):
        self.post({"messages": [{"type": "contacts", "timestamp": str(self.now), "from_user_id": wa_user_id,
                  "id": "wamid." + title, "contacts": [{"origin": origin, "phones": [{"wa_id": phone}]}]}]})

    def link(self, user_id=1, image=False, phone=PHONE):
        link_id, code = self.store.request_link(user_id, "+" + phone, image, self.now)
        self.assertEqual(self.inbound(uuid.uuid4().hex, code, phone), 200)
        self.assertEqual(self.store.link(user_id)["verified_at"], self.now)
        return link_id

    def incident(self, user_id=1, jpeg=JPEG):
        event = Incident(uuid.uuid4().hex, user_id, uuid.uuid4().hex, self.now, 2)
        self.store.record(event, jpeg, self.now)
        return event

    def row(self, event):
        with closing(connect(self.store.path)) as con:
            return con.execute("SELECT * FROM security_incidents WHERE id=?", (event.id,)).fetchone()

    def worker(self, *responses):
        session = FakeHTTPSession(*responses)
        return AlertWorker(self.store, GraphClient(self.settings.meta, session, self.clock), self.clock), session

    def update_status(self, state, provider="wamid.example", event=None, **options):
        status = {"id": provider, "status": state}
        if event is not None:
            status["biz_opaque_callback_data"] = event.id
        return self.post({"statuses": [status]}, **options)

    def test_unconfigured_mode_records_encrypted_snapshot_and_expires_it(self):
        disabled = AlertStore(Settings.from_env({"PROFILOCK_DATA_DIR": self.env["PROFILOCK_DATA_DIR"]}))
        event = Incident(uuid.uuid4().hex, 1, "banking-session", self.now, 2)
        disabled.record(event, JPEG, self.now)
        row = self.row(event)
        self.assertEqual((row["status"], row["user_id"], row["session_id"], row["occurred_at"]),
                         ("disabled", 1, "banking-session", self.now))
        self.assertNotIn(JPEG, row["snapshot"])
        self.assertEqual(AlertStore(disabled.settings).cipher.decrypt(row["snapshot"]), JPEG)
        self.assertEqual(disabled.recent(2, self.now), [])
        self.now += disabled.settings.retention_days * 86400
        disabled.prune(self.now)
        self.assertIsNone(self.row(event)["snapshot"])
        self.assertEqual(disabled.recent(1, self.now)[0]["snapshot_state"], "expired")

    def test_existing_legacy_accounts_and_face_profiles_survive_additive_migration(self):
        folder = Path(self.env["PROFILOCK_DATA_DIR"]) / "legacy"
        folder.mkdir()
        old = folder / "novabank.db"
        with closing(sqlite3.connect(old)) as con, con:
            con.executescript("""
                CREATE TABLE users(user_id INTEGER PRIMARY KEY, full_name TEXT, username TEXT UNIQUE,
                    email TEXT, password_hash TEXT, salt TEXT, created_at TEXT);
                CREATE TABLE face_profiles(face_profile_id INTEGER PRIMARY KEY, user_id INTEGER UNIQUE,
                    encrypted_face_template BLOB, model_version TEXT, enrollment_timestamp TEXT, last_updated TEXT);
                INSERT INTO users VALUES(77,'Existing User','existing','test@example.org','hash','salt','date');
                INSERT INTO face_profiles VALUES(3,77,X'1234','original-model','date','date');
            """)
        migrated = AlertStore(replace(self.settings, data_dir=folder))
        migrated.initialize()
        with closing(connect(migrated.path)) as con:
            joined = con.execute("SELECT password_hash,encrypted_face_template FROM users JOIN face_profiles USING(user_id)"
                                 " WHERE user_id=77").fetchone()
            self.assertEqual(tuple(joined), ("hash", b"\x12\x34"))
        event = Incident(uuid.uuid4().hex, 77, "new-session", self.now, 2)
        migrated.record(event, JPEG, self.now)
        self.assertEqual(migrated.recent(77, self.now)[0]["status"], "not_linked")

    def test_incomplete_meta_config_keeps_local_events(self):
        invalid = AlertStore(Settings.from_env(dict(self.env) | {"META_APP_SECRET": ""}))
        self.assertEqual(invalid.settings.meta_errors, ("META_APP_SECRET",))
        self.assertNotIn(self.env["META_WHATSAPP_ACCESS_TOKEN"], repr(self.settings))
        event = Incident(uuid.uuid4().hex, 2, "session", self.now, 2)
        invalid.record(event, None, self.now)
        row = self.row(event)
        self.assertEqual((row["status"], row["snapshot_state"]), ("not_configured", "unavailable"))

    def test_challenge_requires_signed_webhook_from_entered_number_and_business(self):
        self.assertEqual(self.get(), (200, b"012345"))
        self.assertEqual(self.get(token="wrong")[0], 403)
        self.assertEqual(self.get(challenge="opaque-789"), (200, b"opaque-789"))
        self.assertEqual(self.get(challenge="invalid\nchallenge")[0], 403)
        _, code = self.store.request_link(1, "+1 (650) 555-0101", False, self.now)
        self.assertEqual(self.inbound("unsigned", code, unsigned=True), 403)
        self.inbound("wrong_number", code, "16505550102")
        self.inbound("wrong_phone_id", code, source="1000")
        self.inbound("wrong_account", code, account="1000")
        self.assertIsNone(self.store.link(1)["verified_at"])
        self.assertEqual(self.row(self.incident())["status"], "not_linked")
        self.inbound("correct", code)
        self.assertEqual(self.store.link(1)["verified_at"], self.now)
        self.inbound("correct", code)
        self.assertEqual(self.store.link(1)["verified_at"], self.now)

    def test_expired_link_cannot_be_verified(self):
        _, code = self.store.request_link(1, "+" + PHONE, False, self.now)
        self.now += VERIFY_TTL
        self.inbound("late_code", code)
        self.assertIsNone(self.store.link(1)["verified_at"])

    def test_masked_sender_needs_a_provider_attested_number_share(self):
        scoped = "US.1234567890"
        _, code = self.store.request_link(1, "+" + PHONE, False, self.now)
        self.inbound("masked_code", code, None, wa_user_id=scoped)
        self.assertEqual(self.store.link(1)["contact_state"], "queued")
        self.assertIsNone(self.store.link(1)["verified_at"])
        worker, transport = self.worker(acceptance())
        self.assertTrue(worker.run_once())
        payload = transport.calls[0][1]["json"]
        self.assertEqual((payload["recipient"], payload["interactive"]["type"]), (scoped, "request_contact_info"))
        self.share_contact("wrong_bsuid", PHONE, "US.9999")
        self.share_contact("wrong_number", "16505550102", scoped)
        self.share_contact("vcard", PHONE, scoped, "other")
        self.assertIsNone(self.store.link(1)["verified_at"])
        self.share_contact("verified_contact", PHONE, scoped)
        self.assertEqual(self.store.link(1)["verified_at"], self.now)
        self.now += 2
        self.inbound("masked_stop", "STOP", None, wa_user_id=scoped)
        self.assertIsNone(self.store.link(1))

    def test_stop_cancels_queue_and_old_retries_do_not_revoke_new_link(self):
        self.link()
        event = self.incident()
        self.now += 3
        stop_time = self.now
        self.inbound("stop", "STOP")
        self.assertEqual(self.row(event)["status"], "cancelled")
        self.assertIsNone(self.store.link(1))
        self.now += 5
        self.link(phone=PHONE)
        self.inbound("stop", "STOP", at=stop_time)
        self.inbound("late_stop", "STOP", at=stop_time)
        self.assertIsNotNone(self.store.link(1)["verified_at"])
        worker, transport = self.worker()
        self.assertFalse(worker.run_once())
        self.assertEqual(transport.calls, [])

    def test_link_and_queue_do_not_transfer_to_another_business_sender(self):
        self.link()
        event = self.incident()
        replacement = Settings.from_env(self.env | {"META_WHATSAPP_PHONE_NUMBER_ID": "999"})
        new_sender = AlertStore(replacement)
        self.assertIsNone(new_sender.link(1))
        self.assertIsNone(new_sender.claim(self.now))
        self.assertEqual(self.row(event)["status"], "cancelled")
        new_sender.request_link(1, "+" + PHONE, False, self.now)
        self.assertIsNone(new_sender.link(1)["verified_at"])

    def test_provider_number_change_cancels_queued_alerts_and_requires_reverification(self):
        self.link()
        event = self.incident()
        self.now += 2
        self.post({"messages": [{"type": "system", "from": PHONE, "id": "wamid.numberchanged",
                                 "timestamp": str(self.now),
                                 "system": {"type": "user_changed_number", "wa_id": "16505550102"}}]})
        self.assertIsNone(self.store.link(1))
        self.assertEqual(self.row(event)["status"], "cancelled")

    def test_atomic_cooldown_and_idempotent_local_retry_across_sessions(self):
        self.link()
        a = Incident(uuid.uuid4().hex, 1, "a", self.now, 2)
        b = Incident(uuid.uuid4().hex, 1, "b", self.now, 3)
        with ThreadPoolExecutor(max_workers=2) as threads:
            list(threads.map(lambda event: self.store.record(event, JPEG, self.now), (a, b, a)))
        self.assertEqual(sorted(row["status"] for row in self.store.recent(1, self.now)), ["queued", "suppressed"])
        self.now += self.settings.cooldown_seconds + 1
        self.assertEqual(self.row(self.incident())["status"], "queued")

    def test_text_acceptance_only_becomes_delivered_and_read_from_signed_meta(self):
        self.link()
        event = self.incident()
        worker, transport = self.worker(acceptance())
        self.assertTrue(worker.run_once())
        row = self.row(event)
        self.assertEqual((row["status"], row["attachment"]), ("accepted", "text"))
        url, params = transport.calls[0]
        self.assertEqual(url, "https://graph.facebook.com/v25.0/1001/messages")
        self.assertFalse(params["allow_redirects"])
        self.assertEqual(params["json"]["template"]["name"], "security_alert")
        self.assertEqual(params["json"]["to"], PHONE)
        self.assertEqual(params["json"]["biz_opaque_callback_data"], event.id)
        self.assertEqual(self.update_status("delivered", unsigned=True), 403)
        self.update_status("delivered", source="999")
        self.assertEqual(self.row(event)["status"], "accepted")
        self.update_status("sent")
        self.assertEqual(self.row(event)["status"], "sent")
        self.update_status("delivered")
        self.assertEqual(self.row(event)["status"], "delivered")
        self.update_status("failed")
        self.assertEqual(self.row(event)["status"], "delivered")
        self.update_status("read")
        self.update_status("delivered")
        self.assertEqual(self.row(event)["status"], "read")

    def test_image_upload_opt_in_and_quality_hold(self):
        self.link(image=True)
        event = self.incident()
        worker, transport = self.worker(response(200, {"id": "777"}), acceptance(state="held_for_quality_assessment"))
        self.assertTrue(worker.run_once())
        upload, send = transport.calls
        self.assertTrue(upload[0].endswith("/media"))
        self.assertEqual(upload[1]["files"]["file"], ("security-snapshot.jpg", JPEG, "image/jpeg"))
        template = send[1]["json"]["template"]
        self.assertEqual(template["name"], "security_image")
        self.assertEqual(template["components"][0]["parameters"][0]["image"], {"id": "777"})
        self.assertEqual((self.row(event)["status"], self.row(event)["attachment"]), ("held", "image"))

    def test_media_rejection_falls_back_to_text(self):
        self.link(image=True)
        event = self.incident()
        worker, transport = self.worker(response(400, {"error": {"code": 131053}}), acceptance())
        worker.run_once()
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(transport.calls[1][1]["json"]["template"]["name"], "security_alert")
        self.assertEqual(self.row(event)["attachment"], "text")

    def test_definite_image_template_rejection_falls_back_to_text(self):
        self.link(image=True)
        event = self.incident()
        worker, transport = self.worker(response(200, {"id": "777"}),
                                        response(400, {"error": {"code": 132001}}), acceptance())
        worker.run_once()
        self.assertEqual(len(transport.calls), 3)
        self.assertEqual(transport.calls[2][1]["json"]["template"]["name"], "security_alert")
        self.assertEqual((self.row(event)["status"], self.row(event)["attachment"]), ("accepted", "text"))

    def test_consent_revoked_during_upload_is_rechecked_before_sending(self):
        link = self.link(image=True)
        event = self.incident()

        def upload_then_revoke():
            self.store.set_snapshot_consent(1, link, False)
            self.store.set_snapshot_consent(1, link, True)
            return response(200, {"id": "777"})

        worker, transport = self.worker(upload_then_revoke, acceptance())
        worker.run_once()
        self.assertEqual(transport.calls[1][1]["json"]["template"]["name"], "security_alert")
        self.assertEqual(self.row(event)["attachment"], "text")

    def test_429_respects_retry_after_and_retries_across_restart(self):
        self.link()
        event = self.incident()
        worker, _ = self.worker(response(429, {"error": {"code": 130429, "message": "private raw error"}},
                                        headers={"Retry-After": "60"}))
        worker.run_once()
        row = self.row(event)
        self.assertEqual((row["status"], row["last_error"]), ("retrying", "meta_130429"))
        self.assertEqual(row["next_attempt_at"], self.now + 60)
        replacement, _ = self.worker(acceptance())
        self.now += 59
        self.assertFalse(replacement.run_once())
        self.now += 1
        self.assertTrue(replacement.run_once())
        self.assertEqual((self.row(event)["status"], self.row(event)["attempts"]), ("accepted", 2))

    def test_connect_timeout_is_safe_to_repeat_but_read_timeout_is_not(self):
        self.link()
        event = self.incident()
        worker, transport = self.worker(requests.ConnectTimeout(), requests.ReadTimeout())
        worker.run_once()
        self.assertEqual(self.row(event)["status"], "retrying")
        self.now += 10
        worker.run_once()
        self.assertEqual(self.row(event)["status"], "unconfirmed")
        self.now += 200
        self.assertFalse(worker.run_once())
        self.assertEqual(len(transport.calls), 2)
        self.update_status("delivered", event=event)
        self.assertEqual(self.row(event)["status"], "delivered")

    def test_gateway_error_is_unconfirmed_and_not_replayed(self):
        self.link()
        event = self.incident()
        worker, transport = self.worker(response(502, {"error": {"code": 2, "is_transient": True}}))
        worker.run_once()
        self.assertEqual(self.row(event)["status"], "unconfirmed")
        self.assertFalse(worker.run_once())
        self.assertEqual(len(transport.calls), 1)

    def test_success_without_message_id_is_unconfirmed(self):
        self.link()
        event = self.incident()
        worker, _ = self.worker(response(200, {"messages": [{}]}))
        worker.run_once()
        self.assertEqual(self.row(event)["status"], "unconfirmed")

    def test_permanent_meta_rejection_and_expiry(self):
        self.link()
        failed = self.incident()
        worker, transport = self.worker(response(401, {"error": {"code": 190}}))
        worker.run_once()
        self.assertEqual((self.row(failed)["status"], self.row(failed)["last_error"]), ("failed", "meta_190"))
        self.now += self.settings.cooldown_seconds + 1
        expired = self.incident()
        self.now += self.settings.alert_ttl
        self.assertFalse(worker.run_once())
        self.assertEqual(self.row(expired)["status"], "expired")
        self.assertEqual(len(transport.calls), 1)

    def test_retries_stop_at_the_configured_attempt_limit(self):
        limited = AlertStore(replace(self.settings, max_attempts=2))
        self.link()
        event = self.incident()
        session = FakeHTTPSession(response(429), response(429))
        worker = AlertWorker(limited, GraphClient(self.settings.meta, session, self.clock), self.clock)
        self.assertTrue(worker.run_once())
        self.now += 15
        self.assertTrue(worker.run_once())
        self.assertEqual((self.row(event)["status"], self.row(event)["attempts"]), ("failed", 2))
        self.assertFalse(worker.run_once())

    def test_delivery_callback_before_acceptance_with_and_without_correlation(self):
        self.link()
        for correlated in (True, False):
            with self.subTest(correlated=correlated):
                event = self.incident()
                provider = f"wamid.early{correlated}"

                def deliver_early():
                    self.update_status("delivered", provider, event if correlated else None)
                    return acceptance(provider)

                worker, _ = self.worker(deliver_early)
                worker.run_once()
                self.assertEqual((self.row(event)["status"], self.row(event)["provider_message_id"]),
                                 ("delivered", provider))
                self.now += self.settings.cooldown_seconds + 1

    def test_crashes_before_and_after_send_boundary_have_different_recovery(self):
        self.link()
        event = self.incident()
        old = self.store.claim(self.now)
        self.assertEqual(self.row(event)["status"], "processing")
        self.now += CLAIM_TTL + 1
        replacement = self.store.claim(self.now)
        self.assertEqual(self.store.start_send(old, "text", self.now), "stale")
        self.assertEqual(self.store.start_send(replacement, "text", self.now), "ready")
        self.now += CLAIM_TTL + 1
        self.assertIsNone(self.store.claim(self.now))
        self.assertEqual(self.row(event)["status"], "unconfirmed")
        self.update_status("read", event=event)
        self.assertEqual(self.row(event)["status"], "read")

    def test_uncorrelated_callbacks_cannot_deliver_unsubmitted_incidents(self):
        self.link()
        event = self.incident()
        self.update_status("delivered", event=event)
        self.assertEqual(self.row(event)["status"], "queued")


class CaptureGateTest(unittest.TestCase):
    def test_continuous_multiface_episode_rearms_only_after_continuous_clear_frames(self):
        gate = IncidentGate(17, "verified-session")

        def frame(clock, multi=False, clear=False):
            return gate.observe(multi=multi, clear=clear, clock=clock, occurred_at=40 + clock,
                                face_count=2 if multi else 1)

        first = frame(0, multi=True)
        self.assertEqual((first.user_id, first.session_id, first.occurred_at, first.face_count),
                         (17, "verified-session", 40, 2))
        self.assertIsNone(frame(1, multi=True))
        frame(2, clear=True)
        frame(2.5)
        frame(5, clear=True)
        self.assertIsNone(frame(6, multi=True))
        frame(7, clear=True)
        frame(8, clear=True)
        frame(9, clear=True)
        self.assertNotEqual(frame(10, multi=True).id, first.id)


if __name__ == "__main__":
    unittest.main()
