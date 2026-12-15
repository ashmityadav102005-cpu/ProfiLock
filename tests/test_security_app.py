"""Security tests that drive the real app.py end to end (synthetic camera, temporary database).

Every test builds its own data directory, so nothing touches real data, real credentials or the network.
"""
import sqlite3
import time
import unittest

from tests.harness import (Env, FakeCamera, FakeRecognizer, all_text, complete_face, login, new_app, shutdown,
                           submit_login, unlock, wait_for)

PASSWORD = "Test-banking-password!"
BALANCE_TEXT = "2,45,800"          # the simulated balance as rendered by inr()


def wait_locked(app, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.25)
        app.run()
        if app.session_state["locked"]:
            return True
    return False


class AuthenticationTests(unittest.TestCase):
    def test_wrong_password_is_rejected_and_counted(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            submit_login(app, "banking_test", "Wrong-password-1")
            self.assertEqual(app.session_state["stage"], "login")
            self.assertIsNone(app.session_state["user"])
            self.assertTrue(any("Invalid username or password" in e.value for e in app.error))
            self.assertEqual(env.row("SELECT pw_fails FROM auth_throttle WHERE username=?", "banking_test")[0], 1)

    def test_unknown_user_gets_the_same_message(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            submit_login(app, "no_such_user", PASSWORD)
            self.assertEqual(app.session_state["stage"], "login")
            self.assertTrue(any("Invalid username or password" in e.value for e in app.error))

    def test_lockout_after_repeated_failures_blocks_even_the_correct_password(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            for _ in range(5):
                submit_login(app, "banking_test", "Wrong-password-1")
            submit_login(app, "banking_test", PASSWORD)
            self.assertEqual(app.session_state["stage"], "login")
            self.assertTrue(any("Too many failed attempts" in e.value for e in app.error))
            self.assertGreater(env.row("SELECT locked_until FROM auth_throttle WHERE username=?", "banking_test")[0],
                               time.time())

    def test_account_without_a_face_profile_is_denied(self):
        with Env() as env:
            env.add_user(template=False)
            app = new_app()
            submit_login(app, "banking_test", PASSWORD)
            self.assertEqual(app.session_state["stage"], "login")
            self.assertTrue(any("ACCESS DENIED" in e.value for e in app.error))

    def test_sql_injection_in_username_and_password(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            for payload in ("' OR '1'='1", "banking_test'--", "x'; DROP TABLE users;--"):
                submit_login(app, payload, "' OR '1'='1")
                self.assertEqual(app.session_state["stage"], "login")
                self.assertIsNone(app.session_state["user"])
            self.assertEqual(env.row("SELECT COUNT(*) FROM users")[0], 1)

    def test_passwords_are_stored_as_argon2id_not_plaintext(self):
        with Env() as env:
            env.add_user()
            stored = env.row("SELECT password_hash FROM users")[0]
            self.assertTrue(stored.startswith("$argon2id$"))
            self.assertNotIn(PASSWORD, stored)

    def test_legacy_hash_is_upgraded_on_successful_login(self):
        with Env() as env:
            env.add_user(legacy=True)
            self.assertFalse(env.row("SELECT password_hash FROM users")[0].startswith("$argon2id$"))
            app = new_app()
            try:
                login(app, env)
                self.assertTrue(env.row("SELECT password_hash FROM users")[0].startswith("$argon2id$"))
            finally:
                shutdown(app, env)

    def test_password_alone_never_reaches_the_banking_stage(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            try:
                submit_login(app, "banking_test", PASSWORD)
                self.assertEqual(app.session_state["stage"], "face")
                self.assertNotIn(BALANCE_TEXT, all_text(app))
            finally:
                shutdown(app, env)

    def test_remote_client_is_refused_by_default(self):
        with Env(client_ip="203.0.113.7") as env:
            env.add_user()
            app = new_app()
            self.assertEqual(len(app.text_input), 0)               # no login form is even rendered
            self.assertTrue(any("only accepts connections from the computer" in e.value for e in app.error))

    def test_remote_client_allowed_only_when_operator_opts_in(self):
        with Env(extra_env={"PROFILOCK_ALLOW_REMOTE_CLIENTS": "true"}, client_ip="203.0.113.7") as env:
            env.add_user()
            app = new_app()
            self.assertGreaterEqual(len(app.text_input), 2)


class BiometricTests(unittest.TestCase):
    def _face_stage_never_passes(self, env, seconds=14):
        app = new_app()
        try:
            submit_login(app, "banking_test", PASSWORD)
            self.assertEqual(app.session_state["stage"], "face")
            wait_for(lambda: app.session_state["shared"]["ts"] > 0, message="first frame")
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                time.sleep(0.3)
                app.run()
                self.assertFalse(app.exception)
                self.assertNotEqual(app.session_state["stage"], "app", "authentication must not succeed")
                if app.session_state.get("face_failed"):
                    break
        finally:
            shutdown(app, env)

    def test_correct_face_with_real_head_turn_succeeds(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            try:
                self.assertTrue(login(app, env) is app)
            finally:
                shutdown(app, env)

    def test_a_different_persons_face_is_rejected(self):
        with Env(camera=FakeCamera(faces=1, motion="turn")) as env:
            env.add_user(identity=0)
            FakeRecognizer.identity = 5            # the live face produces a different embedding
            self._face_stage_never_passes(env)

    def test_still_photo_without_movement_fails_liveness(self):
        with Env(camera=FakeCamera(faces=1, motion="still")) as env:
            env.add_user()
            self._face_stage_never_passes(env)

    def test_photo_swap_without_continuous_movement_fails_liveness(self):
        with Env(camera=FakeCamera(faces=1, motion="swap")) as env:
            env.add_user()
            self._face_stage_never_passes(env)

    def test_no_face_in_view_does_not_authenticate(self):
        with Env(camera=FakeCamera(faces=0)) as env:
            env.add_user()
            self._face_stage_never_passes(env, seconds=8)

    def test_two_faces_in_view_do_not_authenticate(self):
        with Env(camera=FakeCamera(faces=2)) as env:
            env.add_user()
            self._face_stage_never_passes(env, seconds=8)

    def test_biometric_template_is_encrypted_at_rest(self):
        with Env() as env:
            env.add_user()
            blob = env.row("SELECT encrypted_face_template FROM face_profiles")[0]
            self.assertNotIn(b"NUMPY", bytes(blob))           # not a raw .npy file
            self.assertTrue(bytes(blob).startswith(b"gAAAA"))  # Fernet token


class PrivacyProtectionTests(unittest.TestCase):
    """The protected content must be withheld on the server, not merely hidden by the browser."""

    def _logged_in(self, env):
        app = new_app()
        login(app, env)
        self.assertTrue(unlock(app), "protection should release once the verified user is alone and stable")
        self.assertIn(BALANCE_TEXT, all_text(app))
        return app

    def _assert_protected(self, app):
        self.assertTrue(wait_locked(app), "privacy protection did not engage")
        text = all_text(app)
        self.assertNotIn(BALANCE_TEXT, text)
        self.assertNotIn("Riya Verma", text)
        self.assertIn("Your Privacy Is Protected", text)

    def test_additional_face_hides_content(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.faces = 2
                self._assert_protected(app)
            finally:
                shutdown(app, env)

    def test_user_leaving_the_view_hides_content(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.faces = 0
                self._assert_protected(app)
            finally:
                shutdown(app, env)

    def test_camera_disconnection_hides_content(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.fail_reads = True
                self._assert_protected(app)
            finally:
                shutdown(app, env)

    def test_frozen_feed_hides_content(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.frozen = True
                self._assert_protected(app)
            finally:
                shutdown(app, env)

    def test_detector_crash_fails_closed(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.crash = True
                self._assert_protected(app)
            finally:
                shutdown(app, env)

    def test_match_scores_are_withheld_while_locked(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.faces = 2
                self.assertTrue(wait_locked(app))
                app.button(key="nav_Security Center").click().run()
                self.assertIn("Hidden while protection is active", all_text(app))
            finally:
                shutdown(app, env)

    def test_content_returns_only_after_stable_reverification(self):
        with Env() as env:
            env.add_user()
            app = self._logged_in(env)
            try:
                env.camera.faces = 2
                self.assertTrue(wait_locked(app))
                env.camera.faces = 1
                self.assertTrue(unlock(app, rounds=60), "content should return after stable re-verification")
            finally:
                shutdown(app, env)


class SessionTests(unittest.TestCase):
    def test_logout_clears_the_session(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            login(app, env)
            app.button(key="logout_top").click().run()
            self.assertEqual(app.session_state["stage"], "login")
            self.assertIsNone(app.session_state["user"])
            self.assertIsNone(app.session_state["session_id"])
            self.assertNotIn(BALANCE_TEXT, all_text(app))
            wait_for(lambda: env.camera.released, timeout=12, message="camera release")

    def test_session_id_changes_on_every_login(self):
        with Env() as env:
            env.add_user()
            ids = []
            for _ in range(2):
                app = new_app()
                login(app, env)
                ids.append(app.session_state["session_id"])
                shutdown(app, env)
                env.camera.released = False
            self.assertEqual(len(set(ids)), 2)

    def test_expired_session_is_terminated(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            try:
                login(app, env)
                app.session_state["session_started"] = time.time() - 10 * 3600
                time.sleep(0.6)
                app.run()
                self.assertEqual(app.session_state["stage"], "login")
                self.assertIsNone(app.session_state["user"])
            finally:
                shutdown(app, env)

    def test_second_customer_sees_none_of_the_first_customers_state(self):
        with Env() as env:
            env.add_user("customer_one", name="First Person")
            env.add_user("customer_two", name="Second Person")
            app = new_app()
            try:
                login(app, env, "customer_one")
                app.session_state["balance"] = 1.0
                app.button(key="logout_top").click().run()
                wait_for(lambda: env.camera.released, timeout=12, message="camera release")
                env.camera.released = False
                login(app, env, "customer_two")
                self.assertEqual(app.session_state["user"]["username"], "customer_two")
                self.assertEqual(app.session_state["balance"], 245800.0)
            finally:
                shutdown(app, env)

    def test_user_supplied_name_is_escaped_in_html(self):
        with Env() as env:
            env.add_user(name="<script>alert(1)</script>")
            app = new_app()
            try:
                login(app, env)
                self.assertTrue(unlock(app))
                self.assertNotIn("<script>alert(1)", all_text(app))
            finally:
                shutdown(app, env)


class SecretExposureTests(unittest.TestCase):
    def test_whatsapp_credentials_never_rendered_to_the_browser(self):
        secrets = {"META_WHATSAPP_ACCESS_TOKEN": "FAKE-test-access-token-0123456789abcdef",
                   "META_APP_SECRET": "appsecret0123456789abcdef0123456789",
                   "META_WHATSAPP_WEBHOOK_VERIFY_TOKEN": "verifytoken-ZZ-0123456789abcdef"}
        extra = {"PROFILOCK_WHATSAPP_ENABLED": "true", "META_WHATSAPP_GRAPH_VERSION": "v25.0",
                 "META_WHATSAPP_WABA_ID": "123456789012345", "META_WHATSAPP_PHONE_NUMBER_ID": "123456789012346",
                 "META_WHATSAPP_BUSINESS_NUMBER": "+15550001111", "META_WHATSAPP_TEXT_TEMPLATE": "profilock_alert",
                 "META_WHATSAPP_TEMPLATE_LANGUAGE": "en_US", **secrets}
        with Env(extra_env=extra) as env:
            env.add_user()
            app = new_app()
            try:
                login(app, env)
                unlock(app)
                for page in ("Settings", "Security Center"):
                    app.button(key=f"nav_{page}").click().run()
                    self.assertFalse(app.exception)
                    text = all_text(app)
                    for value in secrets.values():
                        self.assertNotIn(value, text)
            finally:
                shutdown(app, env)

    def test_database_contains_no_plaintext_snapshots_or_credentials(self):
        with Env() as env:
            env.add_user()
            raw = env.db.read_bytes()
            self.assertNotIn(PASSWORD.encode(), raw)
            con = sqlite3.connect(env.db)
            try:
                self.assertEqual(con.execute("SELECT COUNT(*) FROM security_incidents WHERE snapshot LIKE '%JFIF%'").fetchone()[0], 0)
            finally:
                con.close()


if __name__ == "__main__":
    unittest.main()
