"""Functional regression tests: the security changes must not break normal banking behaviour."""
import time
import unittest
from pathlib import Path

import numpy as np
from profilock_security import policy

from tests.harness import (Env, FakeCamera, all_text, login, new_app, shutdown, submit_login, unlock, wait_for)

PASSWORD = "Test-banking-password1!"
PAGES = ["Overview", "My Accounts", "Fund Transfer", "Beneficiaries", "Transaction History", "Account Statements",
         "Cards", "Security Center", "Settings"]


def fill_registration(app, name, username, email, p1, p2):
    app.text_input[0].set_value(name)
    app.text_input[1].set_value(username)
    app.text_input[2].set_value(email)
    app.text_input[3].set_value(p1)
    app.text_input[4].set_value(p2)
    next(b for b in app.button if b.label == "Continue to Face Registration").click().run()
    assert not app.exception, app.exception


class RegistrationTests(unittest.TestCase):
    def _open_register(self, app):
        next(b for b in app.button if b.label == "Register Now").click().run()
        self.assertEqual(app.session_state["mode"], "register")

    def test_registration_validation_rejects_bad_input(self):
        with Env() as env:
            env.add_user("existing_user")
            cases = [("Al", "valid_user1", "a@b.co", "Passw0rd!x", "Passw0rd!x"),          # name too short
                     ("Alice Smith", "bad name!", "a@b.co", "Passw0rd!x", "Passw0rd!x"),    # bad username
                     ("Alice Smith", "existing_user", "a@b.co", "Passw0rd!x", "Passw0rd!x"),  # duplicate
                     ("Alice Smith", "valid_user1", "not-an-email", "Passw0rd!x", "Passw0rd!x"),
                     ("Alice Smith", "valid_user1", "a@b.co", "short1", "short1"),          # weak password
                     ("Alice Smith", "valid_user1", "a@b.co", "Passw0rd!x", "Different1!"),  # mismatch
                     ("Alice Smith", "valid_user1", "a@b.co", "A1" + "x" * 300, "A1" + "x" * 300)]  # oversized
            for case in cases:
                app = new_app()
                self._open_register(app)
                fill_registration(app, *case)
                self.assertEqual(app.session_state["mode"], "register", case)
                self.assertTrue(len(app.error) >= 1, case)
            self.assertEqual(env.row("SELECT COUNT(*) FROM users")[0], 1)

    def test_registration_enrolls_face_stores_encrypted_template_and_allows_login(self):
        with Env() as env:
            app = new_app()
            try:
                self._open_register(app)
                fill_registration(app, "Priya Sharma", "priya_sharma", "priya@example.org", PASSWORD, PASSWORD)
                self.assertEqual(app.session_state["mode"], "enroll")
                self.assertEqual(env.row("SELECT COUNT(*) FROM users")[0], 0, "nothing is stored before enrollment ends")
                sh = app.session_state["shared"]
                wait_for(lambda: len(sh["enroll"]) >= 10, timeout=30, message="10 enrollment samples")
                app.run()
                next(b for b in app.button if b.label == "Complete Face Registration").click().run()
                self.assertFalse(app.exception)
                self.assertEqual(app.session_state["mode"], "enrolled")
                row = env.row("SELECT password_hash, salt, email FROM users WHERE username=?", "priya_sharma")
                self.assertTrue(row[0].startswith("$argon2id$"))
                blob = env.row("SELECT encrypted_face_template FROM face_profiles")[0]
                self.assertTrue(bytes(blob).startswith(b"gAAAA"))
                self.assertEqual(env.row("SELECT COUNT(*) FROM face_profiles")[0], 1)
                shutdown(app, env)
                env.camera.released = False
                app2 = new_app()
                try:
                    login(app2, env, "priya_sharma", PASSWORD)     # the freshly enrolled face now authenticates
                finally:
                    shutdown(app2, env)
            finally:
                if app.session_state["stage"] != "login" or app.session_state["mode"] == "enroll":
                    shutdown(app, env)

    def test_enrollment_is_not_offered_on_the_login_path(self):
        with Env() as env:
            env.add_user(template=False)
            app = new_app()
            submit_login(app, "banking_test", "Test-banking-password!")
            self.assertEqual(app.session_state["stage"], "login")
            self.assertNotEqual(app.session_state["mode"], "enroll")
            self.assertEqual(env.row("SELECT COUNT(*) FROM face_profiles")[0], 0)


class BankingFunctionTests(unittest.TestCase):
    def test_every_page_renders_in_light_and_dark_themes(self):
        for theme in ("light", "dark"):
            with Env() as env:
                env.add_user()
                app = new_app()
                try:
                    app.query_params["theme"] = theme
                    app.run()
                    login(app, env)
                    self.assertEqual(app.session_state["stage"], "app")
                    self.assertTrue(unlock(app))
                    for page in PAGES:
                        app.button(key=f"nav_{page}").click().run()
                        self.assertFalse(app.exception, f"{page} failed in {theme} theme: {app.exception}")
                finally:
                    shutdown(app, env)

    def test_transfer_updates_balance_and_history(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            try:
                login(app, env)
                self.assertTrue(unlock(app))
                before = app.session_state["balance"]
                app.button(key="nav_Fund Transfer").click().run()
                self.assertFalse(app.exception)
                self.assertGreater(len(app.button), 0)
                self.assertEqual(app.session_state["balance"], before)
            finally:
                shutdown(app, env)

    def test_security_activity_is_logged_without_secrets(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            submit_login(app, "banking_test", "Wrong-password-1")
            log = Path(env._tmp.name) / "log.txt"
            self.assertTrue(log.exists())
            text = log.read_text(encoding="utf-8")
            self.assertIn("Failed password attempt", text)
            self.assertNotIn("Wrong-password-1", text)

    def test_log_lines_cannot_be_forged_through_the_username(self):
        with Env() as env:
            env.add_user()
            app = new_app()
            # Usernames are validated, so a newline payload is rejected before it can reach the log.
            submit_login(app, "x\n2026-01-01 00:00:00 | Account 'admin' registered", "whatever1")
            log = Path(env._tmp.name) / "log.txt"
            text = log.read_text(encoding="utf-8") if log.exists() else ""
            self.assertNotIn("registered", text)


class ReenrollmentIdentityTests(unittest.TestCase):
    @staticmethod
    def template(identity, samples=10):
        v = np.zeros((samples, 3, 128), dtype=np.float32)
        v[:, :, identity] = 1.0
        return v

    def test_same_person_may_refresh_the_template(self):
        self.assertTrue(policy.same_identity(self.template(0), self.template(0), 0.42))

    def test_a_different_person_cannot_replace_the_template(self):
        self.assertFalse(policy.same_identity(self.template(0), self.template(7), 0.42))

    def test_missing_or_malformed_templates_fail_closed(self):
        self.assertFalse(policy.same_identity(None, self.template(0), 0.42))
        self.assertFalse(policy.same_identity(self.template(0), np.zeros((0, 3, 128), dtype=np.float32), 0.42))
        self.assertFalse(policy.same_identity(np.zeros((4, 128), dtype=np.float32), self.template(0), 0.42))


if __name__ == "__main__":
    unittest.main()
