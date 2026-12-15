import hashlib
import io
import math
import os
import time
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import PropertyMock, patch

import cv2
import numpy as np
from cryptography.fernet import Fernet
from streamlit.runtime.context import ContextProxy
from streamlit.testing.v1 import AppTest

from profilock_alerts.config import Settings
from profilock_alerts.store import AlertStore, connect


class TestCamera:
    """Generate variable frames and strong detections without accessing a webcam."""

    faces = 2
    frames = 0

    def __init__(self):
        self.released = False

    def isOpened(self):
        return True

    def set(self, *_):
        return True

    def read(self):
        self.frames += 1
        brightness = 100 + 30 * (self.frames % 2)
        return True, np.full((480, 640, 3), brightness, dtype=np.uint8)

    def release(self):
        self.released = True

    def setInputSize(self, _):
        pass

    def detect(self, frame):
        # A smooth, continuous head turn. (The original fixture flipped the nose between two fixed
        # positions every frame, which is indistinguishable from swapping two photos and is now
        # rejected by the hardened liveness check; see tests/test_security_app.py.)
        nose = 283 + 20 * math.sin(self.frames * 0.25)
        face = [205, 140, 160, 160, 250, 185, 316, 185, nose, 215, 255, 260, 312, 260, 0.98]
        second = [410, 140, 160, 160, 440, 185, 505, 185, 475, 215, 445, 260, 500, 260, 0.96]
        return None, np.array([face, second][:self.faces], dtype=np.float32)


class TestRecognizer:
    def alignCrop(self, img, face):
        return np.zeros((112, 112, 3), dtype=np.uint8)

    def feature(self, aligned):
        return np.eye(1, 128, dtype=np.float32)


class BankingIntegrationTest(unittest.TestCase):
    def wait_for(self, condition, timeout=6):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.05)
        self.fail("Timed out waiting for the application to process synthetic camera frames.")

    def test_real_login_path_captures_and_displays_an_encrypted_incident(self):
        with TemporaryDirectory() as data_dir:
            key = Fernet.generate_key()
            env = {"PROFILOCK_DATA_DIR": data_dir, "PROFILOCK_KEY": key.decode(), "PROFILOCK_CAMERA": "0",
                   "PROFILOCK_WHATSAPP_ENABLED": "false", "PROFILOCK_SNAPSHOT_KEY": ""}
            store = AlertStore(Settings.from_env(env))
            store.initialize()
            username, password = "banking_test", "Test-banking-password!"
            salt = bytes(range(16))
            password_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()
            data = io.BytesIO()
            np.save(data, np.tile(np.eye(1, 128, dtype=np.float32), (1, 3, 1)), allow_pickle=False)
            with store.write() as con:
                user_id = con.execute("INSERT INTO users(full_name,username,email,password_hash,salt,created_at)"
                                      " VALUES(?,?,?,?,?,?)",
                                      ("Test User", username, "demo@example.org", password_hash, salt.hex(), "test")).lastrowid
                con.execute("INSERT INTO face_profiles(user_id,encrypted_face_template,model_version,"
                            "enrollment_timestamp,last_updated) VALUES(?,?,?,?,?)",
                            (user_id, Fernet(key).encrypt(data.getvalue()), "test", "test", "test"))
            camera = TestCamera()
            detector = type("DetectorFactory", (), {"create": lambda *args: camera})
            recognizer = type("RecognizerFactory", (), {"create": lambda *args: TestRecognizer()})
            with (patch.dict(os.environ, env), patch.object(cv2, "VideoCapture", return_value=camera),
                  patch.object(cv2, "FaceDetectorYN", detector), patch.object(cv2, "FaceRecognizerSF", recognizer),
                  patch.object(ContextProxy, "ip_address", new_callable=PropertyMock, return_value=None)):
                self.exercise_banking_app(store, camera, user_id, username, password)

    def exercise_banking_app(self, store, camera, user_id, username, password):
        app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=12).run()
        self.assertFalse(app.exception)
        app.text_input[0].set_value(username)
        app.text_input[1].set_value(password)
        next(button for button in app.button if button.label == "Login").click().run()
        self.assertFalse(app.exception)
        self.assertEqual(app.session_state["stage"], "face")
        try:
            sh = app.session_state["shared"]
            self.wait_for(lambda: sh["state"] == "MULTI")
            self.assertEqual(store.recent(user_id, time.time()), [])
            camera.faces = 1
            self.wait_for(lambda: sh["state"] == "OK" and len(sh["yaw"]) >= 4)
            # Liveness needs a real, continuous turn-and-return, so give it real elapsed time (not 8 instant reruns).
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                app.run()
                self.assertFalse(app.exception)
                if app.session_state["stage"] == "app":
                    break
                time.sleep(0.3)
            self.assertEqual(app.session_state["stage"], "app")
            session_id = app.session_state["session_id"]
            camera.faces = 2
            self.wait_for(lambda: bool(store.recent(user_id, time.time())))
            app.button(key="nav_Security Center").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.table[0].value.iloc[0]["WhatsApp status"], "WhatsApp disabled")
            with closing(connect(store.path)) as con:
                rows = con.execute("SELECT session_id,snapshot,snapshot_state FROM security_incidents WHERE user_id=?",
                                   (user_id,)).fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["session_id"], rows[0]["snapshot_state"]), (session_id, "stored"))
            jpeg = store.cipher.decrypt(rows[0]["snapshot"])
            decoded = cv2.imdecode(np.frombuffer(jpeg, dtype=np.uint8), cv2.IMREAD_COLOR)
            self.assertEqual(decoded.shape[:2], (480, 640))
        finally:
            # Use the normal logout page transition to stop the background camera.
            if app.session_state["stage"] == "app":
                app.button(key="logout_top").click().run()
            else:
                app.session_state["stage"] = "login"
                app.run()
            self.wait_for(lambda: camera.released)


if __name__ == "__main__":
    unittest.main()
