"""Shared fixtures: synthetic camera, detector and recognizer, plus helpers that drive the real app.py
through Streamlit's AppTest without a webcam or network access."""
import io
import math
import os
import time
from contextlib import ExitStack, closing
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
from profilock_security import passwords

APP = str(Path(__file__).resolve().parents[1] / "app.py")
EYE_L, EYE_R = 250, 316          # eye x positions -> eye distance 66, midpoint 283


class FakeCamera:
    """Doubles as VideoCapture and FaceDetectorYN.

    motion = "turn":  the nose sweeps smoothly left and right (a real head turn).
    motion = "swap":  the nose flips between two fixed positions every frame (two photos swapped).
    motion = "still": no head movement at all (a single photo).
    """

    def __init__(self, faces=1, motion="turn"):
        self.faces, self.motion = faces, motion
        self.frames = 0
        self.released = False
        self.fail_reads = False      # simulate a disconnected camera
        self.frozen = False          # simulate a frozen feed
        self.crash = False           # simulate the detector crashing

    def isOpened(self):
        return True

    def set(self, *_):
        return True

    def read(self):
        if self.fail_reads:
            return False, None
        if not self.frozen:
            self.frames += 1
        brightness = 100 + 30 * (self.frames % 2)
        return True, np.full((480, 640, 3), brightness, dtype=np.uint8)

    def release(self):
        self.released = True

    def setInputSize(self, _):
        pass

    def _nose(self):
        if self.motion == "swap":
            return 265 if self.frames % 2 else 301
        if self.motion == "still":
            return 283
        return 283 + 20 * math.sin(self.frames * 0.25)

    def detect(self, frame):
        if self.crash:
            raise RuntimeError("synthetic detector failure")
        face = [205, 140, 160, 160, EYE_L, 185, EYE_R, 185, self._nose(), 215, 255, 260, 312, 260, 0.98]
        second = [410, 140, 160, 160, 440, 185, 505, 185, 475, 215, 445, 260, 500, 260, 0.96]
        return None, np.array([face, second][:self.faces], dtype=np.float32)


class FakeRecognizer:
    """Returns a fixed embedding; 'identity' selects which unit vector the live face produces."""

    identity = 0

    def alignCrop(self, img, face):
        return np.zeros((112, 112, 3), dtype=np.uint8)

    def feature(self, aligned):
        v = np.zeros((1, 128), dtype=np.float32)
        v[0, FakeRecognizer.identity] = 1.0
        return v


def template_bytes(identity=0, samples=10):
    v = np.zeros((samples, 3, 128), dtype=np.float32)
    v[:, :, identity] = 1.0
    buf = io.BytesIO()
    np.save(buf, v, allow_pickle=False)
    return buf.getvalue()


def wait_for(condition, timeout=8.0, message="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for {message}.")


class Env:
    """A temporary data directory, keys, store and patched OpenCV/Streamlit context for one test."""

    def __init__(self, extra_env=None, camera=None, client_ip=None):
        self._tmp = TemporaryDirectory()
        self.key = Fernet.generate_key()
        self.env = {"PROFILOCK_DATA_DIR": self._tmp.name, "PROFILOCK_KEY": self.key.decode(), "PROFILOCK_CAMERA": "0",
                    "PROFILOCK_WHATSAPP_ENABLED": "false", "PROFILOCK_SNAPSHOT_KEY": ""}
        self.env.update(extra_env or {})
        self.camera = camera or FakeCamera()
        self.client_ip = client_ip
        self.stack = ExitStack()

    def __enter__(self):
        FakeRecognizer.identity = 0
        self.store = AlertStore(Settings.from_env(self.env))
        self.store.initialize()
        detector = type("DetectorFactory", (), {"create": lambda *a: self.camera})
        recognizer = type("RecognizerFactory", (), {"create": lambda *a: FakeRecognizer()})
        self.stack.enter_context(patch.dict(os.environ, self.env))
        self.stack.enter_context(patch.object(cv2, "VideoCapture", return_value=self.camera))
        self.stack.enter_context(patch.object(cv2, "FaceDetectorYN", detector))
        self.stack.enter_context(patch.object(cv2, "FaceRecognizerSF", recognizer))
        # AppTest has no real socket; pin the client address (None = loopback, as Streamlit reports it).
        self.stack.enter_context(patch.object(ContextProxy, "ip_address", new_callable=PropertyMock,
                                              return_value=self.client_ip))
        return self

    def __exit__(self, *exc):
        self.stack.close()
        self._tmp.cleanup()

    @property
    def db(self):
        return Path(self._tmp.name) / "profilock.db"

    def add_user(self, username="banking_test", password="Test-banking-password!", name="Test User",
                 identity=0, legacy=False, template=True, raw_template=None):
        if legacy:
            import hashlib
            salt = os.urandom(16)
            pwh, salt = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex(), salt.hex()
        else:
            pwh, salt = passwords.hash_password(password)
        with self.store.write() as con:
            uid = con.execute("INSERT INTO users(full_name,username,email,password_hash,salt,created_at)"
                              " VALUES(?,?,?,?,?,?)", (name, username, "demo@example.org", pwh, salt, "test")).lastrowid
            if template:
                blob = raw_template if raw_template is not None else template_bytes(identity)
                con.execute("INSERT INTO face_profiles(user_id,encrypted_face_template,model_version,"
                            "enrollment_timestamp,last_updated) VALUES(?,?,?,?,?)",
                            (uid, Fernet(self.key).encrypt(blob), "test", "test", "test"))
        return uid

    def row(self, sql, *args):
        with closing(connect(self.store.path)) as con:
            return con.execute(sql, args).fetchone()


def new_app():
    app = AppTest.from_file(APP, default_timeout=20).run()
    assert not app.exception, app.exception
    return app


def submit_login(app, username, password):
    app.text_input[0].set_value(username)
    app.text_input[1].set_value(password)
    next(b for b in app.button if b.label == "Login").click().run()
    assert not app.exception, app.exception
    return app


def complete_face(app, camera, rounds=40):
    """Poll the face page until the app reaches the banking stage (or give up)."""
    sh = app.session_state["shared"]
    wait_for(lambda: sh["ts"] > 0, message="first camera frame")
    for _ in range(rounds):
        time.sleep(0.25)
        app.run()
        assert not app.exception, app.exception
        if app.session_state["stage"] == "app":
            return True
    return False


def login(app, env, username="banking_test", password="Test-banking-password!"):
    submit_login(app, username, password)
    assert app.session_state["stage"] == "face"
    assert complete_face(app, env.camera), "face + liveness did not complete"
    return app


def unlock(app, rounds=30):
    """Wait until privacy protection has released after a fresh session start."""
    for _ in range(rounds):
        time.sleep(0.25)
        app.run()
        if not app.session_state["locked"]:
            return True
    return False


def shutdown(app, env):
    """Stop the background camera so the next test can own it."""
    try:
        if app.session_state["stage"] == "app":
            app.button(key="logout_top").click().run()
        else:
            app.session_state["stage"] = "login"
            app.session_state["mode"] = "login"
            app.run()
    finally:
        wait_for(lambda: env.camera.released, timeout=12, message="camera release")


def all_text(app):
    """Every string the server sent for rendering (markdown, captions, alerts, tables, code)."""
    parts = []
    for kind in ("markdown", "caption", "error", "warning", "info", "success", "code", "title", "header",
                 "subheader", "text", "toast"):
        try:
            parts += [str(e.value) for e in getattr(app, kind)]
        except Exception:
            pass
    for t in app.table:
        parts.append(t.value.to_string())
    for w in list(app.text_input) + list(app.button):
        parts.append(str(getattr(w, "label", "")))
        parts.append(str(getattr(w, "value", "")))
    return "\n".join(parts)
