"""Small, testable security policy helpers used by app.py."""
import csv
import io
import ipaddress
import os
import re

import numpy as np

# OpenCV's published cosine-similarity threshold for SFace. Anything lower accepts more impostors.
FACE_THRESHOLD_FLOOR = 0.363
FACE_THRESHOLD_DEFAULT = 0.42
FACE_THRESHOLD_MAX = 0.70

_CONTROL = re.compile("[\\x00-\\x1f\\x7f\\u2028\\u2029]")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _float(env, name, default):
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number.") from None


def face_threshold(env=None):
    """Server-side face-match threshold. Values below OpenCV's floor are rejected, not silently used."""
    env = os.environ if env is None else env
    value = _float(env, "PROFILOCK_FACE_THRESHOLD", FACE_THRESHOLD_DEFAULT)
    if not FACE_THRESHOLD_FLOOR <= value <= FACE_THRESHOLD_MAX:
        raise ValueError(f"PROFILOCK_FACE_THRESHOLD must be between {FACE_THRESHOLD_FLOOR} and {FACE_THRESHOLD_MAX}.")
    return value


def effective_threshold(server_threshold, user_preference):
    """Users may make matching stricter for their session, never looser than the server setting."""
    try:
        preference = float(user_preference)
    except (TypeError, ValueError):
        preference = server_threshold
    return min(max(server_threshold, preference), FACE_THRESHOLD_MAX)


def int_setting(env, name, default, minimum, maximum):
    raw = (env.get(name) or "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError:
        value = None
    if value is None or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}.")
    return value


def session_expired(started_at, now, max_seconds):
    return started_at is None or now - started_at >= max_seconds


def lockout_seconds(previous_lockouts, base=60, cap=3600):
    """Exponential back-off for repeated lockouts: 60s, 120s, 240s ... capped at one hour."""
    return min(cap, base * 2 ** max(0, min(int(previous_lockouts), 16)))


def clean_log(message, limit=500):
    """Strip control characters (prevents forged log lines) and bound the length."""
    text = _CONTROL.sub(" ", str(message))
    return text if len(text) <= limit else text[:limit] + "..."


def csv_cell(value):
    """Neutralise spreadsheet formula injection in exported CSV cells."""
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def statement_csv(txns):
    """RFC 4180 quoting plus formula neutralisation, so remarks such as =HYPERLINK(...) stay inert text."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["Date", "Description", "Reference", "Type", "Amount", "Status"])
    for r in txns:
        writer.writerow([csv_cell(r["date"]), csv_cell(r["desc"]), csv_cell(r["ref"]), csv_cell(r["type"]),
                         f'{float(r["amt"]):.2f}', csv_cell(r["status"])])
    return out.getvalue()


def is_local_client(ip_address):
    """Streamlit reports None for loopback connections; anything else must be a loopback literal."""
    if ip_address is None:
        return True
    try:
        return ipaddress.ip_address(str(ip_address).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def truthy(env, name):
    value = (env.get(name) or "false").strip().lower()
    if value not in {"true", "false", "1", "0"}:
        raise ValueError(f"{name} must be true or false.")
    return value in {"true", "1"}


def same_identity(old, new, threshold):
    """Re-enrollment guard: the mean of each new whole-face sample's best match against the stored
    template must clear the face threshold, so a different person cannot overwrite an account's face."""
    if old is None or new is None or old.ndim != 3 or new.ndim != 3 or not len(old) or not len(new):
        return False
    scores = [float(np.max(old[:, 0] @ v[0])) for v in new]
    return float(np.mean(scores)) >= threshold
