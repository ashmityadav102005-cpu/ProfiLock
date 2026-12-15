from pathlib import Path
import hashlib
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from functools import cached_property

from .config import phone_number

MAX_JPEG_BYTES = 5_000_000
VERIFY_TTL = 600
CLAIM_TTL = 120
INBOUND_TTL = 8 * 86400
STATUS_RANK = {"sending": 0, "unconfirmed": 0, "accepted": 1, "held": 1,
               "sent": 2, "failed": 3, "delivered": 4, "read": 5}
LOG = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    user_id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT NOT NULL, username TEXT UNIQUE NOT NULL,
    email TEXT NOT NULL, password_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS face_profiles(
    face_profile_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    encrypted_face_template BLOB NOT NULL, model_version TEXT NOT NULL,
    enrollment_timestamp TEXT NOT NULL, last_updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auth_throttle(
    username TEXT PRIMARY KEY, pw_fails INTEGER DEFAULT 0, face_fails INTEGER DEFAULT 0, locked_until REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS whatsapp_links(
    user_id INTEGER PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    link_id TEXT UNIQUE NOT NULL,
    sender_scope TEXT NOT NULL,
    phone TEXT NOT NULL,
    consent_at REAL NOT NULL,
    snapshot_consent INTEGER NOT NULL,
    verified_at REAL,
    challenge_hash TEXT,
    challenge_expires_at REAL,
    wa_user_id TEXT,
    contact_state TEXT,
    contact_attempts INTEGER NOT NULL DEFAULT 0,
    contact_due_at REAL);
CREATE INDEX IF NOT EXISTS whatsapp_link_phone ON whatsapp_links(phone);
CREATE TABLE IF NOT EXISTS whatsapp_inbound(
    message_id TEXT PRIMARY KEY,
    expires_at REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS whatsapp_early_status(
    message_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    error TEXT,
    expires_at REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS security_incidents(
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    occurred_at REAL NOT NULL,
    face_count INTEGER NOT NULL,
    snapshot BLOB,
    snapshot_state TEXT NOT NULL,
    snapshot_expires_at REAL NOT NULL,
    link_id TEXT,
    share_snapshot INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    status_at REAL NOT NULL,
    next_attempt_at REAL NOT NULL,
    deadline REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    claim_token TEXT,
    lease_until REAL,
    send_started_at REAL,
    attachment TEXT,
    provider_message_id TEXT UNIQUE,
    last_error TEXT);
CREATE INDEX IF NOT EXISTS security_incidents_user_time ON security_incidents(user_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_incidents_queue ON security_incidents(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS security_incidents_snapshot_expiry ON security_incidents(snapshot_expires_at)
    WHERE snapshot IS NOT NULL;
"""


def connect(path, timeout=10):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, timeout=timeout)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA secure_delete=ON")
    return con


def _restrict_permissions(path):
    """Owner-only access to the database and its WAL files on POSIX. Windows relies on folder ACLs."""
    if os.name != "posix":
        return
    for candidate in (Path(path), Path(f"{path}-wal"), Path(f"{path}-shm")):
        try:
            candidate.chmod(0o600)
        except FileNotFoundError:
            pass


def challenge_hash(code):
    return hashlib.sha256(code.encode("ascii")).hexdigest()


class AlertStore:
    def __init__(self, settings):
        self.settings = settings
        self.settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = settings.db_path
        self.sender_scope = settings.meta.sender_scope if settings.meta else ""

    @cached_property
    def cipher(self):
        return self.settings.snapshot_cipher()

    def initialize(self):
        with closing(connect(self.path)) as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(SCHEMA)
            # Additive migration: consecutive lockout count drives exponential back-off.
            columns = {row["name"] for row in con.execute("PRAGMA table_info(auth_throttle)")}
            if "lockouts" not in columns:
                con.execute("ALTER TABLE auth_throttle ADD COLUMN lockouts INTEGER NOT NULL DEFAULT 0")
        _restrict_permissions(self.path)
        self.prune(time.time())

    @contextmanager
    def write(self, timeout=5):
        with closing(connect(self.path, timeout)) as con, con:
            con.execute("BEGIN IMMEDIATE")
            yield con

    def prune(self, now):
        with self.write() as con:
            con.execute(
                "UPDATE security_incidents SET snapshot=NULL, snapshot_state='expired'"
                " WHERE snapshot IS NOT NULL AND snapshot_expires_at<=?", (now,))
            con.execute("DELETE FROM whatsapp_inbound WHERE expires_at<=?", (now,))
            con.execute("DELETE FROM whatsapp_early_status WHERE expires_at<=?", (now,))
            con.execute(
                "DELETE FROM whatsapp_links WHERE verified_at IS NULL AND challenge_expires_at<=?", (now,))

    def link(self, user_id):
        with closing(connect(self.path)) as con:
            return con.execute(
                "SELECT phone, link_id, verified_at, challenge_expires_at, snapshot_consent, contact_state"
                " FROM whatsapp_links WHERE user_id=? AND sender_scope=?", (user_id, self.sender_scope)).fetchone()

    def request_link(self, user_id, phone, share_snapshot, now):
        if not self.sender_scope:
            raise ValueError("WhatsApp configuration is required.")
        phone = phone_number(phone)
        code, link_id = secrets.token_hex(12), secrets.token_hex(16)
        with self.write() as con:
            changed = con.execute("""
                INSERT INTO whatsapp_links(user_id, link_id, sender_scope, phone, consent_at, snapshot_consent,
                                           challenge_hash, challenge_expires_at)
                VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(user_id) DO UPDATE SET link_id=excluded.link_id, phone=excluded.phone,
                    sender_scope=excluded.sender_scope,
                    consent_at=excluded.consent_at, snapshot_consent=excluded.snapshot_consent, verified_at=NULL,
                    challenge_hash=excluded.challenge_hash, challenge_expires_at=excluded.challenge_expires_at,
                    wa_user_id=NULL,contact_state=NULL,contact_attempts=0,contact_due_at=NULL
                WHERE whatsapp_links.verified_at IS NULL OR whatsapp_links.sender_scope<>excluded.sender_scope
            """, (user_id, link_id, self.sender_scope, phone, now, int(share_snapshot),
                  challenge_hash(code), now + VERIFY_TTL)).rowcount
            if not changed:
                raise ValueError("Disconnect the current WhatsApp number before linking another one.")
        return link_id, f"PROFILELOCK VERIFY {code}"

    def set_snapshot_consent(self, user_id, link_id, allowed):
        with self.write() as con:
            con.execute(
                "UPDATE whatsapp_links SET snapshot_consent=?"
                " WHERE user_id=? AND link_id=? AND verified_at IS NOT NULL", (int(allowed), user_id, link_id))
            if not allowed:
                # Turning sharing back on later applies only to future incidents.
                con.execute(
                    "UPDATE security_incidents SET share_snapshot=0 WHERE user_id=? AND link_id=?"
                    " AND status IN ('queued','retrying','processing')", (user_id, link_id))

    def disconnect(self, user_id, link_id, now):
        with self.write() as con:
            con.execute("DELETE FROM whatsapp_links WHERE user_id=? AND link_id=?", (user_id, link_id))
            self._cancel_unlinked(con, now)

    def _cancel_unlinked(self, con, now):
        con.execute("""
            UPDATE security_incidents SET status='cancelled', status_at=?, last_error='link_revoked',
                claim_token=NULL, lease_until=NULL
            WHERE status IN ('queued','retrying','processing') AND NOT EXISTS (
                SELECT 1 FROM whatsapp_links AS l WHERE l.user_id=security_incidents.user_id
                    AND l.link_id=security_incidents.link_id AND l.verified_at IS NOT NULL AND l.sender_scope=?)
        """, (now, self.sender_scope))

    @staticmethod
    def _new_inbound(con, message_id, message_at, now):
        if not now - INBOUND_TTL <= message_at <= now + 60:
            return False
        return bool(con.execute(
            "INSERT INTO whatsapp_inbound(message_id,expires_at) VALUES(?,?) ON CONFLICT DO NOTHING",
            (message_id, now + INBOUND_TTL),
        ).rowcount)

    def apply_inbound(self, con, message_id, phone, wa_user_id, body, message_at, now):
        body = body.strip().upper()
        verify = re.fullmatch(r"PROFILELOCK VERIFY ([0-9A-F]{24})", body)
        if body in {"STOP", "UNSUBSCRIBE"}:
            self.revoke_sender(con, message_id, phone, wa_user_id, message_at, now)
            return
        if not verify or not self._new_inbound(con, message_id, message_at, now):
            return
        if phone:
            con.execute("""
                UPDATE whatsapp_links SET verified_at=?, challenge_hash=NULL, challenge_expires_at=NULL,
                    wa_user_id=?,contact_state=NULL,contact_due_at=NULL
                WHERE phone=? AND challenge_hash=? AND verified_at IS NULL AND challenge_expires_at>?
                    AND sender_scope=?
            """, (now, wa_user_id, phone, challenge_hash(verify[1].lower()), now, self.sender_scope))
        elif wa_user_id:
            con.execute("""
                UPDATE whatsapp_links SET wa_user_id=?,contact_state='queued',contact_due_at=?
                WHERE challenge_hash=? AND verified_at IS NULL AND challenge_expires_at>? AND wa_user_id IS NULL
                    AND sender_scope=?
            """, (wa_user_id, now, challenge_hash(verify[1].lower()), now, self.sender_scope))

    def revoke_sender(self, con, message_id, phone, wa_user_id, message_at, now):
        if not self._new_inbound(con, message_id, message_at, now):
            return
        # Compare to the message timestamp so a delayed event cannot revoke later consent.
        con.execute("DELETE FROM whatsapp_links WHERE (phone=? OR wa_user_id=?) AND CAST(consent_at AS INTEGER)<=?"
                    " AND sender_scope=?", (phone, wa_user_id, message_at, self.sender_scope))
        self._cancel_unlinked(con, now)

    def apply_shared_number(self, con, message_id, phone, wa_user_id, message_at, now):
        if self._new_inbound(con, message_id, message_at, now):
            con.execute("""
                UPDATE whatsapp_links SET verified_at=?,challenge_hash=NULL,challenge_expires_at=NULL,
                    contact_state=NULL,contact_due_at=NULL
                WHERE phone=? AND wa_user_id=? AND verified_at IS NULL AND challenge_expires_at>?
                    AND contact_state IN ('requesting','sent','unconfirmed')
                    AND CAST(consent_at AS INTEGER)<=? AND sender_scope=?
            """, (now, phone, wa_user_id, now, message_at, self.sender_scope))

    def claim_contact_request(self, now):
        with self.write() as con:
            row = con.execute("""
                SELECT link_id, wa_user_id, contact_attempts, challenge_expires_at AS deadline
                FROM whatsapp_links WHERE contact_state='queued' AND contact_due_at<=? AND challenge_expires_at>?
                    AND sender_scope=?
                ORDER BY contact_due_at LIMIT 1
            """, (now, now, self.sender_scope)).fetchone()
            if row is None:
                return None
            con.execute("""
                UPDATE whatsapp_links SET contact_state='requesting',contact_attempts=contact_attempts+1
                WHERE link_id=?
            """, (row["link_id"],))
            return dict(row) | {"attempts": row["contact_attempts"] + 1}

    def finish_contact_request(self, link_id, status, due_at=None):
        with self.write() as con:
            con.execute("""
                UPDATE whatsapp_links SET contact_state=?,contact_due_at=?
                WHERE link_id=? AND verified_at IS NULL AND contact_state='requesting'
            """, (status, due_at, link_id))

    def record(self, incident, jpeg, now):
        ciphertext = None
        if jpeg and len(jpeg) <= MAX_JPEG_BYTES:
            try:
                ciphertext = self.cipher.encrypt(jpeg)
            except (OSError, ValueError):
                LOG.warning("Could not encrypt security snapshot.")
        with self.write(timeout=1) as con:
            if con.execute("SELECT 1 FROM security_incidents WHERE id=?", (incident.id,)).fetchone():
                return
            status, link_id, share_snapshot = "disabled", None, False
            if self.settings.enabled:
                status = "not_configured" if self.settings.meta is None else "not_linked"
            if self.settings.meta is not None:
                recipient = con.execute(
                    "SELECT link_id, snapshot_consent FROM whatsapp_links"
                    " WHERE user_id=? AND verified_at IS NOT NULL AND sender_scope=?",
                    (incident.user_id, self.sender_scope)).fetchone()
                if recipient:
                    status = "queued"
                    link_id = recipient["link_id"]
                    share_snapshot = bool(recipient["snapshot_consent"] and self.settings.meta.image_template and ciphertext)
                    if self.settings.cooldown_seconds and con.execute("""
                        SELECT 1 FROM security_incidents WHERE user_id=? AND occurred_at>=?
                            AND link_id IS NOT NULL AND status NOT IN ('cancelled','suppressed','expired')
                    """, (incident.user_id, incident.occurred_at - self.settings.cooldown_seconds)).fetchone():
                        status = "suppressed"
            con.execute("""
                INSERT INTO security_incidents(id,user_id,session_id,occurred_at,face_count,snapshot,
                    snapshot_state,snapshot_expires_at,link_id,share_snapshot,status,status_at,next_attempt_at,deadline)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (incident.id, incident.user_id, incident.session_id, incident.occurred_at, incident.face_count,
                  ciphertext, "stored" if ciphertext else "unavailable",
                  incident.occurred_at + self.settings.retention_days * 86400,
                  link_id, int(share_snapshot), status, now, now, incident.occurred_at + self.settings.alert_ttl))

    def recent(self, user_id, now, limit=12):
        with closing(connect(self.path, timeout=1)) as con:
            return con.execute("""
                SELECT occurred_at,face_count,status,attachment,
                    CASE WHEN snapshot_state='stored' AND snapshot_expires_at<=? THEN 'expired'
                         ELSE snapshot_state END AS snapshot_state
                FROM security_incidents WHERE user_id=? ORDER BY occurred_at DESC LIMIT ?
            """, (now, user_id, limit)).fetchall()

    def claim(self, now):
        with self.write() as con:
            self._cancel_unlinked(con, now)
            con.execute("""
                UPDATE security_incidents SET status='unconfirmed', status_at=?, last_error='send_interrupted',
                    lease_until=NULL WHERE status='sending' AND lease_until<=?
            """, (now, now))
            con.execute("""
                UPDATE security_incidents SET status='retrying',status_at=?,next_attempt_at=?,
                    claim_token=NULL,lease_until=NULL WHERE status='processing' AND lease_until<=?
            """, (now, now, now))
            con.execute("""
                UPDATE security_incidents SET status='expired',status_at=?,last_error='alert_expired'
                WHERE status IN ('queued','retrying') AND deadline<=?
            """, (now, now))
            con.execute("""
                UPDATE security_incidents SET status='failed',status_at=?,last_error='retry_limit'
                WHERE status IN ('queued','retrying') AND attempts>=?
            """, (now, self.settings.max_attempts))
            row = con.execute("""
                SELECT i.id, i.attempts, i.deadline, i.share_snapshot, l.phone, l.snapshot_consent
                FROM security_incidents AS i
                JOIN whatsapp_links AS l ON l.link_id=i.link_id AND l.user_id=i.user_id
                WHERE i.status IN ('queued','retrying') AND i.next_attempt_at<=?
                ORDER BY i.occurred_at LIMIT 1
            """, (now,)).fetchone()
            if row is None:
                return None
            token = secrets.token_hex(16)
            con.execute("""
                UPDATE security_incidents SET status='processing',status_at=?,claim_token=?,lease_until=?,attempts=attempts+1
                WHERE id=?
            """, (now, token, now + CLAIM_TTL, row["id"]))
            return dict(row) | {"claim_token": token, "attempts": row["attempts"] + 1}

    def snapshot_for_upload(self, claim, now):
        with closing(connect(self.path)) as con:
            row = con.execute("""
                SELECT i.snapshot FROM security_incidents AS i
                JOIN whatsapp_links AS l ON i.link_id=l.link_id AND i.user_id=l.user_id
                WHERE i.id=? AND i.claim_token=? AND i.status='processing' AND i.lease_until>?
                    AND i.deadline>? AND i.snapshot_expires_at>? AND i.share_snapshot=1
                    AND l.verified_at IS NOT NULL AND l.snapshot_consent=1 AND l.sender_scope=?
            """, (claim["id"], claim["claim_token"], now, now, now, self.sender_scope)).fetchone()
        return self.cipher.decrypt(row["snapshot"]) if row and row["snapshot"] else None

    def start_send(self, claim, attachment, now):
        with self.write() as con:
            self._cancel_unlinked(con, now)
            row = con.execute("""
                SELECT i.deadline, i.share_snapshot, i.snapshot_expires_at, l.snapshot_consent
                FROM security_incidents AS i JOIN whatsapp_links AS l ON i.link_id=l.link_id AND i.user_id=l.user_id
                WHERE i.id=? AND i.claim_token=? AND i.status='processing' AND i.lease_until>?
                    AND l.verified_at IS NOT NULL
            """, (claim["id"], claim["claim_token"], now)).fetchone()
            if row is None:
                return "stale"
            if row["deadline"] <= now:
                con.execute(
                    "UPDATE security_incidents SET status='expired',status_at=?,last_error='alert_expired',"
                    " claim_token=NULL,lease_until=NULL WHERE id=?", (now, claim["id"]))
                return "stale"
            if attachment == "image" and (not row["share_snapshot"] or not row["snapshot_consent"]
                                          or row["snapshot_expires_at"] <= now):
                return "text_only"
            con.execute("""
                UPDATE security_incidents SET status='sending', status_at=?, send_started_at=?,
                    lease_until=?, attachment=? WHERE id=?
            """, (now, now, now + CLAIM_TTL, attachment, claim["id"]))
            return "ready"

    def replace_rejected_image(self, claim, now):
        with self.write() as con:
            return bool(con.execute("""
                UPDATE security_incidents SET status='processing',status_at=?,share_snapshot=0,
                    send_started_at=NULL,attachment=NULL,lease_until=?
                WHERE id=? AND claim_token=? AND status='sending' AND lease_until>? AND provider_message_id IS NULL
            """, (now, now + CLAIM_TTL, claim["id"], claim["claim_token"], now)).rowcount)

    def finish(self, claim, expected, status, now, *, error=None, provider_id=None, delay=0):
        with self.write() as con:
            changed = con.execute("""
                UPDATE security_incidents SET status=?,status_at=?,last_error=?,provider_message_id=?,
                    next_attempt_at=?,claim_token=NULL,lease_until=NULL,
                    send_started_at=CASE WHEN ?='retrying' THEN NULL ELSE send_started_at END
                WHERE id=? AND claim_token=? AND (status=? OR (? IS NOT NULL AND status='unconfirmed'))
            """, (status, now, error, provider_id, now + delay, status,
                  claim["id"], claim["claim_token"], expected, provider_id)).rowcount
            if changed and provider_id:
                early = con.execute("SELECT status,error FROM whatsapp_early_status WHERE message_id=? AND expires_at>?",
                                    (provider_id, now)).fetchone()
                if early:
                    self.apply_status(con, provider_id, claim["id"], early["status"], early["error"], now)
                    con.execute("DELETE FROM whatsapp_early_status WHERE message_id=?", (provider_id,))

    @staticmethod
    def apply_status(con, provider_id, correlation, status, error, now):
        row = con.execute("SELECT * FROM security_incidents WHERE provider_message_id=?", (provider_id,)).fetchone()
        if row is None and correlation:
            row = con.execute("SELECT * FROM security_incidents WHERE id=?", (correlation,)).fetchone()
        if row is None and not correlation:
            # Some deliveries have no callback data and can arrive before the POST response.
            if con.execute("SELECT 1 FROM security_incidents WHERE status='sending' LIMIT 1").fetchone():
                previous = con.execute("SELECT status FROM whatsapp_early_status WHERE message_id=?",
                                       (provider_id,)).fetchone()
                if previous is None or STATUS_RANK[previous["status"]] < STATUS_RANK[status]:
                    con.execute("""
                        INSERT INTO whatsapp_early_status(message_id,status,error,expires_at) VALUES(?,?,?,?)
                        ON CONFLICT(message_id) DO UPDATE SET status=excluded.status,error=excluded.error,
                            expires_at=excluded.expires_at
                    """, (provider_id, status, error, now + 300))
            return
        if (row is None or row["send_started_at"] is None
                or (correlation and correlation != row["id"])
                or row["provider_message_id"] not in (None, provider_id)
                or STATUS_RANK.get(row["status"], 99) >= STATUS_RANK[status]):
            return
        con.execute("""
            UPDATE security_incidents SET status=?,status_at=?,last_error=?,
                provider_message_id=?,claim_token=NULL,lease_until=NULL WHERE id=?
        """, (status, now, error, provider_id, row["id"]))
