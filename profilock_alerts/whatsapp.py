import logging
import random
import re
import time
from datetime import timezone
from email.utils import parsedate_to_datetime

import requests
from cryptography.fernet import InvalidToken
from urllib3.exceptions import NewConnectionError

from .store import MAX_JPEG_BYTES

LOG = logging.getLogger(__name__)
RATE_ERRORS = {4, 17, 32, 613, 80007, 130429, 131048, 131056, 131057}
IMAGE_ERRORS = {131052, 131053, 132000, 132001, 132012, 132015, 132016}


def message_id(value):
    return isinstance(value, str) and re.fullmatch(r"wamid\.[!-~]{1,500}", value) is not None


def meta_code(value):
    return value if type(value) is int and 0 <= value <= 99999999 else None


def retry_after(value, now):
    try:
        if value.isascii() and value.isdecimal():
            return int(value) if len(value) <= 12 else float("inf")
        parsed = parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return max(0, parsed.timestamp() - now)
    except (ValueError, OverflowError, TypeError):
        return 0


class MetaFailure(Exception):
    def __init__(self, kind, detail, *, code=None, wait=0):
        super().__init__(detail)
        self.kind, self.code, self.wait = kind, code, wait
        self.detail = f"meta_{code}" if code is not None else detail


def preconnection_failure(exc):
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    if isinstance(exc, requests.exceptions.ConnectionError) and exc.args:
        # urllib3 distinguishes DNS/refused connections from resets while sending or reading.
        return isinstance(getattr(exc.args[0], "reason", None), NewConnectionError)
    return False


class GraphClient:
    def __init__(self, meta, session=None, clock=time.time):
        self.meta, self.clock = meta, clock
        self.base_url = f"https://graph.facebook.com/{meta.version}/{meta.phone_id}"
        self.session = session if session is not None else requests.Session()
        self.session.trust_env = False

    def _post(self, endpoint, **params):
        is_message = endpoint == "messages"
        try:
            res = self.session.post(
                f"{self.base_url}/{endpoint}", headers={"Authorization": f"Bearer {self.meta.access_token}"},
                timeout=(5, 15), allow_redirects=False, **params)
        except requests.exceptions.RequestException as exc:
            if not is_message or preconnection_failure(exc):
                raise MetaFailure("retry", "network_unavailable") from None
            raise MetaFailure("uncertain", "send_unconfirmed") from None
        try:
            data = res.json()
        except ValueError:
            data = None
        data = data if isinstance(data, dict) else {}
        status = res.status_code
        if 200 <= status < 300:
            return data
        error = data.get("error")
        code = meta_code(error.get("code")) if isinstance(error, dict) else None
        wait = retry_after(res.headers.get("Retry-After", ""), self.clock())
        if status == 429 or (400 <= status < 500 and status != 408 and code in RATE_ERRORS):
            raise MetaFailure("retry", f"http_{status}", code=code, wait=wait)
        if 400 <= status < 500 and status != 408:
            if isinstance(error, dict) and error.get("is_transient") is True and code not in IMAGE_ERRORS:
                raise MetaFailure("retry", f"http_{status}", code=code, wait=wait)
            raise MetaFailure("reject", f"http_{status}", code=code)
        # A failure after sending the request may hide a successfully created message.
        raise MetaFailure("uncertain" if is_message else "retry", f"http_{status}", code=code, wait=wait)

    def upload(self, jpeg):
        response = self._post(
            "media", data={"messaging_product": "whatsapp", "type": "image/jpeg"},
            files={"file": ("security-snapshot.jpg", jpeg, "image/jpeg")})
        media_id = response.get("id")
        if not isinstance(media_id, str) or not re.fullmatch(r"[0-9]{1,50}", media_id):
            raise MetaFailure("retry", "media_id_missing")
        return media_id

    def send(self, phone, incident_id, media_id=None):
        template = {
            "name": self.meta.image_template if media_id else self.meta.text_template,
            "language": {"code": self.meta.language},
        }
        if media_id:
            template["components"] = [
                {"type": "header", "parameters": [{"type": "image", "image": {"id": media_id}}]},
            ]
        response = self._post("messages", json={
            "messaging_product": "whatsapp", "recipient_type": "individual", "to": phone.lstrip("+"),
            "type": "template", "template": template, "biz_opaque_callback_data": incident_id,
        })
        return self._acceptance(response)

    def request_contact_info(self, wa_user_id):
        response = self._post("messages", json={
            "messaging_product": "whatsapp", "recipient_type": "individual", "recipient": wa_user_id,
            "type": "interactive",
            "interactive": {
                "type": "request_contact_info",
                "body": {"text": "Share your own WhatsApp number to finish verifying ProfiLock security alerts."},
                "action": {"name": "request_contact_info"},
            },
        })
        self._acceptance(response)

    @staticmethod
    def _acceptance(response):
        messages = response.get("messages")
        result = messages[0] if isinstance(messages, list) and messages else None
        if not isinstance(result, dict) or not message_id(result.get("id")):
            raise MetaFailure("uncertain", "message_id_missing")
        provider_status = result.get("message_status")
        if provider_status not in (None, "accepted", "held_for_quality_assessment"):
            raise MetaFailure("uncertain", "unexpected_acceptance_status")
        return "held" if provider_status == "held_for_quality_assessment" else "accepted", result["id"]


class AlertWorker:
    def __init__(self, store, client, clock=time.time):
        self.store, self.client, self.clock = store, client, clock

    def _retry_delay(self, claim, failure):
        backoff = min(300, 5 * 2 ** (claim["attempts"] - 1))
        return max(failure.wait, backoff + random.uniform(0, backoff / 5))

    def _can_retry(self, claim, delay, now):
        return claim["attempts"] < self.store.settings.max_attempts and now + delay < claim["deadline"]

    def _send(self, claim, media_id):
        while True:
            ready = self.store.start_send(claim, "image" if media_id else "text", self.clock())
            if ready == "text_only":
                media_id = None
                continue
            if ready != "ready":
                return
            try:
                status, provider_id = self.client.send(claim["phone"], claim["id"], media_id)
            except MetaFailure as failure:
                now = self.clock()
                if (media_id and failure.kind == "reject" and failure.code in IMAGE_ERRORS
                        and self.store.replace_rejected_image(claim, now)):
                    media_id = None
                    continue
                if failure.kind == "retry":
                    delay = self._retry_delay(claim, failure)
                    if self._can_retry(claim, delay, now):
                        self.store.finish(claim, "sending", "retrying", now, error=failure.detail, delay=delay)
                        return
                status = "unconfirmed" if failure.kind == "uncertain" else "failed"
                self.store.finish(claim, "sending", status, now, error=failure.detail)
            else:
                self.store.finish(claim, "sending", status, self.clock(), provider_id=provider_id)
            return

    def _request_contact(self, claim):
        try:
            self.client.request_contact_info(claim["wa_user_id"])
        except MetaFailure as failure:
            now = self.clock()
            delay = self._retry_delay(claim, failure)
            if failure.kind == "retry" and self._can_retry(claim, delay, now):
                self.store.finish_contact_request(claim["link_id"], "queued", now + delay)
            else:
                status = "unconfirmed" if failure.kind == "uncertain" else "failed"
                self.store.finish_contact_request(claim["link_id"], status)
        else:
            self.store.finish_contact_request(claim["link_id"], "sent")

    def run_once(self):
        if self.client is None:
            return False
        contact = self.store.claim_contact_request(self.clock())
        if contact is not None:
            self._request_contact(contact)
            return True
        claim = self.store.claim(self.clock())
        if claim is None:
            return False
        media_id = None
        if claim["share_snapshot"] and claim["snapshot_consent"] and self.client.meta.image_template:
            try:
                jpeg = self.store.snapshot_for_upload(claim, self.clock())
            except (InvalidToken, OSError, ValueError):
                jpeg = None
                LOG.warning("Could not decrypt a security snapshot. An image will not be attached.")
            if jpeg and len(jpeg) <= MAX_JPEG_BYTES:
                try:
                    media_id = self.client.upload(jpeg)
                except MetaFailure as failure:
                    now = self.clock()
                    delay = self._retry_delay(claim, failure)
                    if failure.kind == "retry" and self._can_retry(claim, delay, now):
                        self.store.finish(claim, "processing", "retrying", now, error=failure.detail, delay=delay)
                        return True
        self._send(claim, media_id)
        return True

    def serve(self, stop):
        next_prune = 0.0
        while not stop.is_set():
            try:
                if time.monotonic() >= next_prune:
                    self.store.prune(self.clock())
                    next_prune = time.monotonic() + 60
                if self.run_once():
                    continue
            except Exception as exc:
                LOG.warning("WhatsApp outbox operation failed (%s).", type(exc).__name__)
            stop.wait(1)
