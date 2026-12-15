import hashlib
import hmac
import json
import logging
import re
import sqlite3
import threading
import time
from contextlib import asynccontextmanager

from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from .whatsapp import message_id, meta_code

LOG = logging.getLogger(__name__)
MAX_WEBHOOK_BYTES = 3 * 1024 * 1024
PHONE_DIGITS = re.compile(r"[1-9][0-9]{6,14}")
SCOPED_USER_ID = re.compile(r"[A-Z]{2}\.[A-Za-z0-9]{1,128}")
CORRELATION = re.compile(r"[a-f0-9]{32}")


def objects(value):
    if isinstance(value, list):
        yield from (item for item in value if isinstance(item, dict))


def verify_signature(body, supplied, secret):
    if not re.fullmatch(r"sha256=[a-f0-9]{64}", supplied):
        return False
    expected = hmac.new(secret.encode("utf-8"), bytes(body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(supplied[7:], expected)


def scoped_user_id(value):
    return value if isinstance(value, str) and SCOPED_USER_ID.fullmatch(value) else None


def process_inbound(store, con, inbound, now):
    provider_id, timestamp = inbound.get("id"), inbound.get("timestamp")
    if (not message_id(provider_id) or not isinstance(timestamp, str)
            or not re.fullmatch(r"[0-9]{1,12}", timestamp)):
        return
    message_at = int(timestamp)
    sender = inbound.get("from")
    phone = "+" + sender if isinstance(sender, str) and PHONE_DIGITS.fullmatch(sender) else None
    if inbound.get("type") == "system":
        system = inbound.get("system")
        if isinstance(system, dict) and system.get("type") in ("user_changed_number", "user_changed_user_id"):
            previous = scoped_user_id(system.get("previous_user_id"))
            if phone or previous:
                store.revoke_sender(con, provider_id, phone, previous, message_at, now)
        return
    wa_user_id = scoped_user_id(inbound.get("from_user_id"))
    if not phone and not wa_user_id:
        return
    if inbound.get("type") == "text" and isinstance(inbound.get("text"), dict):
        body = inbound["text"].get("body")
        if isinstance(body, str) and len(body) <= 100:
            store.apply_inbound(con, provider_id, phone, wa_user_id, body, message_at, now)
    elif inbound.get("type") == "contacts" and wa_user_id:
        # Only Meta's request-contact-info response attests to the sender's own number.
        shared_numbers = set()
        for contact in objects(inbound.get("contacts")):
            if contact.get("origin") == "contact_request":
                for item in objects(contact.get("phones")):
                    candidate = item.get("wa_id")
                    if isinstance(candidate, str) and PHONE_DIGITS.fullmatch(candidate):
                        shared_numbers.add("+" + candidate)
        if len(shared_numbers) == 1:
            store.apply_shared_number(con, provider_id, shared_numbers.pop(), wa_user_id, message_at, now)


def process_events(store, meta, payload, now):
    if not isinstance(payload, dict) or payload.get("object") != "whatsapp_business_account":
        return
    with store.write() as con:
        for entry in objects(payload.get("entry")):
            if entry.get("id") != meta.waba_id:
                continue
            for change in objects(entry.get("changes")):
                value = change.get("value")
                if change.get("field") != "messages" or not isinstance(value, dict):
                    continue
                metadata = value.get("metadata")
                if not isinstance(metadata, dict) or metadata.get("phone_number_id") != meta.phone_id:
                    continue
                for status_event in objects(value.get("statuses")):
                    state, provider_id = status_event.get("status"), status_event.get("id")
                    if state not in ("sent", "delivered", "read", "failed") or not message_id(provider_id):
                        continue
                    correlation = status_event.get("biz_opaque_callback_data") or None
                    if correlation is not None and (not isinstance(correlation, str) or not CORRELATION.fullmatch(correlation)):
                        continue
                    error = None
                    if state == "failed":
                        first = next(objects(status_event.get("errors")), {})
                        code = meta_code(first.get("code"))
                        error = f"meta_{code}" if code is not None else "provider_failed"
                    store.apply_status(con, provider_id, correlation, state, error, now)
                for inbound in objects(value.get("messages")):
                    process_inbound(store, con, inbound, now)


def create_app(store, meta, worker=None, clock=time.time):
    @asynccontextmanager
    async def lifespan(app):
        stop = threading.Event()
        worker_thread = None
        if worker is not None:
            worker_thread = threading.Thread(target=worker.serve, args=(stop,), name="whatsapp-outbox", daemon=True)
            worker_thread.start()
        try:
            yield
        finally:
            stop.set()
            if worker_thread is not None:
                await run_in_threadpool(worker_thread.join, 30)

    async def healthz(request):
        return PlainTextResponse("ok")

    async def webhook(request):
        if meta is None:
            return PlainTextResponse("WhatsApp disabled", status_code=503)
        if request.method == "GET":
            query = request.query_params
            token, challenge = query.get("hub.verify_token", ""), query.get("hub.challenge", "")
            if (query.get("hub.mode") == "subscribe" and token.isascii()
                    and hmac.compare_digest(token, meta.verify_token) and re.fullmatch(r"[!-~]{1,128}", challenge)):
                return PlainTextResponse(challenge)
            return PlainTextResponse("Forbidden", status_code=403)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_WEBHOOK_BYTES:
                return PlainTextResponse("Payload too large", status_code=413)
            body.extend(chunk)
        if not verify_signature(body, request.headers.get("X-Hub-Signature-256", ""), meta.app_secret):
            return PlainTextResponse("Forbidden", status_code=403)
        try:
            payload = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            return PlainTextResponse("Invalid webhook JSON", status_code=400)
        try:
            await run_in_threadpool(process_events, store, meta, payload, clock())
        except sqlite3.Error as exc:
            LOG.warning("WhatsApp webhook could not update SQLite (%s).", type(exc).__name__)
            return PlainTextResponse("Retry later", status_code=503)
        return PlainTextResponse("ok")

    app = Starlette(routes=[
        Route("/healthz", healthz, methods=["GET"]),
        Route("/webhooks/whatsapp", webhook, methods=["GET", "POST"]),
    ], lifespan=lifespan)
    return SecurityHeaders(app)


SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"strict-transport-security", b"max-age=31536000"),
]


class SecurityHeaders:
    """ASGI wrapper that adds defensive headers to every HTTP response (the service serves no HTML)."""

    def __init__(self, app):
        self.app = app

    def __getattr__(self, name):   # expose router/state etc. of the wrapped Starlette app
        return getattr(self.app, name)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def wrapped(event):
            if event["type"] == "http.response.start":
                names = {name.lower() for name, _ in event.get("headers", [])}
                event = dict(event, headers=list(event.get("headers", [])) +
                             [(k, v) for k, v in SECURITY_HEADERS if k not in names])
            await send(event)

        return await self.app(scope, receive, wrapped)
