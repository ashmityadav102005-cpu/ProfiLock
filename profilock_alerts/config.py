import hmac
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet

PROJECT_DIR = Path(__file__).resolve().parent.parent


def phone_number(value):
    compact = re.sub(r"[ ()-]", "", value.strip())
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", compact):
        raise ValueError("Enter a WhatsApp number with + and its international country code.")
    return compact


def integer(env, name, default, minimum, maximum):
    try:
        value = int(env.get(name) or default)
    except ValueError:
        value = None
    if value is None or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}.")
    return value


@dataclass(frozen=True)
class MetaSettings:
    version: str
    phone_id: str
    waba_id: str
    business_number: str
    text_template: str
    image_template: str
    language: str
    access_token: str = field(repr=False)
    app_secret: str = field(repr=False)
    verify_token: str = field(repr=False)

    @property
    def sender_scope(self):
        return f"{self.waba_id}:{self.phone_id}"

    @classmethod
    def from_env(cls, env):
        names = {
            "version": ("GRAPH_VERSION", r"v[1-9][0-9]*\.[0-9]+"),
            "phone_id": ("PHONE_NUMBER_ID", r"[0-9]+"),
            "waba_id": ("WABA_ID", r"[0-9]+"),
            "business_number": ("BUSINESS_NUMBER", r"\+[1-9][0-9]{6,14}"),
            "text_template": ("TEXT_TEMPLATE", r"[a-z0-9_]{1,512}"),
            "image_template": ("IMAGE_TEMPLATE", r"(?:[a-z0-9_]{1,512})?"),
            "language": ("TEMPLATE_LANGUAGE", r"[a-zA-Z]{2,8}(?:_[a-zA-Z]{2,8})?"),
            "access_token": ("ACCESS_TOKEN", r"[!-~]+"),
            "verify_token": ("WEBHOOK_VERIFY_TOKEN", r"[A-Za-z0-9_-]{24,128}"),
        }
        values, errors = {}, []
        for attribute, (suffix, pattern) in names.items():
            name = "META_WHATSAPP_" + suffix
            value = env.get(name, "").strip()
            if not re.fullmatch(pattern, value):
                errors.append(name)
            values[attribute] = value
        secret = env.get("META_APP_SECRET", "").strip()
        if not re.fullmatch(r"[!-~]+", secret):
            errors.append("META_APP_SECRET")
        if values["image_template"] and values["image_template"] == values["text_template"]:
            errors.append("META_WHATSAPP_IMAGE_TEMPLATE")
        # The verify token travels in a GET query string (proxy/tunnel logs). If it equals the app
        # secret, anyone who sees those logs can sign forged webhook events.
        if secret and values["verify_token"] and hmac.compare_digest(secret, values["verify_token"]):
            errors.append("META_WHATSAPP_WEBHOOK_VERIFY_TOKEN (must differ from META_APP_SECRET)")
        return (None, tuple(errors)) if errors else (cls(**values, app_secret=secret), ())


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    enabled: bool
    meta: MetaSettings | None
    meta_errors: tuple[str, ...]
    retention_days: int
    cooldown_seconds: int
    alert_ttl: int
    max_attempts: int
    snapshot_key: str = field(repr=False)

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        flag = env.get("PROFILOCK_WHATSAPP_ENABLED", "false").strip().lower()
        if flag not in {"true", "false", "1", "0"}:
            raise ValueError("PROFILOCK_WHATSAPP_ENABLED must be true or false.")
        enabled = flag in {"true", "1"}
        meta, errors = MetaSettings.from_env(env) if enabled else (None, ())
        production = env.get("PROFILOCK_ENV", "development").strip().lower() == "production"
        if production:
            # Key files beside the database give no protection if the data directory leaks.
            missing = [name for name in ("PROFILOCK_KEY", "PROFILOCK_SNAPSHOT_KEY") if not env.get(name, "").strip()]
            if missing:
                raise ValueError("Production mode requires " + " and ".join(missing) +
                                 " from a secret store (key files in the data directory are refused).")
            if env.get("PROFILOCK_KEY", "").strip() == env.get("PROFILOCK_SNAPSHOT_KEY", "").strip():
                raise ValueError("PROFILOCK_KEY and PROFILOCK_SNAPSHOT_KEY must be different keys.")
            for name in ("PROFILOCK_KEY", "PROFILOCK_SNAPSHOT_KEY"):
                try:
                    Fernet(env[name].strip().encode("ascii"))
                except (ValueError, UnicodeError):
                    raise ValueError(f"{name} is not a valid Fernet key.") from None
        return cls(
            data_dir=(PROJECT_DIR / (env.get("PROFILOCK_DATA_DIR") or "data")).resolve(),
            enabled=enabled,
            meta=meta,
            meta_errors=errors,
            retention_days=integer(env, "PROFILOCK_SNAPSHOT_RETENTION_DAYS", 7, 1, 365),
            cooldown_seconds=integer(env, "PROFILOCK_ALERT_COOLDOWN_SECONDS", 120, 0, 86400),
            alert_ttl=integer(env, "PROFILOCK_ALERT_TTL_SECONDS", 1800, 60, 86400),
            max_attempts=integer(env, "PROFILOCK_ALERT_MAX_ATTEMPTS", 5, 1, 10),
            snapshot_key=env.get("PROFILOCK_SNAPSHOT_KEY", "").strip(),
        )

    @property
    def db_path(self):
        current = self.data_dir / "profilock.db"
        legacy = self.data_dir / "novabank.db"
        if not current.exists() and legacy.exists():
            try:
                legacy.rename(current)
            except FileNotFoundError:
                # A second process can complete the first-start migration.
                if not current.exists():
                    raise
        return current

    def snapshot_cipher(self):
        if self.snapshot_key:
            return Fernet(self.snapshot_key.encode("ascii"))
        return private_file_cipher(self.data_dir / "snapshot.key")


def private_file_cipher(path):
    """Atomically publish a private key shared by app and alert service."""
    try:
        return Fernet(path.read_bytes())
    except FileNotFoundError:
        pass
    fd, temporary = tempfile.mkstemp(prefix=".key-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(Fernet.generate_key())
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            pass
        return Fernet(path.read_bytes())
    finally:
        Path(temporary).unlink(missing_ok=True)
