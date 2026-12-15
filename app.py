"""ProfiLock - premium digital banking front end with built-in shoulder-surfing protection.
Face detection / LBPH matching logic is carried over from the original DHANANJAY prototype."""
import base64, hashlib, html, io, logging, math, os, re, secrets, sqlite3, threading, time, urllib.request
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse

import cv2, numpy as np, streamlit as st
from cryptography.fernet import Fernet, InvalidToken
import streamlit.components.v1 as components

from profilock_alerts.config import Settings, private_file_cipher
from profilock_alerts.detection import IncidentGate
from profilock_alerts.store import AlertStore, connect
from profilock_security import liveness, passwords, policy

st.set_page_config(page_title="ProfiLock | Internet Banking", page_icon="🏦", layout="wide",
                   initial_sidebar_state="auto")

BASE_DIR = Path(__file__).parent
try:
    ALERT_SETTINGS = Settings.from_env()
    SIM_DEFAULT = policy.face_threshold()          # server-side face-match threshold (>= OpenCV's 0.363)
    SESSION_MAX = policy.int_setting(os.environ, "PROFILOCK_SESSION_MAX_SECONDS", 1800, 300, 43200)
    ALLOW_REMOTE = policy.truthy(os.environ, "PROFILOCK_ALLOW_REMOTE_CLIENTS")
except ValueError as exc:
    st.error(str(exc))
    st.stop()

# The webcam belongs to the computer running this server. A browser on another machine would see and
# drive that camera, so remote clients are refused unless an operator explicitly allows them.
if not ALLOW_REMOTE and not policy.is_local_client(st.context.ip_address):
    st.error("ProfiLock only accepts connections from the computer it runs on.")
    st.stop()
DATA_DIR = ALERT_SETTINGS.data_dir
LOG_PATH = DATA_DIR / "log.txt"
KEY_PATH = DATA_DIR / "secret.key"
LOG = logging.getLogger("profilock")
MODEL_DIR = BASE_DIR / "models"
YUNET = MODEL_DIR / "face_detection_yunet_2023mar.onnx"
SFACE = MODEL_DIR / "face_recognition_sface_2021dec.onnx"
_ZOO = "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/"
MODELS = {  # official OpenCV Zoo models; bundled in /models, re-downloaded and SHA-256 verified if missing
    YUNET: (_ZOO + "face_detection_yunet/face_detection_yunet_2023mar.onnx",
            "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4"),
    SFACE: (_ZOO + "face_recognition_sface/face_recognition_sface_2021dec.onnx",
            "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79")}
MODEL_VERSION = "yunet2023mar+sface2021dec+regions-v1"
ENROLL_SAMPLES = 10      # face samples captured at registration
YAW_NEEDED = 0.22        # head-turn (nose offset / eye distance) required by the liveness check
REVERIFY_AFTER = 30      # seconds away after which a fresh liveness check is required
AUTO_LOGOUT_AFTER = 60   # seconds continuously away from the screen after which the session is logged out
FACE_STAGE_TIMEOUT = 120 # seconds allowed to complete face + liveness after the password step
LOG_MAX_BYTES = 1_000_000
esc = html.escape
CAM_HELP = ("Starting the camera... If it does not start, close other apps using the webcam (Zoom, Teams, Camera app) and check "
            "Windows Settings > Privacy & security > Camera > 'Let desktop apps access your camera' is ON.")

# ------------------------------------------------------------------ theme
TOK = {
 "light": dict(scheme="light", bg="#F5F7FA", surface="#FFFFFF", text="#172B4D", muted="#5E6C84", line="#E1E6EE",
               sky="#EAF3FB", nav="#102B4E", inp="#FFFFFF", btn="#102B4E", btnh="#1769AA", ok="#16865B",
               warn="#B87A10", err="#D64545", mark="#102B4E"),
 "dark":  dict(scheme="dark", bg="#0B1A30", surface="#161F2D", text="#E8EEF7", muted="#9AA9BF", line="#2A3547",
               sky="#16304D", nav="#08142A", inp="#0F1824", btn="#1769AA", btnh="#2B86CC", ok="#3FCB93",
               err="#FF7A7A", mark="#1769AA"),
}
TOK["dark"]["warn"] = "#F0B44C"

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&display=swap');
:root{color-scheme:__scheme__}
html,body,.stApp,[class*="css"]{font-family:Manrope,system-ui,sans-serif}
.stApp{background:__bg__;color:__text__}
.stApp p,.stApp li,.stApp label,.stApp h1,.stApp h2,.stApp h3,.stApp h4,[data-testid=stWidgetLabel] *{color:__text__}
.stApp [data-testid=stCaptionContainer],.stApp small{color:__muted__}
#MainMenu,footer{visibility:hidden}
[data-testid=stHeader]{background:transparent}
.block-container{padding:1.2rem 2rem 2rem;max-width:1500px}
.nb-logo{display:inline-flex;align-items:center;gap:10px;font-weight:500;letter-spacing:.01em;font-size:21px}
.nb-logo b{font-weight:800}
.nb-h{font-size:26px;font-weight:700;letter-spacing:-.015em;margin:.2rem 0 0}
.nb-sub{color:__muted__!important;margin:.2rem 0 1.2rem;font-size:14.5px}
.nb-card{background:__surface__;border:1px solid __line__;border-radius:14px;padding:18px 20px;margin-bottom:14px;
 box-shadow:0 1px 2px rgba(16,43,78,.05),0 6px 18px rgba(16,43,78,.04);transition:box-shadow .2s,border-color .2s}
.nb-card:hover{box-shadow:0 8px 24px rgba(16,43,78,.10);border-color:__btnh__}
.nb-k{color:__muted__;font-size:12.5px;font-weight:600}
.nb-v{font-size:23px;font-weight:700;margin-top:6px;letter-spacing:-.01em;color:__text__}
.nb-s{color:__muted__;font-size:12px;margin-top:4px}
.nb-t3{font-size:15px;font-weight:700;margin-bottom:10px;color:__text__}
.nb-acct{background:#102B4E;color:#fff;border-radius:16px;padding:22px 26px;position:relative;overflow:hidden;margin-bottom:14px}
.nb-acct:after{content:"";position:absolute;right:-60px;top:-60px;width:220px;height:220px;border-radius:50%;border:30px solid rgba(255,255,255,.06)}
.nb-acct *{color:#fff!important}.nb-acct .m{color:#A9C3E0!important;font-size:12.5px}
.nb-acct .big{font-size:32px;font-weight:700;letter-spacing:-.02em;margin:4px 0 14px}
.nb-tw{overflow-x:auto}.nb-t{width:100%;border-collapse:collapse;font-size:13.5px}
.nb-t th{text-align:left;color:__muted__;font-weight:600;font-size:12px;padding:10px 12px;border-bottom:1px solid __line__;white-space:nowrap}
.nb-t td{padding:13px 12px;border-bottom:1px solid __line__;white-space:nowrap;color:__text__}
.nb-t tr:hover td{background:__sky__}
.cr{color:__ok__!important;font-weight:700}.dr{font-weight:700}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid transparent}
.pill:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.pill.ok{color:__ok__;background:rgba(22,134,91,.12)}.pill.warn{color:__warn__;background:rgba(232,161,42,.14)}
.pill.err{color:__err__;background:rgba(214,69,69,.12)}.pill.mute{color:__muted__;background:__sky__}
.row{display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid __line__;font-size:13.5px;color:__text__}
.row:last-child{border-bottom:0}.row span.l{color:__muted__}
/* buttons */
.stButton>button,.stFormSubmitButton>button,.stDownloadButton>button{border-radius:10px;font-weight:600;min-height:42px;transition:background .15s,border-color .15s,box-shadow .15s}
[data-testid=stBaseButton-primary],[data-testid=stBaseButton-primaryFormSubmit]{background:__btn__;border:1px solid __btn__;color:#fff}
[data-testid=stBaseButton-primary]:hover,[data-testid=stBaseButton-primaryFormSubmit]:hover{background:__btnh__;border-color:__btnh__;box-shadow:0 4px 12px rgba(23,105,170,.25)}
[data-testid=stBaseButton-secondary],[data-testid=stBaseButton-secondaryFormSubmit],.stDownloadButton>button{background:__surface__;border:1px solid __line__;color:__text__}
[data-testid=stBaseButton-secondary]:hover,.stDownloadButton>button:hover{border-color:__btnh__;color:__btnh__;background:__sky__}
.stApp button p,.stApp button span{color:inherit}
/* inputs */
[data-baseweb=input],[data-baseweb=base-input],[data-baseweb=select]>div,[data-baseweb=textarea]{background:__inp__!important;border-color:__line__!important;border-radius:10px!important}
.stApp input,.stApp textarea,[data-baseweb=select] *{color:__text__!important;-webkit-text-fill-color:__text__}
[data-baseweb=popover] ul,[data-baseweb=popover] [data-baseweb=menu]{background:__surface__!important}
[data-baseweb=popover] li{color:__text__}
[data-testid=stPopoverBody]{background:__surface__;border:1px solid __line__;border-radius:12px}
[data-testid=stForm]{border:0;padding:0}
[data-testid=stTabs] button p{color:__muted__}[data-testid=stTabs] button[aria-selected=true] p{color:__text__}
/* sidebar */
[data-testid=stSidebar],[data-testid=stSidebar]>div{background:__nav__}
.stApp [data-testid=stSidebar] *{color:#CFE0F4}
.stApp [data-testid=stSidebar] [data-testid=stBaseButton-secondary]{background:transparent;border-color:transparent;justify-content:flex-start;min-height:40px}
.stApp [data-testid=stSidebar] [data-testid=stBaseButton-secondary]:hover{background:rgba(255,255,255,.08);color:#fff}
.stApp [data-testid=stSidebar] [data-testid=stBaseButton-primary]{background:rgba(255,255,255,.15);border-color:transparent;justify-content:flex-start;min-height:40px;color:#fff}
.stApp [data-testid=stSidebar] button div{justify-content:flex-start;text-align:left}
/* login / face containers */
.st-key-loginbox,.st-key-facebox{background:__surface__;border:1px solid __line__;border-radius:18px;padding:30px 32px;box-shadow:0 10px 34px rgba(16,43,78,.08)}
.nb-hero{background:#102B4E;border-radius:20px;padding:40px 44px;min-height:700px;color:#fff;position:relative;overflow:hidden}
.nb-hero *{color:#fff}.nb-hero h1{font-size:40px;line-height:1.15;letter-spacing:-.02em;margin:46px 0 12px;font-weight:700}
.nb-hero .sub{color:#B7CDE6;font-size:16px;max-width:420px}
.nb-hero .hl{display:flex;gap:12px;align-items:center;padding:10px 0;color:#DCE8F6;font-size:14.5px;border-top:1px solid rgba(255,255,255,.12)}
.nb-hero .hl i{width:30px;height:30px;border-radius:8px;background:rgba(255,255,255,.1);display:grid;place-items:center;font-style:normal}
.st-key-camring{width:316px;height:316px;margin:0 auto 12px;border-radius:50%;border:3px solid __btnh__;position:relative;overflow:hidden;display:grid;place-items:start center;padding-top:14px}
.st-key-camring:before{content:"";position:absolute;left:8%;right:8%;height:2px;background:__btnh__;opacity:.6;z-index:3;pointer-events:none;animation:scan 2.6s ease-in-out infinite alternate}
@keyframes scan{from{top:14%}to{top:86%}}
.st-key-camring:after{content:"";position:absolute;inset:22px;border:1.5px dashed __muted__;border-radius:50%;opacity:.5;pointer-events:none;z-index:3}
.st-key-topbar{border-bottom:1px solid __line__;padding-bottom:10px;margin-bottom:16px}
[data-testid=stBaseButton-tertiary]{color:__muted__;font-weight:600;background:transparent;border:0}
[data-testid=stBaseButton-tertiary]:hover{color:__btnh__;background:__sky__}
.nb-ok{text-align:center;padding:26px 8px;animation:fadein .5s ease}
@keyframes fadein{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
/* privacy overlay */
.nb-ovl{position:relative;border-radius:18px;overflow:hidden;min-height:560px;background:__surface__;border:1px solid __line__}
.nb-ghost{position:absolute;inset:0;padding:30px;filter:blur(7px);opacity:.8;user-select:none;pointer-events:none}
.sk{height:16px;border-radius:8px;margin:14px 0;background:linear-gradient(90deg,__line__,__sky__,__line__);background-size:200% 100%;animation:sk 1.6s linear infinite}
@keyframes sk{to{background-position:-200% 0}}
.nb-ovc{position:relative;z-index:2;max-width:480px;margin:90px auto;text-align:center;background:__surface__;border:1px solid __line__;border-radius:18px;padding:32px;box-shadow:0 14px 40px rgba(16,43,78,.18)}
.nb-ovc h2{margin:12px 0 6px;font-size:24px}.nb-ovc p{color:__muted__!important;font-size:14px}
.spin{width:14px;height:14px;border:2px solid __line__;border-top-color:__btnh__;border-radius:50%;display:inline-block;animation:rot .9s linear infinite;vertical-align:-2px;margin-right:6px}
@keyframes rot{to{transform:rotate(360deg)}}
@media(max-width:900px){.st-key-toplinks{display:none}.block-container{padding:1rem}.nb-hero{min-height:auto;padding:26px}.nb-hero h1{font-size:28px;margin-top:24px}.nb-ring{width:240px;height:240px}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style>
"""

def inject_css(t):
    c = CSS
    for k, v in TOK[t].items():
        c = c.replace(f"__{k}__", v)
    st.markdown(c, unsafe_allow_html=True)

def logo(t, light=False, size=34):
    mark = "#1769AA" if light else TOK[t]["mark"]
    fg = "#FFFFFF" if light else TOK[t]["text"]
    return (f'<span class="nb-logo"><svg width="{size}" height="{size}" viewBox="0 0 40 40"><rect width="40" height="40" rx="10" fill="{mark}"/>'
            f'<path fill-rule="evenodd" d="M13 31V9h9a7.5 7.5 0 0 1 0 15h-5v7zM17 13v7h5a3.5 3.5 0 0 0 0-7z" fill="#fff"/><circle cx="30" cy="30" r="3.2" fill="#8EC5F0"/></svg>'
            f'<span style="color:{fg}">Profi<b>Lock</b></span></span>')

SHIELD = ('<svg width="64" height="64" viewBox="0 0 64 64"><path d="M32 6l20 7v15c0 14-9 25-20 30C21 53 12 42 12 28V13z" fill="#EAF3FB" stroke="#1769AA" stroke-width="2.5"/>'
          '<path d="M23 32l7 7 12-14" fill="none" stroke="#16865B" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>')

HERO_ART = ('<svg viewBox="0 0 420 190" width="100%" style="margin:18px 0 10px"><circle cx="330" cy="70" r="110" fill="none" stroke="#1769AA" stroke-width="1.5" opacity=".6"/>'
            '<circle cx="330" cy="70" r="70" fill="none" stroke="#8EC5F0" stroke-width="1" opacity=".5"/>'
            '<g fill="#1769AA"><rect x="30" y="120" width="26" height="50" rx="4"/><rect x="70" y="95" width="26" height="75" rx="4"/>'
            '<rect x="110" y="70" width="26" height="100" rx="4"/><rect x="150" y="40" width="26" height="130" rx="4" fill="#8EC5F0"/></g>'
            '<polyline points="30,100 83,78 123,56 163,24 260,60 330,70" fill="none" stroke="#fff" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" opacity=".9"/>'
            '<circle cx="330" cy="70" r="6" fill="#fff"/></svg>')

# ------------------------------------------------------------------ state & helpers
@st.cache_resource
def alert_store(settings):
    return AlertStore(settings)


ALERT_STORE = alert_store(ALERT_SETTINGS)


def db():
    return connect(ALERT_STORE.path)

def check_password(row, p):
    """Verify against Argon2id (or a legacy PBKDF2 hash, which is upgraded to Argon2id on success)."""
    ok, needs_rehash = passwords.verify_password(row["password_hash"], row["salt"], p)
    if ok and needs_rehash:
        new_hash, new_salt = passwords.hash_password(p)
        with closing(db()) as c, c:
            c.execute("UPDATE users SET password_hash=?, salt=? WHERE user_id=? AND password_hash=?",
                      (new_hash, new_salt, row["user_id"], row["password_hash"]))
    return ok

def now_iso():
    return datetime.now().isoformat(timespec="seconds")

def get_user(username):
    with closing(db()) as c:
        return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

def create_user(name, username, email, salt, pwh, template_blob=None):
    """Creates the user and (atomically) the face profile. Nothing is saved if either insert fails."""
    with closing(db()) as c, c:
        uid = c.execute("INSERT INTO users(full_name,username,email,password_hash,salt,created_at) VALUES(?,?,?,?,?,?)",
                        (name, username, email, pwh, salt, now_iso())).lastrowid
        if template_blob is not None:
            c.execute("INSERT INTO face_profiles(user_id,encrypted_face_template,model_version,enrollment_timestamp,last_updated)"
                      " VALUES(?,?,?,?,?)", (uid, template_blob, MODEL_VERSION, now_iso(), now_iso()))
    return uid

def fernet():
    key = os.environ.get("PROFILOCK_KEY")
    if key: return Fernet(key.encode())
    return private_file_cipher(KEY_PATH)

def seal(arr):
    buf = io.BytesIO(); np.save(buf, np.asarray(arr, dtype=np.float32), allow_pickle=False)
    return fernet().encrypt(buf.getvalue())

def get_template(uid):
    """Server-side only. Always scoped to the given user_id, so another user's template can never be returned."""
    with closing(db()) as c:
        r = c.execute("SELECT encrypted_face_template FROM face_profiles WHERE user_id=?", (uid,)).fetchone()
    if r is None: return None
    try: return np.load(io.BytesIO(fernet().decrypt(r[0])), allow_pickle=False)
    except (InvalidToken, ValueError): return None

def save_template(uid, arr):   # secure re-enrollment only; never called during login
    with closing(db()) as c, c:
        c.execute("INSERT INTO face_profiles(user_id,encrypted_face_template,model_version,enrollment_timestamp,last_updated) VALUES(?,?,?,?,?)"
                  " ON CONFLICT(user_id) DO UPDATE SET encrypted_face_template=excluded.encrypted_face_template,"
                  " model_version=excluded.model_version, last_updated=excluded.last_updated",
                  (uid, seal(arr), MODEL_VERSION, now_iso(), now_iso()))

def profile_meta(uid):
    with closing(db()) as c:
        return c.execute("SELECT enrollment_timestamp,last_updated FROM face_profiles WHERE user_id=?", (uid,)).fetchone()

def throttle_left(u):
    with closing(db()) as c:
        r = c.execute("SELECT locked_until FROM auth_throttle WHERE username=?", (u,)).fetchone()
    return max(0.0, r[0] - time.time()) if r else 0.0

# Fixed, fully static statements: no string formatting ever reaches SQL text.
_THROTTLE_SQL = {
    "pw": dict(bump="UPDATE auth_throttle SET pw_fails=pw_fails+1 WHERE username=?",
               read="SELECT pw_fails, lockouts FROM auth_throttle WHERE username=?",
               lock="UPDATE auth_throttle SET locked_until=?, pw_fails=0, lockouts=lockouts+1 WHERE username=?",
               clear="UPDATE auth_throttle SET pw_fails=0 WHERE username=?"),
    "face": dict(bump="UPDATE auth_throttle SET face_fails=face_fails+1 WHERE username=?",
                 read="SELECT face_fails, lockouts FROM auth_throttle WHERE username=?",
                 lock="UPDATE auth_throttle SET locked_until=?, face_fails=0, lockouts=lockouts+1 WHERE username=?",
                 clear="UPDATE auth_throttle SET face_fails=0 WHERE username=?"),
}

def throttle_fail(u, kind, limit):
    sql = _THROTTLE_SQL[kind]
    with closing(db()) as c, c:
        c.execute("INSERT OR IGNORE INTO auth_throttle(username) VALUES(?)", (u,))
        c.execute(sql["bump"], (u,))
        n, lockouts = c.execute(sql["read"], (u,)).fetchone()
        if n >= limit:   # repeated lockouts back off exponentially: 1, 2, 4 ... 60 minutes
            c.execute(sql["lock"], (time.time() + policy.lockout_seconds(lockouts), u))
    return n

def throttle_clear(u, kind):
    with closing(db()) as c, c:
        c.execute(_THROTTLE_SQL[kind]["clear"], (u,))

def throttle_reset_lockouts(u):   # only after a complete password + face + liveness login
    with closing(db()) as c, c:
        c.execute("UPDATE auth_throttle SET pw_fails=0, face_fails=0, lockouts=0 WHERE username=?", (u,))

def _sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def ensure_models():
    MODEL_DIR.mkdir(exist_ok=True)
    for p, (url, sha) in MODELS.items():
        if not p.exists() or _sha(p) != sha:
            if urlparse(url).scheme != "https":
                return f"Refusing to download {p.name} over a non-HTTPS URL."
            try: urllib.request.urlretrieve(url, p)  # nosec B310 - https only, SHA-256 pinned below
            except Exception as e: return f"Could not download {p.name} ({type(e).__name__}). Place the file in the 'models' folder."
            if _sha(p) != sha:
                p.unlink(missing_ok=True); return f"{p.name} failed its integrity check."
    if not hasattr(cv2, "FaceRecognizerSF"):
        return "Your OpenCV build is too old. Run: pip install -U opencv-contrib-python-headless"
    return None

@st.cache_resource
def bootstrap(settings):
    alert_store(settings).initialize()
    # Optional demo account with NO face profile (shows 'access denied' for unenrolled users). Created only when
    # an operator supplies its password; the old hard-coded default password is no longer shipped.
    demo_pw = os.environ.get("PROFILOCK_DEMO_USER_PASSWORD", "")
    if demo_pw and get_user("profi1001") is None:
        pwh, salt = passwords.hash_password(demo_pw)
        try:
            create_user("Aarav Mehta", "profi1001", "aarav.mehta@example.com", salt, pwh)
        except sqlite3.IntegrityError:
            if get_user("profi1001") is None:
                raise
    return ensure_models()

def inr(n):
    s = f"{abs(n):.2f}"; i, d = s.split(".")
    if len(i) > 3:
        head, tail, parts = i[:-3], i[-3:], []
        while len(head) > 2:
            parts.insert(0, head[-2:]); head = head[:-2]
        if head: parts.insert(0, head)
        i = ",".join(parts + [tail])
    return ("-" if n < 0 else "") + "₹" + i + "." + d

def seed_txns():
    rows = [("Salary Credit - Zenith Tech Pvt Ltd", "25 Nov 2026", "NB26112500418", "NEFT", 85000, "Completed"),
            ("UPI - Sharma Kirana Store", "28 Nov 2026", "UPI633201887452", "UPI", -1240, "Completed"),
            ("Electricity Bill - MPPKVVCL", "26 Nov 2026", "BILL26112607731", "Bill Pay", -2315.5, "Completed"),
            ("ATM Withdrawal - MP Nagar, Bhopal", "24 Nov 2026", "ATM26112408812", "ATM", -10000, "Completed"),
            ("IMPS to Riya Verma", "22 Nov 2026", "IMPS633120553119", "IMPS", -12500, "Completed"),
            ("Interest Credit - Savings", "20 Nov 2026", "INT26112000051", "Interest", 2146.5, "Completed"),
            ("Marketplace Purchase - Debit Card", "19 Nov 2026", "CARD26111904427", "Card", -3899, "Pending"),
            ("Rent - R. Kulkarni", "15 Nov 2026", "NB26111502290", "NEFT", -18000, "Completed")]
    return [dict(desc=a, date=b, ref=c, type=d, amt=e, status=f) for a, b, c, d, e, f in rows]

def user_defaults():
    """Everything that belongs to one signed-in customer. Reset on login and logout so a later user of the
    same browser tab never sees the previous customer's (simulated) banking data or preferences."""
    return dict(
        page="Overview", balance=245800.0, fd=125000.0, txns=seed_txns(), card_frozen=False, online_ok=True,
        benef=[dict(name="Riya Verma", acct="50100234871122", ifsc="HDFC0001234", nick="Riya"),
               dict(name="R. Kulkarni", acct="39201847562310", ifsc="SBIN0004521", nick="Landlord"),
               dict(name="Mehta Electricals", acct="62300188475021", ifsc="ICIC0006231", nick="Shop")],
        notifs=[["New sign-in verified with facial authentication", "Just now", False],
                ["Your October e-statement is ready to download", "2 days ago", False],
                ["Update your email address before 31 Dec to keep alerts active", "5 days ago", True]],
        alerts=[], logs=[], alarm=True, sim_thr=SIM_DEFAULT, cooldown=3.0, requests=[],
        ok_ticks=0, fail_ticks=0, live_ticks=0, grace=0, face_failed=None, face_done=False, face_started_at=None,
        locked=True, lock_reason="INIT", locked_at=0.0, safe_ticks=0, need_live=False, alarm_pending=False,
        verified_at=None, last_page=None, session_id=None, session_started=None, away_since=None,
        whatsapp_challenge=None)

def init():
    d = dict(
        shared={"lock": threading.Lock(), "mode": "monitor", "state": "NONE", "faces": 0, "face_detected": False,
                "sim": 0.0, "sim_up": 0.0, "sim_lo": 0.0, "obstruction": "Not visible", "ts": 0.0, "gallery": None, "thr": SIM_DEFAULT,
                "yaw": [], "enroll": [], "enroll_msg": "Initializing Secure Camera", "user_id": None, "err": None,
                "generation": 0, "incident_gate": None, "incident_error": False},
        stage="login", mode="login", user=None, reg=None, flash=None, remember_id="", **user_defaults())
    for k, v in d.items():
        if k not in st.session_state:
            st.session_state[k] = v

init()
ss = st.session_state
shared = ss.shared
theme = "dark" if st.query_params.get("theme") == "dark" else "light"
with shared["lock"]:
    shared["thr"] = policy.effective_threshold(SIM_DEFAULT, ss.sim_thr)   # never looser than the server setting
    shared["mode"] = "enroll" if (ss.stage == "login" and ss.mode == "enroll") or ss.stage == "reenroll" else "monitor"
boot_err = bootstrap(ALERT_SETTINGS)
if boot_err:
    st.error(boot_err); st.stop()

def add_log(msg):
    entry = f"{datetime.now():%Y-%m-%d %H:%M:%S} | {policy.clean_log(msg)}"
    ss.logs.insert(0, entry); ss.logs[:] = ss.logs[:100]
    try:
        if LOG_PATH.exists() and LOG_PATH.stat().st_size > LOG_MAX_BYTES:   # keep one rotated copy
            LOG_PATH.replace(LOG_PATH.with_name("log.txt.1"))
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(entry + "\n")
    except OSError:
        pass

@st.cache_resource
def prune_clock(settings):   # survives script reruns (module globals do not)
    return {"next": 0.0}

def maybe_prune():
    """Enforce snapshot retention even when the companion alert service is not running."""
    now = time.time(); clock = prune_clock(ALERT_SETTINGS)
    if now >= clock["next"]:
        clock["next"] = now + 60
        try: ALERT_STORE.prune(now)
        except sqlite3.Error: LOG.warning("Snapshot retention prune failed; will retry.")

def set_theme(t):
    st.query_params["theme"] = t
    st.rerun()

def theme_button(key):
    if st.button("", icon=":material/dark_mode:" if theme == "light" else ":material/light_mode:", key=key,
                 help="Switch theme"):
        set_theme("dark" if theme == "light" else "light")

def pill(text, cls):
    return f'<span class="pill {cls}">{esc(text)}</span>'

def card(k, v, s=""):
    return f'<div class="nb-card"><div class="nb-k">{k}</div><div class="nb-v">{v}</div><div class="nb-s">{s}</div></div>'

# ------------------------------------------------------------------ computer vision (YuNet detection + SFace recognition)
def _iou(a, b):
    ix = max(0, min(a[0] + a[2], b[0] + b[2]) - max(a[0], b[0])); iy = max(0, min(a[1] + a[3], b[1] + b[3]) - max(a[1], b[1]))
    inter = ix * iy
    return inter / (a[2] * a[3] + b[2] * b[3] - inter + 1e-9)

def yaw_ratio(f):   # head turn: nose offset from the eye midpoint, relative to eye distance
    return float((f[8] - (f[4] + f[6]) / 2) / (abs(f[6] - f[4]) + 1e-6))

def enroll_prompt(n):
    if n >= ENROLL_SAMPLES: return "Face samples complete."
    return ["Look straight at the camera.", "Look straight at the camera.", "Look straight at the camera.",
            "Slowly turn your head slightly to the left.", "Slowly turn your head slightly to the left.",
            "Now slightly to the right.", "Now slightly to the right.", "Tilt your head slightly up.",
            "Tilt your head slightly down.", "Look straight at the camera."][n]

class PrivacyProcessor:
    """Runs on every webcam frame. Detection (is there a face?) and recognition (whose face is it?) are separate steps.
    The registered template is compared only against the gallery loaded from the database for the signed-in user."""
    def __init__(self, sh, store):
        self.sh, self.store = sh, store
        self.ready = False
        try:
            self.det = cv2.FaceDetectorYN.create(str(YUNET), "", (640, 480), 0.6, 0.3, 500)
            self.rec = cv2.FaceRecognizerSF.create(str(SFACE), "")
            self.ready = True
        except Exception as e:   # never let a model problem silently kill the camera stream
            LOG.warning("Face model failed to load (%s).", type(e).__name__)
            with sh["lock"]: sh["err"] = "The face recognition models could not be loaded. Check the 'models' folder."
        self.generation = None
        self.pending_incidents = deque()
        self.next_record_at = 0.0

    def _reset(self, generation):
        self.generation = generation
        self.hist = deque(maxlen=8); self.state = "NONE"; self.prev = None; self.frozen = 0
        self.last_cap = 0.0; self.last_box = None; self.last_seen = 0.0; self.ok_box = None

    def _embed(self, img, f):
        """(3,128): embeddings of the whole face, the upper face only and the lower face only. Matching the two halves
        separately is what detects a mask, scarf or hand that the whole-face match alone would tolerate."""
        a = self.rec.alignCrop(img, f); up = a.copy(); up[64:] = 127; lo = a.copy(); lo[:58] = 127
        out = []
        for x in (a, up, lo):
            v = self.rec.feature(x)[0].astype(np.float32); out.append(v / (np.linalg.norm(v) + 1e-9))
        return np.stack(out)

    @staticmethod
    def _score(gallery, v):
        if gallery is None or gallery.ndim != 3 or len(gallery) == 0: return (0.0, 0.0, 0.0)
        return tuple(float(np.sort(gallery[:, k] @ v[k])[-3:].mean()) for k in range(3))

    def _obstruction(self, img, now):   # face just vanished: is a skin-coloured object (hand) still where it was?
        if self.last_box is not None and now - self.last_seen < 4:
            x, y, bw, bh = [int(v) for v in self.last_box]
            roi = img[max(y, 0):max(y + bh, 0), max(x, 0):max(x + bw, 0)]
            if roi.size:
                m = cv2.inRange(cv2.cvtColor(roi, cv2.COLOR_BGR2YCrCb), (0, 133, 77), (255, 173, 127))
                if float(m.mean()) / 255 > 0.45: return "Face covered"
        return "Not visible"

    def recv(self, frame):
        if not self.ready: return frame
        try:
            out = self._process(frame)
            if self.sh["err"]:
                with self.sh["lock"]: self.sh["err"] = None
            return out
        except Exception as e:   # fails closed: no fresh timestamp, so privacy protection engages
            LOG.warning("Camera frame processing failed (%s).", type(e).__name__)
            with self.sh["lock"]: self.sh["err"] = "Camera processing error. Privacy protection stays active until monitoring recovers."
            return frame

    def _process(self, frame):
        with self.sh["lock"]:
            mode, gallery, thr = self.sh["mode"], self.sh["gallery"], self.sh["thr"]
            generation = self.sh["generation"]
        if self.generation != generation:
            self._reset(generation)
        img = frame.to_ndarray(format="bgr24"); h, w = img.shape[:2]; now = time.time()
        small = cv2.cvtColor(cv2.resize(img, (64, 48)), cv2.COLOR_BGR2GRAY).astype(np.float32)
        bright = float(small.mean())
        same = self.prev is not None and float(np.abs(small - self.prev).mean()) < 0.02
        self.frozen = self.frozen + 1 if same else 0
        self.prev = small
        self.det.setInputSize((w, h))
        _, raw = self.det.detect(img)
        faces = [] if raw is None else list(raw)
        strong = [f for f in faces if f[-1] >= 0.8 and f[2] >= 40]
        incident = None
        if mode == "enroll":
            self._enroll(img, strong, now, w, h, bright)
        else:
            incident = self._monitor(img, faces, strong, now, w, h, bright, gallery, thr)
        self._record_incident(incident, img)
        return frame   # no on-screen annotations: monitoring is silent

    @staticmethod
    def _security_jpeg(img):
        try:
            height, width = img.shape[:2]
            scale = 1280 / max(height, width)
            if scale < 1:
                img = cv2.resize(img, (max(1, int(width * scale)), max(1, int(height * scale))),
                                 interpolation=cv2.INTER_AREA)
            ok, data = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 82])
            return data.tobytes() if ok else None
        except cv2.error:
            LOG.warning("Could not encode a security snapshot.")
            return None

    def _record_incident(self, incident, img):
        if incident is not None:
            if len(self.pending_incidents) < 8:
                self.pending_incidents.append((incident, self._security_jpeg(img), 1))
            else:
                LOG.warning("Security incident recording backlog is full.")
                self._show_recording_error(incident, True)
        if self.pending_incidents and time.monotonic() >= self.next_record_at:
            self._save_incident(*self.pending_incidents.popleft())

    def _save_incident(self, incident, jpeg, attempts):
        failed = False
        try:
            self.store.record(incident, jpeg, time.time())
        except sqlite3.Error as exc:
            failed = True
            LOG.warning("Security incident could not be saved (%s).", type(exc).__name__)
            if attempts < 3:
                self.pending_incidents.appendleft((incident, jpeg, attempts + 1))
                self.next_record_at = time.monotonic() + 1
        self._show_recording_error(incident, failed)

    def _show_recording_error(self, incident, failed):
        with self.sh["lock"]:
            gate = self.sh["incident_gate"]
            if gate is not None and gate.session_id == incident.session_id:
                self.sh["incident_error"] = failed

    def _enroll(self, img, strong, now, w, h, bright):
        with self.sh["lock"]:
            buf = list(self.sh["enroll"])
        msg = None
        if bright < 40: msg = "Lighting is too low. Please face a light source."
        elif not strong: msg = "No face detected. Look straight at the camera."
        elif len(strong) > 1: msg = "Only one face should be visible."
        else:
            f = strong[0]; x, y, bw, bh = [float(v) for v in f[:4]]
            if f[-1] < 0.9 or bw < 110 or x < 0 or y < 0 or x + bw > w or y + bh > h:
                msg = "Move closer and keep your whole face inside the circle."
            elif len(buf) < ENROLL_SAMPLES and now - self.last_cap >= 0.8:
                v = self._embed(img, f)
                ref = buf[:3]
                if len(ref) >= 3 and float((np.array(ref)[:, 0] @ v[0]).mean()) < 0.3:
                    msg = "This face does not match the earlier samples."
                else:
                    with self.sh["lock"]:
                        if self.sh["generation"] != self.generation or self.sh["mode"] != "enroll":
                            return
                        self.sh["enroll"].append(v)
                        buf.append(v)
                        self.last_cap = now
        with self.sh["lock"]:
            if self.sh["generation"] == self.generation and self.sh["mode"] == "enroll":
                self.sh.update(enroll_msg=msg or enroll_prompt(len(buf)), ts=now, faces=len(strong), face_detected=bool(strong))

    def _monitor(self, img, faces, strong, now, w, h, bright, gallery, thr):
        fs, obs, sim, up, lo, yaw, matched = "NONE", "Not visible", 0.0, 0.0, 0.0, None, False
        if bright < 12 or self.frozen > 45:
            fs, obs = "BLOCKED", ("Camera view blocked" if bright < 12 else "Camera feed frozen")
        elif len(strong) >= 2:
            fs, obs = "MULTI", "Multiple faces"
        elif faces:
            f = strong[0] if strong else max(faces, key=lambda r: r[2] * r[3])
            x, y, bw, bh = [float(v) for v in f[:4]]
            clipped = x < -0.05 * bw or y < -0.05 * bh or x + bw > w + 0.05 * bw or y + bh > h + 0.05 * bh
            if not strong or clipped or bw < 60:
                fs, obs = "PARTIAL", "Partially visible"
            else:
                box = (x, y, bw, bh); sim, up, lo = self._score(gallery, self._embed(img, f))
                tracked = self.state == "OK" and self.ok_box is not None and _iou(self.ok_box, box) > 0.4
                full_ok = sim >= thr or (tracked and sim >= thr - 0.12)
                rthr = min(thr + 0.08, 0.60) - (0.08 if tracked else 0.0)   # each half of the face must also match
                obs = "Clear"
                if full_ok and up >= rthr and lo >= rthr: fs, self.ok_box = "OK", box
                elif full_ok: fs, obs = "OCCLUDED", "Face partially covered"
                else:
                    fs = "UNVERIFIED"
                    if (up >= thr) != (lo >= thr): obs = "Face partially covered"
                # liveness may only use head-turn samples from frames that matched the enrolled face
                yaw, matched, self.last_box, self.last_seen = yaw_ratio(f), bool(full_ok), box, now
        else:
            obs = self._obstruction(img, now)
        self.hist.append(fs)
        n = lambda k: sum(1 for t in self.hist if t == k)
        if n("MULTI") >= 2: self.state = "MULTI"
        elif n("BLOCKED") >= 4: self.state = "BLOCKED"
        elif n("OK") >= 6: self.state = "OK"
        elif n("UNVERIFIED") >= 5: self.state = "UNVERIFIED"
        elif n("OCCLUDED") >= 4: self.state = "OCCLUDED"
        elif n("PARTIAL") >= 4: self.state = "PARTIAL"
        elif n("NONE") >= 4: self.state = "NONE"
        with self.sh["lock"]:
            if self.sh["generation"] != self.generation or self.sh["mode"] != "monitor":
                return None
            self.sh.update(state=self.state, faces=len(strong), face_detected=bool(faces), sim=sim, sim_up=up, sim_lo=lo, obstruction=obs, ts=now)
            if yaw is not None:
                self.sh["yaw"].append((now, yaw, matched)); del self.sh["yaw"][:-80]
            gate = self.sh["incident_gate"]
            if gate is not None and self.sh["user_id"] == gate.user_id:
                return gate.observe(multi=fs == "MULTI" and self.state == "MULTI", clear=fs not in ("BLOCKED", "MULTI"),
                                    clock=time.monotonic(), occurred_at=now, face_count=len(strong))
        return None

class _Frame:
    """Tiny wrapper so PrivacyProcessor can keep its to_ndarray() interface."""
    def __init__(self, arr): self.arr = arr
    def to_ndarray(self, format="bgr24"): return self.arr

def _open_camera():
    """Opens the PC webcam directly (no browser/WebRTC needed). DirectShow opens fastest on Windows."""
    env = os.environ.get("PROFILOCK_CAMERA", "")
    idxs = [int(env)] if env.isdigit() else [0, 1, 2]
    backends = [getattr(cv2, "CAP_DSHOW", 0), getattr(cv2, "CAP_MSMF", 0), 0] if os.name == "nt" else [0]
    for b in backends:
        for i in idxs:
            cap = cv2.VideoCapture(i, b) if b else cv2.VideoCapture(i)
            if cap.isOpened():
                cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640); cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
                cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
                got = False
                for _ in range(40):   # discard warm-up frames (many webcams start dark)
                    ok, f = cap.read()
                    if ok and f is not None:
                        got = True
                        if float(f.mean()) > 5: break
                    time.sleep(0.03)
                if got: return cap
            cap.release()
    return None

def _preview(img):
    h, w = img.shape[:2]; n = min(h, w); x0, y0 = (w - n) // 2, (h - n) // 2
    sq = cv2.flip(cv2.resize(img[y0:y0 + n, x0:x0 + n], (320, 320)), 1)   # mirrored, like a normal selfie view
    ok, buf = cv2.imencode(".jpg", sq, [cv2.IMWRITE_JPEG_QUALITY, 65])
    return buf.tobytes() if ok else None

class CameraHub:
    """Reads the webcam in a background thread, feeds every frame to PrivacyProcessor and keeps the latest preview."""
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.thread = None; self.stop_evt = threading.Event(); self.sh = None
        self.jpeg = None; self.last_touch = time.monotonic(); self.last_fail = float("-inf")

    def view(self, sh):
        with self.lock:
            now = time.monotonic()
            if self.thread is not None and self.thread.is_alive():
                if self.sh is not sh:
                    return False, None
                self.last_touch = now
                return True, self.jpeg if not self.stop_evt.is_set() else None
            if now - self.last_fail < 3:
                return True, None
            self.sh, self.jpeg, self.stop_evt, self.last_touch = sh, None, threading.Event(), now
            self.thread = threading.Thread(target=self._run, args=(sh, self.stop_evt), daemon=True)
            self.thread.start()
            return True, None

    def stop(self, sh):
        with self.lock:
            if self.sh is sh:
                self.stop_evt.set()
                self.jpeg = None

    def _fail(self, sh, msg):
        with self.lock:
            self.last_fail = time.monotonic()
            self.jpeg = None
        with sh["lock"]: sh["err"] = msg

    def _run(self, sh, stop):
        cap = None
        try:
            cap = _open_camera()
            if cap is None:
                return self._fail(sh, "Could not open the webcam. Close other apps using it (Zoom, Teams, Camera app) and make sure "
                                      "Windows Settings > Privacy & security > Camera > 'Let desktop apps access your camera' is ON.")
            with sh["lock"]: sh["err"] = None
            proc, last_prev, bad, period = PrivacyProcessor(sh, self.store), 0.0, 0, 1 / 15
            while not stop.is_set():
                with self.lock:
                    if time.monotonic() - self.last_touch > 8:
                        stop.set()
                        break
                t0 = time.monotonic()
                ok, img = cap.read()
                if stop.is_set():
                    break
                if not ok or img is None:
                    bad += 1
                    if bad > 40: return self._fail(sh, "The webcam stopped sending video.")
                    time.sleep(0.05); continue
                bad = 0
                proc.recv(_Frame(img))
                if t0 - last_prev > 0.1:
                    preview = _preview(img)
                    with self.lock:
                        if not stop.is_set():
                            self.jpeg = preview
                    last_prev = t0
                dt = time.monotonic() - t0
                if dt < period: stop.wait(period - dt)
        except Exception as e:
            LOG.warning("Camera thread stopped (%s).", type(e).__name__)
            self._fail(sh, "Camera error. Privacy protection stays active until the camera recovers.")
        finally:
            if cap is not None: cap.release()

@st.cache_resource
def get_hub(settings):
    return CameraHub(alert_store(settings))

@st.fragment(run_every=0.25)
def camera_view(size):
    available, jpeg = get_hub(ALERT_SETTINGS).view(shared)
    style = f"width:{size}px;height:{size}px;border-radius:50%;object-fit:cover;display:block;margin:0 auto"
    if jpeg:
        st.markdown(f'<img alt="camera" src="data:image/jpeg;base64,{base64.b64encode(jpeg).decode()}" style="{style}">', unsafe_allow_html=True)
    elif not available:
        st.caption("Camera is already in use.")
    else:
        st.markdown(f'<div style="{style};display:grid;place-items:center;background:#0F1824;color:#9AA9BF;font-size:12px">'
                    f'<span><span class="spin"></span>{"Starting camera" if size > 120 else ""}</span></div>', unsafe_allow_html=True)

def camera(size):
    camera_view(size)

def snapshot():
    with shared["lock"]:
        d = {k: v for k, v in shared.items() if k not in ("lock", "gallery", "enroll", "incident_gate")}
        d["yaw"] = list(shared["yaw"]); d["enroll_n"] = len(shared["enroll"])
    d["fresh"] = (time.time() - d["ts"]) < 2.5     # no frames for 2.5s = camera interrupted
    return d

def cam_notice(s):
    if s.get("err"): st.error(s["err"])
    elif not s["fresh"]: st.caption(CAM_HELP)

def live_progress(s):
    return liveness.progress(s["yaw"], time.time(), YAW_NEEDED)

def live_ok(s):
    """Continuous, both-direction head turn by the matched face (see profilock_security/liveness.py)."""
    return liveness.passed(s["yaw"], time.time(), YAW_NEEDED)

# ------------------------------------------------------------------ login & registration
HERO = (f'<div class="nb-hero">{logo("dark", light=True, size=38)}<h1>Welcome to Smarter Banking</h1>'
        '<div class="sub">Experience secure, seamless and intelligent digital banking.</div>' + HERO_ART +
        '<div class="hl"><i>🔐</i>Advanced Authentication</div><div class="hl"><i>🛡️</i>AI-Powered Privacy Protection</div>'
        '<div class="hl"><i>🏦</i>Secure Digital Banking</div>'
        '<div style="margin-top:26px;color:#9DB8D6;font-size:13px">Banking Made Smarter. Security Made Stronger.</div></div>')

EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}")

def reset_monitor(incident_gate=None):
    with shared["lock"]:
        shared.update(state="NONE", faces=0, face_detected=False, sim=0.0, obstruction="Not visible", ts=0.0,
                      enroll_msg="Initializing Secure Camera", generation=shared["generation"] + 1,
                      incident_gate=incident_gate, incident_error=False)
        shared["yaw"].clear(); shared["enroll"].clear()

def load_gallery(uid):
    tpl = get_template(uid)
    with shared["lock"]:
        shared["gallery"], shared["user_id"] = tpl, (uid if tpl is not None else None)
    return tpl

def clear_identity():
    with shared["lock"]:
        shared["gallery"], shared["user_id"] = None, None
    reset_monitor()

def start_session(fresh=True):
    session_id = secrets.token_hex(16)   # new application session id after every successful authentication
    ss.update(stage="app", page="Overview", last_page=None, locked=True, lock_reason="INIT", locked_at=time.time(),
              safe_ticks=0, need_live=False, session_id=session_id, alerts=[], away_since=None)
    if fresh or ss.session_started is None:   # re-enrollment keeps the original absolute session lifetime
        ss.session_started = time.time()
    reset_monitor(IncidentGate(ss.user["uid"], session_id))

USERNAME_RE = re.compile(r"[a-z0-9_]{1,64}")

def attempt_login(cid, pw, rem):
    key = cid.strip().lower()
    if not key or not pw:
        return st.error("Please enter both your username and password.")
    if not USERNAME_RE.fullmatch(key) or len(pw) > passwords.MAX_PASSWORD_LENGTH:
        passwords.dummy_verify()   # same cost and same message as a wrong password
        return st.error("Invalid username or password. Please try again.")
    wait = throttle_left(key)
    if wait > 0:
        return st.error(f"Too many failed attempts. Please try again in {int(wait) + 1} seconds.")
    with st.spinner("Authenticating securely..."):
        row = get_user(key)
        if row is None:
            passwords.dummy_verify(); ok = False   # unknown user costs the same as a wrong password
        else:
            ok = check_password(row, pw)
    if not ok:
        throttle_fail(key, "pw", 5); add_log(f"Failed password attempt for '{key}'")
        return st.error("Invalid username or password. Please try again.")
    tpl = load_gallery(row["user_id"])   # STEP 2: fetch THIS user's registered face template from the database
    if tpl is None:
        add_log(f"Access denied for '{key}': no enrolled face profile")
        return st.error("ACCESS DENIED. No facial profile is enrolled for this account. Face enrollment is only available "
                        "during registration. Please contact ProfiLock support or visit a branch for secure enrollment or recovery.")
    throttle_clear(key, "pw")
    remember = key if rem else ""
    ss.update(**user_defaults())   # nothing from a previous customer survives into this session
    ss.remember_id = remember
    ss.user = dict(uid=row["user_id"], username=row["username"], name=row["full_name"], email=row["email"])
    reset_monitor()
    ss.update(stage="face", face_started_at=time.time())
    add_log(f"Password verified for {key}; registered face profile loaded from database")
    st.rerun()

def login_form():
    st.markdown('<div class="nb-h" style="margin-top:18px">Welcome Back</div><div class="nb-sub">Sign in to your ProfiLock account</div>', unsafe_allow_html=True)
    with st.form("login"):
        cid = st.text_input("Username / Customer ID", value=ss.remember_id, placeholder="Enter your username")
        pw = st.text_input("Password", type="password", placeholder="Enter your password")
        rem = st.checkbox("Remember me", value=bool(ss.remember_id))
        go = st.form_submit_button("Login", type="primary", use_container_width=True)
    if go: attempt_login(cid, pw, rem)
    c1, c2 = st.columns(2)
    with c1:
        with st.popover("Forgot password?", use_container_width=True):
            st.write("For your security, password resets are completed at a ProfiLock branch or via the registered email helpline.")
    with c2:
        if st.button("Register Now", use_container_width=True):
            ss.mode = "register"; st.rerun()

def register_form():
    st.markdown('<div class="nb-h" style="margin-top:18px">Open Internet Banking</div><div class="nb-sub">Step 1 of 2: your details. Face registration follows.</div>', unsafe_allow_html=True)
    with st.form("register"):
        name = st.text_input("Full name"); uname = st.text_input("Username", placeholder="6-20 letters, numbers or underscore")
        email = st.text_input("Email"); p1 = st.text_input("Password", type="password", placeholder="Min 8 characters, letters and numbers")
        p2 = st.text_input("Confirm password", type="password")
        go = st.form_submit_button("Continue to Face Registration", type="primary", use_container_width=True)
    if go:
        un, errs = uname.strip().lower(), []
        if len(name.strip()) < 3: errs.append("Enter your full name.")
        if not re.fullmatch(r"[a-z0-9_]{6,20}", un): errs.append("Username must be 6-20 letters, numbers or underscores.")
        elif get_user(un): errs.append("That username is already taken.")
        if not EMAIL_RE.fullmatch(email.strip()): errs.append("Enter a valid email address.")
        if len(name.strip()) > 80: errs.append("Full name must be 80 characters or fewer.")
        if len(email.strip()) > 254: errs.append("Email address is too long.")
        if len(p1) < 8 or not re.search(r"[A-Za-z]", p1) or not re.search(r"\d", p1): errs.append("Password needs 8+ characters with letters and numbers.")
        elif len(p1) > passwords.MAX_PASSWORD_LENGTH: errs.append("Password must be 256 characters or fewer.")
        if p1 != p2: errs.append("Passwords do not match.")
        for e in errs: st.error(e)
        if not errs:
            pwh, salt = passwords.hash_password(p1)   # Argon2id; the salt is embedded in the hash string
            ss.reg = dict(name=name.strip().title(), username=un, email=email.strip().lower(), salt=salt, pwh=pwh)
            reset_monitor(); ss.mode = "enroll"; st.rerun()
    if st.button("Back to Login", use_container_width=True):
        ss.mode = "login"; st.rerun()

def register_face():
    if not ss.reg:
        ss.mode = "register"; st.rerun()
    st.markdown('<div class="nb-h" style="margin-top:14px;text-align:center">Register Your Face</div>'
                '<div class="nb-sub" style="text-align:center">Step 2 of 2: allow camera access and follow the prompts. Your face is registered only once.</div>', unsafe_allow_html=True)
    with st.container(key="camring"):
        camera(280)
    enroll_status("register")
    if st.button("Cancel registration", use_container_width=True):
        ss.reg = None; reset_monitor(); ss.mode = "register"; st.rerun()

def register_done():
    st.markdown(f'<div class="nb-ok">{SHIELD}<div class="nb-h">Face Registered Successfully</div>'
                '<div class="nb-sub">Your facial identity has been securely enrolled and linked to your account.</div></div>', unsafe_allow_html=True)
    if st.button("Continue to Login", type="primary", use_container_width=True):
        ss.mode = "login"; st.rerun()

def finish_enrollment(purpose):
    with shared["lock"]:
        arr = np.array(shared["enroll"][:ENROLL_SAMPLES], dtype=np.float32)
    if len(arr) < ENROLL_SAMPLES:
        st.error("More face samples are needed."); return
    if purpose == "register":
        r = ss.reg
        try: create_user(r["name"], r["username"], r["email"], r["salt"], r["pwh"], seal(arr))   # user + face profile, one transaction
        except sqlite3.IntegrityError:
            st.error("That username was just taken. Please go back and choose another."); return
        add_log(f"Account '{r['username']}' registered with an encrypted face profile")
        ss.update(remember_id=r["username"], reg=None, mode="enrolled")
        reset_monitor()
    else:
        # Re-enrollment refreshes the template of the SAME person; it can never replace one identity with another.
        if not policy.same_identity(get_template(ss.user["uid"]), arr, SIM_DEFAULT):
            add_log(f"Re-enrollment REJECTED for {ss.user['username']}: new samples do not match the registered face")
            st.error("The new face samples do not match the registered identity. A different person cannot be enrolled "
                     "on this account; please visit a branch for identity recovery.")
            return
        save_template(ss.user["uid"], arr); load_gallery(ss.user["uid"])
        add_log(f"Face profile re-enrolled for {ss.user['username']}")
        st.toast("Face profile updated securely.", icon=":material/check_circle:"); start_session(fresh=False)
    st.rerun()

@st.fragment(run_every=0.5)
def enroll_status(purpose):
    s = snapshot(); n = s["enroll_n"]; done = n >= ENROLL_SAMPLES
    msg = s["enroll_msg"] if s["fresh"] else "Initializing Secure Camera"
    st.markdown(f'<div style="text-align:center">{pill("Face samples complete" if done else msg, "ok" if done else ("warn" if s["fresh"] else "mute"))}</div>', unsafe_allow_html=True)
    st.progress(min(n / ENROLL_SAMPLES, 1.0), text=f"Face samples captured: {n} of {ENROLL_SAMPLES}")
    cam_notice(s)
    if done and st.button("Complete Face Registration" if purpose == "register" else "Save New Face Profile",
                          type="primary", key=f"enr_{purpose}", use_container_width=True):
        finish_enrollment(purpose)

def show_failed():
    f = ss.face_failed
    st.markdown(f'<div style="text-align:center">{pill("FACE AUTHENTICATION FAILED", "err")}<div class="nb-h" style="margin-top:10px">ACCESS DENIED</div>'
                f'<div class="nb-sub">{esc(f["reason"])} {f["left"]} attempt(s) remaining.</div></div>', unsafe_allow_html=True)

def face_fail(reason):
    n = throttle_fail(ss.user["username"], "face", 3)
    add_log(f"Facial authentication FAILED for {ss.user['username']}: {reason} (attempt {n})")
    if n >= 3:
        clear_identity()
        ss.update(stage="login", user=None, flash="Too many failed facial authentication attempts. Access is locked for 60 seconds.")
        st.rerun()
    ss.face_failed = dict(reason=reason, left=3 - n)

@st.fragment(run_every=0.5)
def face_status():
    if ss.face_done: return
    if ss.face_failed: return show_failed()
    if ss.face_started_at and time.time() - ss.face_started_at > FACE_STAGE_TIMEOUT:
        ss.face_started_at = time.time()   # each timeout counts once as a failed attempt
        face_fail("Facial authentication timed out."); return show_failed()
    s = snapshot(); hint, prog = "", 0.0
    stt = s["state"] if s["fresh"] else "CAMERA"
    if ss.ok_ticks >= 4 and stt in ("OK", "PARTIAL", "UNVERIFIED") and ss.grace <= 6:   # liveness phase tolerates brief pose dropouts
        ss.grace = 0 if stt == "OK" else ss.grace + 1
        ss.live_ticks += 1
        msg, cls, hint = "Performing Liveness Verification", "warn", "Slowly turn your head left and right."
        prog = 0.5 + 0.5 * live_progress(s)
        if stt == "OK" and live_ok(s):
            ss.face_done = True; ss.verified_at = datetime.now()
            throttle_reset_lockouts(ss.user["username"])
            add_log(f"Facial authentication and liveness verified for {ss.user['username']}")
            st.markdown(f'<div class="nb-ok">{SHIELD}<div class="nb-h">Identity Verified</div>'
                        '<div class="nb-sub">Welcome to ProfiLock. Your secure banking session is ready.</div></div>', unsafe_allow_html=True)
            time.sleep(1.8); start_session(); st.rerun()
        elif ss.live_ticks >= 40:
            face_fail("Liveness verification failed."); return show_failed()
    else:
        if ss.ok_ticks >= 4: ss.ok_ticks = 0; ss.grace = 0
        if stt == "CAMERA": msg, cls = "Initializing Secure Camera", "mute"; ss.ok_ticks = ss.fail_ticks = 0
        elif stt == "MULTI": msg, cls, hint = "MULTIPLE FACES DETECTED", "err", "Please ensure only your face is visible."; ss.ok_ticks = 0
        elif stt in ("NONE", "BLOCKED"): msg, cls = "Detecting Face", "mute"; ss.ok_ticks = 0
        elif stt in ("PARTIAL", "OCCLUDED"): msg, cls, hint = "Face not fully visible", "warn", "Position your face fully inside the circle and remove anything covering it."; ss.ok_ticks = 0
        elif stt == "UNVERIFIED":
            ss.fail_ticks += 1; ss.ok_ticks = 0; msg, cls = "Matching Registered Identity", "warn"
            if ss.fail_ticks >= 8:
                face_fail("Your face does not match the registered identity."); return show_failed()
        else:   # OK
            ss.fail_ticks = 0; ss.ok_ticks += 1; msg, cls = "Matching Registered Identity", "warn"; prog = min(ss.ok_ticks / 4, 1.0) * 0.5
            if ss.ok_ticks >= 4: ss.live_ticks = 0; ss.grace = 0
    st.markdown(f'<div style="text-align:center">{pill(msg, cls)}</div>', unsafe_allow_html=True)
    if hint: st.caption(hint)
    st.progress(min(prog, 1.0), text="Authentication progress")
    cam_notice(s)

def face_page():
    _, mid, _ = st.columns([1, 1.5, 1])
    with mid:
        _, tb = st.columns([6, 1])
        with tb: theme_button("th_face")
        with st.container(key="facebox"):
            st.markdown(f'<div style="text-align:center">{logo(theme)}</div><div style="text-align:center;margin-top:10px">{SHIELD}</div>'
                        '<div class="nb-h" style="text-align:center;margin-top:4px">Verify Your Identity</div>'
                        '<div class="nb-sub" style="text-align:center">For your account security, please complete facial authentication.</div>', unsafe_allow_html=True)
            with st.container(key="camring"):
                camera(280)
            st.caption("Position your face inside the circle in good lighting. Only you should be in view.")
            face_status()
            c1, c2 = st.columns(2)
            if c1.button("Cancel", use_container_width=True):
                clear_identity(); ss.update(stage="login", user=None); st.rerun()
            if c2.button("Retry authentication", use_container_width=True):   # the face-stage timer keeps running
                ss.update(ok_ticks=0, fail_ticks=0, live_ticks=0, grace=0, face_failed=None); reset_monitor(); st.rerun()

def reenroll_page():
    _, mid, _ = st.columns([1, 1.5, 1])
    with mid, st.container(key="facebox"):
        st.markdown(f'<div style="text-align:center">{logo(theme)}</div><div class="nb-h" style="text-align:center;margin-top:14px">Re-enroll Your Face</div>'
                    '<div class="nb-sub" style="text-align:center">Your new face profile will replace the one stored on your account.</div>', unsafe_allow_html=True)
        with st.container(key="camring"):
            camera(280)
        enroll_status("reenroll")
        if st.button("Cancel", use_container_width=True):
            load_gallery(ss.user["uid"]); reset_monitor(); start_session(fresh=False); st.rerun()

def login_page():
    left, right = st.columns([1.1, 1], gap="large")
    with left:
        st.markdown(HERO, unsafe_allow_html=True)
    with right:
        _, tb = st.columns([6, 1])
        with tb: theme_button("th_login")
        with st.container(key="loginbox"):
            st.markdown(logo(theme), unsafe_allow_html=True)
            if ss.flash:
                st.error(ss.flash); ss.flash = None
            {"login": login_form, "register": register_form, "enroll": register_face, "enrolled": register_done}[ss.mode]()
            st.caption("Never share your password or OTP. ProfiLock will never ask for them by phone or email. Your camera is used only for identity verification and privacy protection during your session.")

# ------------------------------------------------------------------ banking helpers
def table(rows):
    cls = {"Completed": "ok", "Pending": "warn", "Failed": "err"}
    body = "".join(
        f"<tr><td>{esc(r['desc'])}</td><td>{esc(r['date'])}</td><td>{esc(r['ref'])}</td><td>{esc(r['type'])}</td>"
        f"<td class='{'cr' if r['amt'] > 0 else 'dr'}'>{'+' if r['amt'] > 0 else '-'}{inr(abs(r['amt']))}</td>"
        f"<td>{pill(r['status'], cls.get(r['status'], 'warn'))}</td></tr>" for r in rows)
    if not rows:
        return '<div class="nb-s">No transactions match your filters.</div>'
    return ('<div class="nb-tw"><table class="nb-t"><tr><th>Description</th><th>Date</th><th>Reference No.</th><th>Type</th>'
            f'<th>Amount</th><th>Status</th></tr>{body}</table></div>')

def debit(desc, amt, kind):
    if amt <= 0: return "Enter an amount greater than zero."
    if amt > 200000: return "Amount exceeds your per-transaction limit of ₹2,00,000."
    if amt > ss.balance: return "Insufficient balance for this transaction."
    ss.balance -= amt
    ref = f"{kind[:4].upper()}{datetime.now():%y%m%d%H%M%S}"
    ss.txns.insert(0, dict(desc=desc, date=f"{datetime.now():%d %b %Y}", ref=ref, type=kind, amt=-amt, status="Completed"))
    ss.notifs.insert(0, [f"{kind} transaction completed (Ref {ref})", "Just now", False])
    return None

def go_btn(label, icon, page, key):
    if st.button(label, icon=icon, key=key, use_container_width=True):
        ss.page = page; st.rerun()

def acct_card(title="Savings Account", holder=None, bal=None, num="XXXX XXXX 4821"):
    bal = ss.balance if bal is None else bal
    st.markdown(f'<div class="nb-acct"><div class="m">{title} &nbsp;|&nbsp; A/c {num}</div><div class="m" style="margin-top:14px">Available Balance</div>'
                f'<div class="big">{inr(bal)}</div><div style="display:flex;justify-content:space-between"><div><div class="m">Account Holder</div>'
                f'<b>{esc((holder or ss.user["name"]).upper())}</b></div><div style="text-align:right"><div class="m">IFSC</div><b>PROF0000142</b></div></div></div>', unsafe_allow_html=True)

# ------------------------------------------------------------------ pages
def page_overview():
    h = datetime.now().hour
    first = ss.user["name"].split()[0]
    st.markdown(f'<div class="nb-h">Good {"Morning" if h < 12 else "Afternoon" if h < 17 else "Evening"}, {esc(first)}</div>'
                '<div class="nb-sub">Welcome to your personal banking dashboard.</div>', unsafe_allow_html=True)
    main, side = st.columns([2.7, 1], gap="large")
    with main:
        c = st.columns(4)
        c[0].markdown(card("Total Account Balance", inr(ss.balance + ss.fd), "Savings + Fixed Deposit"), unsafe_allow_html=True)
        c[1].markdown(card("Available Balance", inr(ss.balance), "Ready to use"), unsafe_allow_html=True)
        c[2].markdown(card("Savings Account", "₹2,146.50", "Interest credited this quarter"), unsafe_allow_html=True)
        c[3].markdown(card("Recent Activity", f"{len(ss.txns)} transactions", f"Last: {ss.txns[0]['date']}"), unsafe_allow_html=True)
        acct_card()
        if st.button("View Details", icon=":material/chevron_right:", key="vd"):
            ss.page = "My Accounts"; st.rerun()
        st.markdown('<div class="nb-t3" style="margin-top:10px">Quick Actions</div>', unsafe_allow_html=True)
        q = st.columns(4)
        with q[0]: go_btn("Transfer Money", ":material/send:", "Fund Transfer", "qa1")
        with q[1]: go_btn("Pay Bills", ":material/receipt:", "Payments", "qa2")
        with q[2]: go_btn("Manage Beneficiaries", ":material/group:", "Beneficiaries", "qa3")
        with q[3]: go_btn("View Statements", ":material/description:", "Account Statements", "qa4")
        st.markdown(f'<div class="nb-card" style="margin-top:14px"><div class="nb-t3">Recent Transactions</div>{table(ss.txns[:6])}</div>', unsafe_allow_html=True)
    with side:
        side_panel()

def live_rows(s):
    cam, eff = s["fresh"], effective_state(s)
    obs = s["obstruction"]
    return [("Camera", pill("Connected", "ok") if cam else pill("Disconnected", "err")),
            ("Face detection", pill("Face detected", "ok") if (cam and s["face_detected"]) else pill("Not detected", "warn")),
            ("Primary user", pill("Verified", "ok") if eff == "OK" else pill("Unverified", "err")),
            ("Faces in view", f"<b>{s['faces']}</b>" if cam else "-"),
            ("Face obstruction", (pill(obs, "ok" if obs == "Clear" else "warn") if cam else pill("Unknown", "mute"))),
            ("Monitoring", pill("Active", "ok") if cam else pill("Interrupted", "err")),
            ("Privacy mode", pill("Active", "warn") if ss.locked else pill("Inactive", "ok"))]

def side_panel():
    s = snapshot(); rows = live_rows(s)
    keep = [r for r in rows if r[0] in ("Camera", "Primary user", "Faces in view", "Privacy mode")]
    body_ = "".join(f'<div class="row"><span class="l">{k}</span>{v}</div>' for k, v in keep)
    st.markdown(f'<div class="nb-card"><div class="nb-t3">Security Status</div>'
                f'<div class="row"><span class="l">Face authentication</span>{pill("Verified", "ok")}</div>{body_}</div>', unsafe_allow_html=True)
    items = "".join(f'<div class="row"><span style="max-width:78%">{esc(n[0])}</span><span class="l" style="font-size:11.5px">{n[1]}</span></div>' for n in ss.notifs[:3])
    st.markdown(f'<div class="nb-card"><div class="nb-t3">Recent Notifications</div>{items}</div>', unsafe_allow_html=True)
    st.markdown('<div class="nb-card" style="background:__sky__"><div class="nb-t3">Security Tip</div><div class="nb-s" style="font-size:13px">'
                'ProfiLock hides your details automatically if another person appears, your face is covered, or you step away from the camera.</div></div>'.replace("__sky__", TOK[theme]["sky"]), unsafe_allow_html=True)

def page_accounts():
    st.markdown('<div class="nb-h">My Accounts</div><div class="nb-sub">Your deposit accounts at a glance.</div>', unsafe_allow_html=True)
    a, b = st.columns(2, gap="large")
    with a: acct_card()
    with b: acct_card("Fixed Deposit", bal=ss.fd, num="XXXX XXXX 7710")
    st.markdown('<div class="nb-card"><div class="nb-t3">Account Details</div><div class="row"><span class="l">Account type</span>Savings Account (Premium)</div>'
                '<div class="row"><span class="l">Branch</span>ProfiLock, MP Nagar, Bhopal</div><div class="row"><span class="l">Interest rate</span>3.50% p.a.</div>'
                '<div class="row"><span class="l">FD rate</span>7.10% p.a. (12 months)</div></div>', unsafe_allow_html=True)

def page_transfer():
    st.markdown('<div class="nb-h">Fund Transfer</div><div class="nb-sub">Send money to your beneficiaries securely.</div>', unsafe_allow_html=True)
    with st.form("xfer", clear_on_submit=True):
        names = [f"{b['name']} ({b['acct'][-4:].rjust(len(b['acct']), 'X')})" for b in ss.benef]
        who = st.selectbox("Beneficiary", names)
        mode = st.radio("Mode", ["IMPS", "NEFT", "UPI"], horizontal=True)
        amt = st.number_input("Amount (₹)", min_value=0.0, step=100.0, format="%.2f")
        rem = st.text_input("Remarks (optional)", max_chars=40)
        ok = st.form_submit_button("Confirm Transfer", type="primary")
    if ok:
        err = debit(f"{mode} to {who.split(' (')[0]}" + (f" - {rem}" if rem else ""), amt, mode)
        if err: st.error(err)
        else: st.toast(f"{inr(amt)} sent successfully.", icon=":material/check_circle:"); st.success(f"Transfer of {inr(amt)} completed.")

def page_payments():
    st.markdown('<div class="nb-h">Payments</div><div class="nb-sub">Pay bills and recharge in a few taps.</div>', unsafe_allow_html=True)
    with st.form("bills", clear_on_submit=True):
        biller = st.selectbox("Biller", ["Electricity - MPPKVVCL", "Mobile Recharge", "DTH Recharge", "Broadband", "Water Bill - BMC"])
        cno = st.text_input("Consumer / Mobile number")
        amt = st.number_input("Bill amount (₹)", min_value=0.0, step=50.0, format="%.2f")
        ok = st.form_submit_button("Pay Now", type="primary")
    if ok:
        if not re.fullmatch(r"\d{6,14}", cno.strip()): st.error("Enter a valid consumer or mobile number (6-14 digits).")
        else:
            err = debit(f"Bill Payment - {biller}", amt, "Bill Pay")
            if err: st.error(err)
            else: st.toast("Bill paid successfully.", icon=":material/check_circle:"); st.success(f"Paid {inr(amt)} to {biller}.")

def page_services():
    st.markdown('<div class="nb-h">Services</div><div class="nb-sub">Raise a service request. We will track it for you.</div>', unsafe_allow_html=True)
    with st.form("svc", clear_on_submit=True):
        svc = st.selectbox("Service", ["Cheque Book Request", "Debit Card Replacement", "Update Mobile Number", "Stop Payment Request", "Statement by Post"])
        note = st.text_area("Additional details (optional)", max_chars=200)
        ok = st.form_submit_button("Submit Request", type="primary")
    if ok:
        ref = f"SR{datetime.now():%y%m%d%H%M%S}"
        ss.requests.insert(0, dict(svc=svc, ref=ref, date=f"{datetime.now():%d %b %Y}", status="Submitted", note=note.strip()))
        ss.notifs.insert(0, [f"Service request {ref} submitted: {svc}", "Just now", False])
        st.toast("Service request submitted.", icon=":material/check_circle:")
    rows = "".join(f"<tr><td>{esc(r['svc'])}{('<br><span class=nb-s>' + esc(r['note']) + '</span>') if r.get('note') else ''}</td><td>{r['ref']}</td><td>{r['date']}</td><td>{pill(r['status'], 'warn')}</td></tr>" for r in ss.requests)
    st.markdown(f'<div class="nb-card"><div class="nb-t3">Your Requests</div>' + (f'<div class="nb-tw"><table class="nb-t"><tr><th>Service</th><th>Reference</th><th>Date</th><th>Status</th></tr>{rows}</table></div>' if rows else '<div class="nb-s">No service requests yet.</div>') + '</div>', unsafe_allow_html=True)

def page_notifications():
    st.markdown('<div class="nb-h">Notifications</div><div class="nb-sub">Alerts and updates for your account.</div>', unsafe_allow_html=True)
    a, b, _ = st.columns([1, 1, 3])
    if a.button("Mark all as read", use_container_width=True):
        for n in ss.notifs: n[2] = True
        st.rerun()
    if b.button("Clear read", use_container_width=True):
        ss.notifs[:] = [n for n in ss.notifs if not n[2]]; st.rerun()
    items = "".join(f'<div class="row"><span>{esc(n[0])}</span><span>{pill("New", "ok") if not n[2] else ""} <span class="l" style="font-size:12px">{esc(n[1])}</span></span></div>' for n in ss.notifs)
    st.markdown(f'<div class="nb-card">{items or "<div class=nb-s>You are all caught up.</div>"}</div>', unsafe_allow_html=True)

def page_benef():
    st.markdown('<div class="nb-h">Beneficiaries</div><div class="nb-sub">Manage the people and businesses you pay.</div>', unsafe_allow_html=True)
    rows = "".join(f"<tr><td>{esc(b['name'])}</td><td>{esc(b['nick'])}</td><td>{esc('X' * (len(b['acct']) - 4) + b['acct'][-4:])}</td><td>{esc(b['ifsc'])}</td></tr>" for b in ss.benef)
    st.markdown(f'<div class="nb-card"><div class="nb-tw"><table class="nb-t"><tr><th>Name</th><th>Nickname</th><th>Account</th><th>IFSC</th></tr>{rows}</table></div></div>', unsafe_allow_html=True)
    a, b = st.columns(2, gap="large")
    with a:
        with st.form("addb", clear_on_submit=True):
            st.markdown("**Add beneficiary**")
            n, nick = st.text_input("Account holder name", max_chars=60), st.text_input("Nickname", max_chars=30)
            ac, ifsc = st.text_input("Account number"), st.text_input("IFSC code")
            if st.form_submit_button("Add Beneficiary", type="primary"):
                if len(n.strip()) < 3: st.error("Enter the account holder's name.")
                elif not re.fullmatch(r"\d{9,18}", ac.strip()): st.error("Account number must be 9-18 digits.")
                elif not re.fullmatch(r"[A-Z]{4}0[A-Z0-9]{6}", ifsc.strip().upper()): st.error("Enter a valid IFSC (e.g. HDFC0001234).")
                else:
                    ss.benef.append(dict(name=n.strip().title(), acct=ac.strip(), ifsc=ifsc.strip().upper(), nick=nick.strip() or n.split()[0]))
                    st.toast("Beneficiary added.", icon=":material/check_circle:"); st.rerun()
    with b:
        st.markdown("**Remove beneficiary**")
        if ss.benef:
            pick = st.selectbox("Select", [x["name"] for x in ss.benef], label_visibility="collapsed")
            if st.button("Remove"):
                ss.benef[:] = [x for x in ss.benef if x["name"] != pick]; st.toast("Beneficiary removed."); st.rerun()

def page_history():
    st.markdown('<div class="nb-h">Transaction History</div><div class="nb-sub">Search and filter your account activity.</div>', unsafe_allow_html=True)
    a, b = st.columns([1, 2])
    flt = a.segmented_control("Show", ["All", "Credits", "Debits"], default="All", key="hflt") or "All"
    q = b.text_input("Search description or reference", placeholder="Search...")
    rows = [r for r in ss.txns if (flt == "All" or (flt == "Credits") == (r["amt"] > 0))
            and q.lower() in (r["desc"] + r["ref"]).lower()]
    st.markdown(f'<div class="nb-card">{table(rows)}</div>', unsafe_allow_html=True)

def page_statements():
    st.markdown('<div class="nb-h">Account Statements</div><div class="nb-sub">Download your statement for your records.</div>', unsafe_allow_html=True)
    cr = sum(r["amt"] for r in ss.txns if r["amt"] > 0); dr = -sum(r["amt"] for r in ss.txns if r["amt"] < 0)
    c = st.columns(3)
    c[0].markdown(card("Total Credits", inr(cr)), unsafe_allow_html=True)
    c[1].markdown(card("Total Debits", inr(dr)), unsafe_allow_html=True)
    c[2].markdown(card("Closing Balance", inr(ss.balance)), unsafe_allow_html=True)
    st.download_button("Download statement (CSV)", policy.statement_csv(ss.txns), file_name="ProfiLock_statement.csv",
                       mime="text/csv", icon=":material/download:")

def page_cards():
    st.markdown('<div class="nb-h">Cards</div><div class="nb-sub">Manage your ProfiLock debit card.</div>', unsafe_allow_html=True)
    a, b = st.columns(2, gap="large")
    with a:
        st.markdown(f'<div class="nb-acct" style="min-height:190px;{"opacity:.55" if ss.card_frozen else ""}"><div class="m">ProfiLock Platinum Debit</div>'
                    f'<div class="big" style="margin-top:34px;font-size:24px;letter-spacing:.12em">XXXX XXXX XXXX 4821</div>'
                    f'<div style="display:flex;justify-content:space-between"><b>{esc(ss.user["name"].upper())}</b><span class="m">{"FROZEN" if ss.card_frozen else "ACTIVE"}</span></div></div>', unsafe_allow_html=True)
    with b:
        ss.card_frozen = st.toggle("Temporarily freeze card", value=ss.card_frozen)
        ss.online_ok = st.toggle("Allow online transactions", value=ss.online_ok)
        st.select_slider("Daily POS limit", [25000, 50000, 100000, 200000], value=100000, format_func=lambda v: inr(v)[:-3])

WHATSAPP_STATUS = {
    "disabled": "WhatsApp disabled", "not_configured": "Meta configuration required",
    "not_linked": "Verified WhatsApp number required", "suppressed": "Skipped during alert cooldown",
    "queued": "Queued", "processing": "Preparing", "retrying": "Retry scheduled", "sending": "Submitting to Meta",
    "accepted": "Accepted by Meta", "held": "Held by Meta for quality review", "sent": "Sent by Meta",
    "delivered": "Delivered", "read": "Read", "failed": "Failed", "unconfirmed": "Awaiting confirmation",
    "cancelled": "Cancelled before sending", "expired": "Expired before sending",
}


def security_incidents(user_id, recording_error):
    st.markdown("#### WhatsApp security alerts")
    if recording_error:
        st.error("An incident could not be saved. Check the application server's storage.")
    if ALERT_SETTINGS.meta_errors:
        st.warning("Meta setup is incomplete. Missing or invalid variables: " + ", ".join(ALERT_SETTINGS.meta_errors))
    elif not ALERT_SETTINGS.enabled:
        st.caption("WhatsApp alerts are disabled. Security incidents are still recorded here.")
    try:
        if ALERT_SETTINGS.meta is not None:
            link = ALERT_STORE.link(user_id)
            if link is None or link["verified_at"] is None:
                st.caption("Verify your WhatsApp number under Settings to receive future alerts.")
        incidents = ALERT_STORE.recent(user_id, time.time())
    except sqlite3.Error:
        st.error("Security alert history is temporarily unavailable.")
        return
    if not incidents:
        st.caption("No additional-face incidents recorded.")
        return
    rows = []
    for incident in incidents:
        state = incident["status"]
        attachment = incident["attachment"] if state in ("accepted", "held", "sent", "delivered", "read") else None
        rows.append({
            "Detected (UTC)": datetime.fromtimestamp(incident["occurred_at"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "Faces": incident["face_count"],
            "Server snapshot": incident["snapshot_state"].capitalize(),
            "WhatsApp status": WHATSAPP_STATUS[state],
            "Alert format": {"image": "Image", "text": "Text"}.get(attachment, "—"),
        })
    st.table(rows)


def page_security():
    s = snapshot()
    st.markdown('<div class="nb-h">Security Center</div><div class="nb-sub">Live status of your account protection.</div>', unsafe_allow_html=True)
    if ss.locked:
        st.warning(f"Privacy protection is active: {REASON.get(ss.lock_reason, REASON['NONE'])[0].title()}. Banking details are hidden.")
    c = st.columns(3)
    c[0].markdown(card("Account Protection", pill("Content hidden", "warn") if ss.locked else pill("Protected", "ok"), "Multi-layer authentication enabled"), unsafe_allow_html=True)
    c[1].markdown(card("Last Security Verification", f"<b>{ss.verified_at:%d %b, %H:%M:%S}</b>" if ss.verified_at else "-", "Face match + liveness check"), unsafe_allow_html=True)
    c[2].markdown(card("Security Alerts", f"<b>{len(ss.alerts)}</b>", "This session"), unsafe_allow_html=True)
    thr = policy.effective_threshold(SIM_DEFAULT, ss.sim_thr)
    # While locked, the person at the screen may not be the account holder: live match scores would let them
    # tune a photo or replay attack, so they are withheld.
    conf = ("Hidden while protection is active" if ss.locked else
            f"<b>{s['sim']:.2f}</b> <span class='l'>(needs {thr:.2f}; upper {s['sim_up']:.2f} / lower {s['sim_lo']:.2f})</span>"
            if s["fresh"] else "-")
    rows = live_rows(s) + [("Match confidence", conf)]
    st.markdown('<div class="nb-card"><div class="nb-t3">Live Monitoring Status</div>' +
                "".join(f'<div class="row"><span class="l">{k}</span><span>{v}</span></div>' for k, v in rows) + '</div>', unsafe_allow_html=True)
    al = "".join(f'<div class="row"><span>{esc(a[1])}</span><span class="l">{a[0]}</span></div>' for a in ss.alerts[:8]) or '<div class="nb-s">No security alerts in this session.</div>'
    st.markdown(f'<div class="nb-card"><div class="nb-t3">Recent Security Alerts</div>{al}</div>', unsafe_allow_html=True)
    security_incidents(ss.user["uid"], s["incident_error"])
    if ss.locked:   # preferences can only be changed while the verified account holder is at the screen
        st.caption("Protection preferences are available once your identity is re-verified.")
        return
    with st.expander("Protection preferences"):
        ss.alarm = st.toggle("Play an alert tone when privacy protection activates", value=ss.alarm)
        if SIM_DEFAULT < policy.FACE_THRESHOLD_MAX:
            ss.sim_thr = st.slider("Face-match strictness (higher is stricter)", float(SIM_DEFAULT), policy.FACE_THRESHOLD_MAX,
                                   thr, 0.01, help="Can be raised above the server minimum for this session, never lowered below it.")
        ss.cooldown = st.slider("Safe-conditions cooldown before content is restored (seconds)", 1.0, 10.0, float(ss.cooldown), 0.5)

def mask_email(e):
    u, d = e.split("@", 1)
    return u[0] + "***@" + d


def whatsapp_settings(user_id):
    st.markdown("**WhatsApp security alerts**")
    meta = ALERT_SETTINGS.meta
    if meta is None:
        st.caption("WhatsApp alerts are disabled." if not ALERT_SETTINGS.enabled
                   else "WhatsApp is awaiting Meta configuration.")
        return
    try:
        link = ALERT_STORE.link(user_id)
        if link and link["verified_at"] is not None:
            ss.whatsapp_challenge = None
            st.success(f"WhatsApp number verified (ending in {link['phone'][-4:]}).")
            if meta.image_template:
                with st.form("wa_snapshot_settings"):
                    share = st.checkbox("Include snapshots in WhatsApp alerts when available",
                                        value=bool(link["snapshot_consent"]))
                    save = st.form_submit_button("Save WhatsApp preferences")
                if save:
                    ALERT_STORE.set_snapshot_consent(user_id, link["link_id"], share)
                    st.success("WhatsApp preferences saved.")
            else:
                st.caption("Your alerts use the text template.")
            if st.button("Disconnect WhatsApp", key="wa_disconnect"):
                ALERT_STORE.disconnect(user_id, link["link_id"], time.time())
                st.rerun()
            st.caption("You can also reply STOP in WhatsApp to stop security alerts.")
            return

        pending = link and link["challenge_expires_at"] > time.time()
        challenge = ss.whatsapp_challenge
        if pending and challenge and challenge[0] == link["link_id"]:
            message = challenge[1]
            st.caption("Send this exact message from the number you entered. The code expires after 10 minutes.")
            st.link_button("Open WhatsApp to verify", f"https://wa.me/{meta.business_number[1:]}?text={quote(message)}")
            st.code(message, language=None)
        elif pending:
            st.caption("Verification is pending. Generate a new code if you no longer have the original.")
        if pending and link["contact_state"]:
            if link["contact_state"] == "failed":
                st.warning("WhatsApp could not request your number. Generate a new code to try again.")
            else:
                st.caption("If WhatsApp asks to share your phone number, use its share button to finish verification.")
        with st.form("wa_link"):
            phone = st.text_input("WhatsApp number with country code",
                                  value=link["phone"] if pending else "", max_chars=24, placeholder="+16505550123")
            opt_in = st.checkbox("I agree to receive ProfiLock security alerts at this WhatsApp number")
            share = (meta.image_template and
                     st.checkbox("I agree to include camera snapshots in these WhatsApp alerts when available"))
            submit = st.form_submit_button("Generate a new code" if pending else "Start WhatsApp verification")
        if submit:
            if not opt_in:
                st.error("Agree to receive WhatsApp alerts before verifying the number.")
                return
            ss.whatsapp_challenge = ALERT_STORE.request_link(user_id, phone, bool(share), time.time())
            st.rerun()
    except ValueError as exc:
        st.error(str(exc))
    except sqlite3.Error:
        st.error("WhatsApp settings are temporarily unavailable.")


def page_settings():
    st.markdown('<div class="nb-h">Settings</div><div class="nb-sub">Profile, appearance and biometric security.</div>', unsafe_allow_html=True)
    u = ss.user; meta = profile_meta(u["uid"])
    st.markdown(f'<div class="nb-card"><div class="nb-t3">Profile</div><div class="row"><span class="l">Name</span>{esc(u["name"])}</div>'
                f'<div class="row"><span class="l">Username</span>{esc(u["username"])}</div><div class="row"><span class="l">Email</span>{esc(mask_email(u["email"]))}</div>'
                f'<div class="row"><span class="l">Face profile</span>{pill("Enrolled, encrypted", "ok")}</div>'
                f'<div class="row"><span class="l">Face profile last updated</span>{meta["last_updated"] if meta else "-"}</div></div>', unsafe_allow_html=True)
    ch = st.radio("Theme", ["Light", "Dark"], index=0 if theme == "light" else 1, horizontal=True)
    if ch.lower() != theme: set_theme(ch.lower())
    whatsapp_settings(u["uid"])
    st.markdown("**Secure face re-enrollment**")
    st.caption("Your face is registered once, when you open your account. Replacing it requires your password.")
    with st.form("reenr"):
        pw = st.text_input("Confirm your password", type="password")
        go = st.form_submit_button("Start secure re-enrollment")
    if go:
        wait = throttle_left(u["username"])
        if wait > 0:
            st.error(f"Too many failed attempts. Please try again in {int(wait) + 1} seconds."); return
        row = get_user(u["username"])
        if row and check_password(row, pw):
            throttle_clear(u["username"], "pw")
            reset_monitor(); add_log(f"Re-enrollment started for {u['username']}"); ss.stage = "reenroll"; st.rerun()
        else:
            n = throttle_fail(u["username"], "pw", 5)
            add_log(f"Re-enrollment password check FAILED for {u['username']} (attempt {n})")
            st.error("Incorrect password.")

PAGES = {"Overview": page_overview, "My Accounts": page_accounts, "Fund Transfer": page_transfer,
         "Beneficiaries": page_benef, "Transaction History": page_history, "Account Statements": page_statements,
         "Cards": page_cards, "Security Center": page_security, "Settings": page_settings,
         "Payments": page_payments, "Services": page_services, "Notifications": page_notifications}
SIDE = ["Overview", "My Accounts", "Fund Transfer", "Beneficiaries", "Transaction History", "Account Statements",
        "Cards", "Settings", "Security Center"]
TOP = [("Dashboard", "Overview"), ("Accounts", "My Accounts"), ("Transfers", "Fund Transfer"),
       ("Payments", "Payments"), ("Transactions", "Transaction History"), ("Services", "Services")]
ICONS = {"Overview": "space_dashboard", "My Accounts": "account_balance_wallet", "Fund Transfer": "swap_horiz",
         "Beneficiaries": "group", "Transaction History": "receipt_long", "Account Statements": "description",
         "Cards": "credit_card", "Security Center": "shield", "Settings": "settings"}
OPEN_WHEN_LOCKED = {"Security Center"}

# ------------------------------------------------------------------ privacy protection (fails closed)
REASON = {
    "INIT": ("RESTORING SECURE MONITORING", "Verifying that only you are in front of the screen."),
    "CAMERA": ("CAMERA MONITORING INTERRUPTED", "The camera is not providing frames, so your privacy cannot be monitored."),
    "NONE": ("PRIMARY USER NOT DETECTED", "The authenticated user is not visible to the camera."),
    "COVERED": ("FACE COVERED OR OBSCURED", "Your face is covered, so your identity cannot be verified."),
    "PARTIAL": ("FACE PARTIALLY VISIBLE", "Please position your face fully in view of the camera."),
    "OCCLUDED": ("FACE COVERED OR OBSCURED", "Part of your face is covered, so your identity cannot be reliably verified."),
    "UNVERIFIED": ("IDENTITY NOT VERIFIED", "The face in view does not match the authenticated account holder."),
    "MULTI": ("MULTIPLE FACES DETECTED", "An additional person has been detected near your screen."),
    "BLOCKED": ("CAMERA VIEW BLOCKED", "The camera view is blocked or frozen."),
}

def effective_state(s):
    if not s["fresh"]: return "CAMERA"
    if s["state"] == "NONE" and s["obstruction"] == "Face covered": return "COVERED"
    return s["state"]

def protection(s):
    if policy.session_expired(ss.session_started, time.time(), SESSION_MAX):   # absolute session lifetime
        add_log(f"Session expired for {ss.user['username']} after {SESSION_MAX}s")
        do_logout(f"Your secure session expired after {SESSION_MAX // 60} minutes. Please sign in again.")
    was_locked = ss.locked
    eff = effective_state(s)
    if eff != "OK":
        ss.safe_ticks = 0
        if ss.away_since is None: ss.away_since = time.time()
        elif time.time() - ss.away_since >= AUTO_LOGOUT_AFTER:   # away from the screen for 1 minute: end the session
            add_log(f"Session auto-logged out for {ss.user['username']}: away from screen for {AUTO_LOGOUT_AFTER}s ({REASON[eff][0]})")
            do_logout("You were logged out automatically because you were away from the screen for 1 minute.")
        if not ss.locked:
            ss.update(locked=True, locked_at=time.time(), alarm_pending=True, need_live=False)
            add_log(f"Privacy protection ACTIVATED: {REASON[eff][0]}")
            ss.alerts.insert(0, [f"{datetime.now():%H:%M}", f"{REASON[eff][0].title()}. Banking content hidden."])
        ss.lock_reason = eff
    else:
        ss.away_since = None
    if eff == "OK" and ss.locked:   # recovery: owner re-verified, nobody else in view, stable for the cooldown
        ss.safe_ticks += 1
        if ss.safe_ticks >= max(1, math.ceil(ss.cooldown / 0.5)):
            away = time.time() - ss.locked_at
            if away > REVERIFY_AFTER and not live_ok(s):
                ss.need_live = True     # away for a long time: demand a fresh liveness check
            else:
                ss.update(locked=False, need_live=False)
                add_log("Privacy protection released after successful re-verification")
                ss.alerts.insert(0, [f"{datetime.now():%H:%M}", "Identity re-verified. Banking content restored."])
    if ss.locked != was_locked:
        st.rerun()   # full rerun: the top bar and sidebar are outside this fragment and must re-render too
    return ss.locked

TONE_JS = ("<script>try{const c=new(window.AudioContext||window.webkitAudioContext)();const o=c.createOscillator(),g=c.createGain();"
           "o.type='sine';o.frequency.value=740;g.gain.value=.05;o.connect(g);g.connect(c.destination);o.start();o.stop(c.currentTime+.4)}catch(e){}</script>")

def play_tone():
    if hasattr(st, "iframe"): st.iframe(TONE_JS, height=1)      # current Streamlit
    else: components.html(TONE_JS, height=0)                     # older Streamlit

def overlay(s):
    title, desc = REASON.get(ss.lock_reason, REASON["NONE"])
    eff = effective_state(s)
    if ss.need_live: status = "Fresh verification required: look at the camera and slowly turn your head left and right"
    elif eff == "OK": status = f"Identity verified. Restoring in {max(0.0, (math.ceil(ss.cooldown / 0.5) - ss.safe_ticks) * 0.5):.0f}s"
    else: status = "Waiting for safe verification"
    if ss.away_since is not None:
        status += f" | Auto logout in {max(0, int(AUTO_LOGOUT_AFTER - (time.time() - ss.away_since)))}s"
    ghost = '<div class="sk" style="width:40%"></div><div class="sk" style="width:90%;height:70px"></div>' * 3
    st.markdown(f'<div class="nb-ovl"><div class="nb-ghost">{ghost}</div><div class="nb-ovc">{SHIELD}<h2>Your Privacy Is Protected</h2>'
                f'<div>{pill(title, "err" if ss.lock_reason not in ("INIT",) else "warn")}</div>'
                f'<p style="margin-top:12px"><b>{esc(desc)}</b></p>'
                '<p>For your security, sensitive banking information has been temporarily hidden.</p>'
                f'<div class="nb-s" style="margin-top:12px"><span class="spin"></span>{esc(status)}</div></div></div>', unsafe_allow_html=True)
    if ss.alarm_pending and ss.alarm:
        play_tone()
    ss.alarm_pending = False

@st.fragment(run_every=0.5)
def body():
    maybe_prune()
    s = snapshot()
    if protection(s) and ss.page not in OPEN_WHEN_LOCKED:
        overlay(s)
    else:
        PAGES[ss.page]()

# ------------------------------------------------------------------ app shell
def do_logout(reason=None):
    add_log(f"Customer {ss.user['username']} logged out; camera monitoring stopped")
    clear_identity()
    ss.update(stage="login", mode="login", user=None, reg=None, **user_defaults())   # invalidate all per-user state
    if reason: ss.flash = reason
    else: st.toast("You have been logged out securely.")
    st.rerun()

def app_page():
    with st.sidebar:
        st.markdown(f'<div style="padding:6px 4px 14px">{logo(theme, light=True, size=32)}</div>', unsafe_allow_html=True)
        for name in SIDE:
            if st.button(name, icon=f":material/{ICONS[name]}:", key=f"nav_{name}", use_container_width=True,
                         type="primary" if ss.page == name else "secondary"):
                ss.page = name; st.rerun()
        st.markdown('<div style="margin-top:18px;font-size:12px;color:#8FB0D4">Privacy monitor</div>', unsafe_allow_html=True)
        camera(88)
    unread = sum(1 for n in ss.notifs if not n[2])
    with st.container(key="topbar"):
        b, links, nt, th, pf, lo = st.columns([1.6, 6, 0.75, 0.55, 0.9, 1.15], vertical_alignment="center")
        b.markdown(logo(theme), unsafe_allow_html=True)
        with links.container(key="toplinks"):
            for col, (lbl, pg) in zip(st.columns(len(TOP)), TOP):
                if col.button(lbl, key=f"top_{pg}", use_container_width=True, type="primary" if ss.page == pg else "tertiary"):
                    ss.page = pg; st.rerun()
        with nt.popover(f"{unread}" if unread and not ss.locked else "", icon=":material/notifications:", use_container_width=True):
            st.markdown("**Notifications**")
            if ss.locked:   # popover content is sent to the browser even when closed, so withhold it while locked
                st.caption("Hidden while privacy protection is active.")
            else:
                for n in ss.notifs[:5]:
                    st.markdown(f"{'**•** ' if not n[2] else ''}{esc(n[0])}  \n<span style='color:{TOK[theme]['muted']};font-size:12px'>{esc(n[1])}</span>", unsafe_allow_html=True)
                if st.button("View all notifications", key="va", use_container_width=True):
                    ss.page = "Notifications"; st.rerun()
        with th: theme_button("th_app")
        initials = "".join(w[0] for w in ss.user["name"].split()[:2]).upper()
        with pf.popover(initials, icon=":material/account_circle:", use_container_width=True):
            st.markdown(f"**{esc(ss.user['name'])}**  \nUsername: {esc(ss.user['username'])}")
            if st.button("Profile & Settings", icon=":material/settings:", key="pf_set", use_container_width=True):
                ss.page = "Settings"; st.rerun()
        if lo.button("Logout", icon=":material/logout:", key="logout_top", use_container_width=True):
            do_logout()
    if ss.last_page != ss.page:   # skeleton loading state on each page change
        ss.last_page = ss.page
        ph = st.empty()
        ph.markdown('<div class="sk" style="width:30%;height:26px"></div><div class="sk" style="width:55%"></div>'
                    '<div style="display:flex;gap:14px"><div class="sk" style="height:90px;flex:1"></div><div class="sk" style="height:90px;flex:1"></div>'
                    '<div class="sk" style="height:90px;flex:1"></div></div><div class="sk" style="height:180px"></div>', unsafe_allow_html=True)
        time.sleep(0.45); ph.empty()
    body()

if not (ss.stage in ("face", "reenroll", "app") or (ss.stage == "login" and ss.mode == "enroll")):
    get_hub(ALERT_SETTINGS).stop(shared)
if ss.stage == "reenroll" and policy.session_expired(ss.session_started, time.time(), SESSION_MAX):
    do_logout(f"Your secure session expired after {SESSION_MAX // 60} minutes. Please sign in again.")
inject_css(theme)
{"login": login_page, "face": face_page, "reenroll": reenroll_page, "app": app_page}[ss.stage]()
