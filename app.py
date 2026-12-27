"""Encrypted diary: Flask + SQLite + AES-256-GCM.

The secret key is sent with each request, used in memory, and never stored.
"""
import hmac
import os
import secrets
import sqlite3
from datetime import date, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from dotenv import load_dotenv
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from flask import Flask, abort, g, redirect, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

# Must run before any setting is read
load_dotenv(Path(__file__).with_name(".env"), encoding="utf-8-sig")

DB_PATH = os.environ.get("DIARY_DB", "diary.db")
MIN_KEY = 12
DEV = os.environ.get("DIARY_DEV") == "1"  # local testing only: allows plain HTTP
INVITE_CODE = os.environ.get("INVITE_CODE", "")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200_000
if not DEV and not os.environ.get("FLASK_SECRET_KEY"):
    raise RuntimeError("Set FLASK_SECRET_KEY to a long random value.")
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_SECURE=not DEV,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    WTF_CSRF_TIME_LIMIT=None,  # a long writing session must not expire the form
)
if os.environ.get("ALLOWED_HOSTS"):
    app.config["TRUSTED_HOSTS"] = os.environ["ALLOWED_HOSTS"].split(",")
# Number of reverse proxies in front of the app (most hosts use one)
hops = int(os.environ.get("TRUSTED_PROXIES", "0" if DEV else "1"))
if hops:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops)
csrf = CSRFProtect()


@app.before_request
def require_https():
    """Registered before CSRF, so nothing is processed over plain HTTP."""
    if DEV or request.is_secure:
        return None
    if request.method == "GET":
        return redirect(request.url.replace("http://", "https://", 1), 301)
    abort(403, "HTTPS is required.")


csrf.init_app(app)
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, salt BLOB, verifier BLOB);
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY, username TEXT, day TEXT, data BLOB);
        """)
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()


def derive(secret, salt):
    """Turn the typed secret into an encryption key (deliberately slow)."""
    return AESGCM(Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(secret.encode()))


def encrypt(cipher, text, context):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, text.encode(), context.encode())


def decrypt(cipher, blob, context):
    return cipher.decrypt(blob[:12], blob[12:], context.encode()).decode()


def unlock(username, secret):
    """Return the user's cipher, or None if the key is wrong or no such diary."""
    row = db().execute("SELECT salt, verifier FROM users WHERE username=?",
                       (username,)).fetchone()
    if not row:
        return None
    cipher = derive(secret, row[0])
    try:
        decrypt(cipher, row[1], username)
    except InvalidTag:
        return None
    return cipher


def create_user(username, secret):
    salt = os.urandom(16)
    verifier = encrypt(derive(secret, salt), "ok", username)
    with db():
        db().execute("INSERT INTO users VALUES (?,?,?)", (username, salt, verifier))


@app.after_request
def harden(resp):
    resp.headers.update({
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
                                   "base-uri 'none'; frame-ancestors 'none'",
        "Referrer-Policy": "same-origin",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    })
    if not DEV:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


def page(**values):
    view = dict(username="", day=date.today().isoformat(), draft="", message="",
                days=[], entries=[], invite_needed=bool(INVITE_CODE))
    view.update(values)
    return render_template("index.html", **view)


@app.errorhandler(CSRFError)
def csrf_failed(_):
    return page(username=request.form.get("username", ""), draft=request.form.get("text", ""),
                message="The form expired. Type your key and try again."), 400


@app.route("/", methods=["GET", "POST"])
@limiter.limit("10 per minute; 100 per hour", methods=["POST"])
def index():
    view = dict(day=date.today().isoformat())
    if request.method == "GET":
        return page()

    f = request.form
    username = f.get("username", "").strip().lower()
    secret = f.get("secret", "")
    picked = f.get("pick")
    action = "read" if picked else f.get("action", "read")
    draft = f.get("text", "")
    try:
        day = date.fromisoformat(picked or f.get("day", "")).isoformat()
    except ValueError:
        day = view["day"]
        action = "invalid"
    view.update(username=username, day=day, draft=draft)

    if action == "invalid" or not username or len(username) > 40:
        view["message"] = "Enter a username and a valid date."
        return page(**view)

    if f.get("new"):
        if len(secret) < MIN_KEY:
            view["message"] = f"Choose a secret key of at least {MIN_KEY} characters."
            return page(**view)
        if INVITE_CODE and not hmac.compare_digest(f.get("invite", "").encode(), INVITE_CODE.encode()):
            view["message"] = "That invite code is not correct."
            return page(**view)
        try:
            create_user(username, secret)
        except sqlite3.IntegrityError:
            pass  # existing diary: the key check below decides

    cipher = unlock(username, secret)
    if cipher is None:
        view["message"] = "Could not unlock. Check the username and key, or tick the box to create a diary."
        return page(**view)

    context = f"{username}|{day}"  # ties each entry to its owner and date
    if action == "save":
        if draft.strip():
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
            blob = encrypt(cipher, f"{stamp}\n{draft}", context)
            with db():
                db().execute("INSERT INTO entries (username, day, data) VALUES (?,?,?)",
                             (username, day, blob))
            view.update(draft="", message=f"Saved for {day}.")
        else:
            view["message"] = "Write something before saving."
    elif action == "list":
        view["days"] = [r[0] for r in db().execute(
            "SELECT DISTINCT day FROM entries WHERE username=? ORDER BY day DESC", (username,))]
        view["message"] = ("Type your key again, then pick a date." if view["days"]
                           else "No entries yet.")
    else:
        rows = db().execute("SELECT data FROM entries WHERE username=? AND day=? ORDER BY id",
                            (username, day))
        view["entries"] = [decrypt(cipher, r[0], context).split("\n", 1) for r in rows]
        view["message"] = f"Entries for {day}:" if view["entries"] else f"Nothing written on {day}."

    return page(**view)


if __name__ == "__main__":
    app.run()
