"""
SecureMail - prototype of the "Enhanced Email Authentication and Access Control System".

Two mechanisms are demonstrated (see project report, Section V):
  1. Independent MFA   - a TOTP code from an authenticator app, never sent to the email account.
  2. Dynamic permission verification - a server-side Boolean checked on EVERY open.

Decryption key is released only if BOTH checks pass (access = MFA AND permission).
Any error while checking => deny (fail closed).

This is a simulation. It does not talk to Microsoft Purview or any real mail service.
"""
import base64
import hashlib
import io
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import pyotp
import qrcode
from cryptography.fernet import Fernet
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MAX_MFA_FAILURES = 5
LOCKOUT_SECONDS = 300
MAX_LOGIN_FAILURES = 5
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

DEMO_ACCOUNTS = [
    ("nobel@company.com", "Sender#2026", "sender", "Nobel Timshina"),
    ("sujal@gmail.com", "Recipient#2026", "recipient", "Sujal Thapa"),
    ("wrong@yahoo.com", "Wrong#2026", "recipient", "Alex Morgan"),
]

ICONS = {
    "inbox": '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.7 4H7.3a2 2 0 0 0-1.8 1.1Z"/>',
    "send": '<path d="m22 2-7 20-4-9-9-4Z"/><path d="M22 2 11 13"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/>',
    "shield-check": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/>',
    "lock": '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    "phone": '<rect x="6" y="2" width="12" height="20" rx="2"/><path d="M11 18h2"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "check": '<path d="m5 12 5 5 9-10"/>',
    "x": '<path d="M6 6l12 12M18 6 6 18"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 9-9M16 7l3 3"/>',
    "logout": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    "list": '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    "book": '<path d="M4 4h12a4 4 0 0 1 4 4v12H8a4 4 0 0 1-4-4Z"/><path d="M4 16a4 4 0 0 1 4-4h12"/>',
    "back": '<path d="m15 18-6-6 6-6"/>',
    "undo": '<path d="M3 7v6h6"/><path d="M21 17a9 9 0 0 0-15-6.7L3 13"/>',
    "ban": '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
    "mail": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
    "refresh": '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5M3 21v-5h5"/>',
    "alert": '<path d="M12 3 2 20h20Z"/><path d="M12 10v4M12 17h.01"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    "moon": '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8Z"/>',
    "pencil": '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
    "chevron": '<path d="m6 9 6 6 6-6"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
}


def icon(name, size=""):
    return Markup('<svg class="ic %s" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
                  'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>'
                  % (size, ICONS.get(name, "")))


def utcnow(offset_hours=0):
    return (datetime.now(timezone.utc) - timedelta(hours=offset_hours)).strftime("%Y-%m-%d %H:%M:%S")


def timeel(value, mode="short"):
    """<time> element; the browser rewrites it into the viewer's local time (see app.js)."""
    if not value:
        return ""
    iso = value.replace(" ", "T") + "Z"
    return Markup('<time class="ts" data-mode="{}" datetime="{}">{} UTC</time>').format(mode, iso, value)


def avclass(email):
    return "av%d" % (int(hashlib.md5((email or "").encode()).hexdigest(), 16) % 8)


def initials(value):
    parts = [p for p in re.split(r"[\s._-]+", (value or "?").split("@")[0].strip()) if p]
    if not parts:
        return "?"
    return (parts[0][0] + (parts[1][0] if len(parts) > 1 else "")).upper()


# --------------------------------------------------------------------------- app factory
def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECURE_MAIL_SECRET") or secrets.token_hex(32),
        DATABASE=os.path.join(BASE_DIR, "securemail.db"),
        MASTER_KEY_FILE=os.path.join(BASE_DIR, "master.key"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        # Demo mode adds the simulated phone, demo guide, one-click demo logins and data reset.
        # Turn it off (SECURE_MAIL_DEMO=0) to see the "production-like" behaviour.
        DEMO_MODE=os.environ.get("SECURE_MAIL_DEMO", "1") == "1",
        TESTING=False,
    )
    if config:
        app.config.update(config)

    app.jinja_env.globals.update(icon=icon, timeel=timeel)
    app.jinja_env.filters.update(avclass=avclass, initials=initials)

    # ---- database helpers
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    app.get_db = get_db

    def init_schema(db):
        db.executescript(SCHEMA)
        for table, col, ddl in (("users", "failed_login", "INTEGER DEFAULT 0"),
                                ("users", "login_locked_until", "REAL"),
                                ("audit", "target", "TEXT")):
            cols = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
            if col not in cols:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
        db.commit()

    with app.app_context():
        init_schema(get_db())

    # ---- master key (wraps per-message keys; kept outside the database)
    def master_fernet():
        path = app.config["MASTER_KEY_FILE"]
        if not os.path.exists(path):
            with open(path, "wb") as fh:
                fh.write(Fernet.generate_key())
            os.chmod(path, 0o600)
        with open(path, "rb") as fh:
            return Fernet(fh.read())

    app.master_fernet = master_fernet

    # ---- core security logic ------------------------------------------------------------
    def audit(email, message_id, password_ok, mfa_ok, perm_ok, outcome, reason, target=None):
        get_db().execute(
            "INSERT INTO audit(ts,user_email,message_id,password_ok,mfa_ok,perm_ok,outcome,reason,target)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (utcnow(), email, message_id, password_ok, mfa_ok, perm_ok, outcome, reason, target))
        get_db().commit()

    def verify_totp(user, code):
        """Verify TOTP with replay protection and lockout. Returns (ok, reason, kind)."""
        now = time.time()
        db = get_db()
        if user["locked_until"] and user["locked_until"] > now:
            return False, "account locked after repeated MFA failures", "locked"
        code = (code or "").strip().replace(" ", "")
        totp = pyotp.TOTP(user["totp_secret"])
        ok, used_step = False, None
        if code.isdigit() and len(code) == 6:
            step_now = int(now // 30)
            for step in (step_now - 1, step_now, step_now + 1):   # +/-30s clock drift
                if secrets.compare_digest(totp.at(step * 30), code):
                    ok, used_step = True, step
                    break
        if ok and used_step > (user["last_totp_step"] or 0):
            db.execute("UPDATE users SET failed_mfa=0, locked_until=NULL, last_totp_step=? WHERE id=?",
                       (used_step, user["id"]))
            db.commit()
            return True, "ok", "ok"
        kind = "replay" if ok else "invalid"
        reason = "code already used (replay blocked)" if ok else "invalid MFA code"
        fails = user["failed_mfa"] + 1
        if fails >= MAX_MFA_FAILURES:
            db.execute("UPDATE users SET failed_mfa=0, locked_until=? WHERE id=?",
                       (now + LOCKOUT_SECONDS, user["id"]))
            kind, reason = "locked", reason + "; account locked for 5 minutes"
        else:
            db.execute("UPDATE users SET failed_mfa=? WHERE id=?", (fails, user["id"]))
        db.commit()
        return False, reason, kind

    def check_permission(message_id, email):
        """Dynamic permission verification: read the CURRENT Boolean from the database."""
        row = get_db().execute(
            "SELECT allowed FROM permissions WHERE message_id=? AND recipient_email=?",
            (message_id, email)).fetchone()
        return bool(row and row["allowed"] == 1)

    def evaluate_access(message_id, email, code):
        """
        Run both checks and release the message only if both pass.
        Always evaluates BOTH so the audit log records the full truth-table row.
        """
        result = dict(granted=False, mfa_ok=False, perm_ok=False, reason="", subject=None, body=None,
                      mfa_kind="", attempts_left=None, retry_in=None, error=False)
        try:
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            msg = db.execute("SELECT * FROM messages WHERE id=?", (message_id,)).fetchone()
            if user is None or msg is None:
                result["reason"] = "unknown user or message"
            else:
                ok, mfa_reason, kind = verify_totp(user, code)
                result.update(mfa_ok=ok, mfa_kind=kind)
                if kind in ("invalid", "replay"):
                    fresh = db.execute("SELECT failed_mfa FROM users WHERE id=?", (user["id"],)).fetchone()
                    result["attempts_left"] = max(0, MAX_MFA_FAILURES - fresh["failed_mfa"])
                if kind == "replay":
                    result["retry_in"] = 30 - int(time.time() % 30)
                result["perm_ok"] = check_permission(message_id, email)
                if result["mfa_ok"] and result["perm_ok"]:
                    key = app.master_fernet().decrypt(msg["wrapped_key"])
                    result["body"] = Fernet(key).decrypt(msg["ciphertext"]).decode()
                    result["subject"] = msg["subject"]
                    result["granted"] = True
                    result["reason"] = "MFA verified and permission active"
                elif not result["mfa_ok"] and not result["perm_ok"]:
                    result["reason"] = f"{mfa_reason}; permission revoked/absent"
                elif not result["mfa_ok"]:
                    result["reason"] = mfa_reason
                else:
                    result["reason"] = "permission revoked or not granted"
        except Exception as exc:                       # fail closed
            result.update(granted=False, body=None, subject=None, error=True,
                          reason=f"verification error - access denied ({type(exc).__name__})")
        audit(email, message_id, 1, int(result["mfa_ok"]), int(result["perm_ok"]),
              "GRANTED" if result["granted"] else "DENIED", result["reason"])
        return result

    def create_message(sender_email, recipients, subject, body, sent_at=None):
        db = get_db()
        sender = db.execute("SELECT id FROM users WHERE email=?", (sender_email,)).fetchone()
        key = Fernet.generate_key()
        ciphertext = Fernet(key).encrypt(body.encode())
        wrapped = app.master_fernet().encrypt(key)
        sent_at = sent_at or utcnow()
        cur = db.execute(
            "INSERT INTO messages(sender_id,subject,ciphertext,wrapped_key,sent_at) VALUES (?,?,?,?,?)",
            (sender["id"], subject, ciphertext, wrapped, sent_at))
        mid = cur.lastrowid
        for r in recipients:
            db.execute("INSERT INTO permissions(message_id,recipient_email,allowed,granted_at)"
                       " VALUES (?,?,1,?)", (mid, r, sent_at))
        db.commit()
        return mid

    def owns(message_id, email):
        row = get_db().execute(
            "SELECT u.email FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.id=?",
            (message_id,)).fetchone()
        return bool(row and row["email"] == email)

    def set_permission(message_id, recipient_email, allowed, acting_email):
        """Only the original sender may change permissions (server-side authorization)."""
        if not owns(message_id, acting_email):
            return False
        db = get_db()
        if allowed:
            cur = db.execute("UPDATE permissions SET allowed=1, granted_at=?, revoked_at=NULL"
                             " WHERE message_id=? AND recipient_email=?", (utcnow(), message_id, recipient_email))
        else:
            cur = db.execute("UPDATE permissions SET allowed=0, revoked_at=? WHERE message_id=? AND recipient_email=?",
                             (utcnow(), message_id, recipient_email))
        db.commit()
        if cur.rowcount == 0:
            return False
        audit(acting_email, message_id, 1, 0, 0,
              "PERMISSION_RESTORED" if allowed else "PERMISSION_REVOKED",
              "sender restored access" if allowed else "sender revoked access", target=recipient_email)
        return True

    def add_recipient(message_id, recipient_email, acting_email):
        if not owns(message_id, acting_email):
            return False
        db = get_db()
        db.execute("INSERT OR REPLACE INTO permissions(message_id,recipient_email,allowed,granted_at,revoked_at)"
                   " VALUES (?,?,1,?,NULL)", (message_id, recipient_email, utcnow()))
        db.commit()
        audit(acting_email, message_id, 1, 0, 0, "PERMISSION_GRANTED", "sender granted access",
              target=recipient_email)
        return True

    def add_user(email, password, role, name=""):
        db = get_db()
        db.execute("INSERT INTO users(email,name,password_hash,totp_secret,role) VALUES (?,?,?,?,?)",
                   (email, name or email.split("@")[0], generate_password_hash(password),
                    pyotp.random_base32(), role))
        db.commit()

    def reset_demo():
        """Drop everything and load the demo accounts and sample messages."""
        db = get_db()
        for t in ("audit", "permissions", "messages", "users"):
            db.execute(f"DROP TABLE IF EXISTS {t}")
        init_schema(db)
        for email, pw, role, name in DEMO_ACCOUNTS:
            add_user(email, pw, role, name)
        create_message("nobel@company.com", ["sujal@gmail.com"], "Q3 Financial Report (CONFIDENTIAL)",
                       "Hi Sujal,\n\nHere are the Q3 figures for your review before Friday's board meeting.\n\n"
                       "  - Revenue: $4.2M (+8% QoQ)\n  - Operating margin: 17.5%\n  - Cash on hand: $1.9M\n\n"
                       "Please do not forward this message. Access is limited to the finance leadership team.\n\n"
                       "Nobel", sent_at=utcnow(30))
        create_message("nobel@company.com", ["wrong@yahoo.com"], "Lab results - Patient #8841",
                       "Patient #8841 (fictional demo data)\n\nName: Jordan Doe\nDOB: 01/01/1980\n"
                       "Result: all values within normal range.\n\n"
                       "(This message was addressed to the wrong person by mistake.)\n\nNobel", sent_at=utcnow(5))
        create_message("nobel@company.com", ["sujal@gmail.com"], "Employee Benefits Enrollment 2027",
                       "Hi Sujal,\n\nOpen enrollment closes on December 15. Your personal enrollment code is "
                       "BEN-2027-5531. Please keep it private.\n\nHR Team (sent by Nobel)", sent_at=utcnow(1))

    app.audit_fn, app.evaluate_access, app.reset_demo = audit, evaluate_access, reset_demo
    app.create_message, app.set_permission, app.add_user = create_message, set_permission, add_user
    app.add_recipient = add_recipient

    # ---- web layer: session, CSRF, headers --------------------------------------------------
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    def current_user():
        if "user_cache" in g:
            return g.user_cache
        email, user = session.get("email"), None
        if email and email in session.get("accounts", []):
            user = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        g.user_cache = user
        return user

    @app.context_processor
    def inject():
        me = current_user()
        accounts = []
        if me:
            for e in session.get("accounts", []):
                row = get_db().execute("SELECT email,name,role FROM users WHERE email=?", (e,)).fetchone()
                if row:
                    accounts.append(row)
        return dict(me=me, demo=app.config["DEMO_MODE"], accounts=accounts, csrf_token=csrf_token,
                    demo_accounts=[dict(email=e, password=p, role=r, name=n) for e, p, r, n in DEMO_ACCOUNTS])

    @app.before_request
    def csrf_protect():
        if request.method == "POST" and not app.config["TESTING"]:
            if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
                abort(400, "CSRF check failed")

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"          # decrypted text is never cached
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        return resp

    def login_required(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if not current_user():
                return redirect(url_for("login"))
            return f(*a, **kw)
        return wrapper

    def role_required(role):
        def deco(f):
            @wraps(f)
            def wrapper(*a, **kw):
                if current_user()["role"] != role:
                    abort(403)
                return f(*a, **kw)
            return login_required(wrapper)
        return deco

    def home():
        u = current_user()
        if not u:
            return redirect(url_for("login"))
        return redirect(url_for("sent" if u["role"] == "sender" else "inbox"))

    # ---- auth ---------------------------------------------------------------------------
    @app.route("/")
    def index():
        return home()

    @app.route("/dashboard")
    def dashboard():
        return home()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            now = time.time()
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            if user and user["login_locked_until"] and user["login_locked_until"] > now:
                audit(email, None, 0, 0, 0, "LOGIN_FAILED", "account temporarily locked")
                flash("Too many failed sign-in attempts. Try again in a few minutes.", "error")
            elif user and check_password_hash(user["password_hash"], pw):
                db.execute("UPDATE users SET failed_login=0, login_locked_until=NULL WHERE id=?", (user["id"],))
                db.commit()
                accounts = [a for a in session.get("accounts", []) if a != email] + [email]
                session.clear()
                session.permanent = True
                session["accounts"], session["email"] = accounts, email
                return redirect(url_for("index"))
            else:
                if user:
                    fails = user["failed_login"] + 1
                    locked = now + LOCKOUT_SECONDS if fails >= MAX_LOGIN_FAILURES else None
                    db.execute("UPDATE users SET failed_login=?, login_locked_until=? WHERE id=?",
                               (0 if locked else fails, locked, user["id"]))
                    db.commit()
                audit(email, None, 0, 0, 0, "LOGIN_FAILED", "bad email or password")
                flash("Incorrect email or password.", "error")
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        email = session.get("email")
        accounts = [a for a in session.get("accounts", []) if a != email]
        if accounts and not request.form.get("all"):
            session["accounts"], session["email"] = accounts, accounts[-1]
            flash(f"Signed out of {email}.", "ok")
            return redirect(url_for("index"))
        session.clear()
        return redirect(url_for("login"))

    @app.route("/switch", methods=["POST"])
    @login_required
    def switch_account():
        email = request.form.get("email", "")
        if email not in session.get("accounts", []):
            abort(403)
        session["email"] = email
        return redirect(url_for("index"))

    # ---- sender views ---------------------------------------------------------------------
    def sent_items(u):
        db = get_db()
        msgs = db.execute("SELECT id, subject, sent_at FROM messages WHERE sender_id=? ORDER BY id DESC",
                          (u["id"],)).fetchall()
        perms = db.execute(
            "SELECT p.message_id, p.recipient_email, p.allowed, COALESCE(r.name, p.recipient_email) AS name"
            " FROM permissions p JOIN messages m ON m.id=p.message_id"
            " LEFT JOIN users r ON r.email=p.recipient_email WHERE m.sender_id=? ORDER BY p.recipient_email",
            (u["id"],)).fetchall()
        by = {}
        for p in perms:
            by.setdefault(p["message_id"], []).append(p)
        items = []
        for m in msgs:
            ps = by.get(m["id"], [])
            items.append(dict(id=m["id"], subject=m["subject"], sent_at=m["sent_at"], recipients=ps,
                              total=len(ps), active=sum(1 for p in ps if p["allowed"])))
        return items

    @app.route("/sent")
    @role_required("sender")
    def sent():
        return render_template("sent.html", items=sent_items(current_user()), active=None, section="sent",
                               pane_open=False, msg=None)

    @app.route("/sent/<int:mid>")
    @role_required("sender")
    def sent_detail(mid):
        u, db = current_user(), get_db()
        msg = db.execute("SELECT * FROM messages WHERE id=? AND sender_id=?", (mid, u["id"])).fetchone()
        if not msg:
            abort(404)
        body = Fernet(app.master_fernet().decrypt(msg["wrapped_key"])).decrypt(msg["ciphertext"]).decode()
        recips = db.execute(
            "SELECT p.*, COALESCE(r.name, p.recipient_email) AS name, (r.id IS NOT NULL) AS registered"
            " FROM permissions p LEFT JOIN users r ON r.email=p.recipient_email"
            " WHERE p.message_id=? ORDER BY p.recipient_email", (mid,)).fetchall()
        stats = {r["user_email"]: r for r in db.execute(
            "SELECT user_email, SUM(outcome='GRANTED') AS opens, SUM(outcome='DENIED') AS denied,"
            " MAX(CASE WHEN outcome='GRANTED' THEN ts END) AS last FROM audit WHERE message_id=?"
            " GROUP BY user_email", (mid,))}
        events = db.execute(
            "SELECT * FROM audit WHERE message_id=? AND outcome IN"
            " ('GRANTED','DENIED','PERMISSION_REVOKED','PERMISSION_RESTORED','PERMISSION_GRANTED','MESSAGE_SENT')"
            " ORDER BY id DESC LIMIT 40", (mid,)).fetchall()
        return render_template("sent.html", items=sent_items(u), active=mid, section="sent", pane_open=True,
                               msg=msg, body=body, recips=recips, stats=stats, events=events)

    @app.route("/compose", methods=["GET", "POST"])
    @role_required("sender")
    def compose():
        u = current_user()
        form = dict(recipients="", subject="", body="")
        if request.method == "POST":
            form = {k: request.form.get(k, "") for k in form}
            recips = []
            for r in re.split(r"[,;\s]+", form["recipients"].lower()):
                if r and r not in recips:
                    recips.append(r)
            subject, body = form["subject"].strip()[:200], form["body"]
            bad = [r for r in recips if not EMAIL_RE.match(r)]
            if not recips or not subject or not body.strip():
                flash("Recipient, subject and message are all required.", "error")
            elif bad:
                flash("That doesn't look like an email address: " + ", ".join(bad), "error")
            elif len(recips) > 20 or len(body) > 20000:
                flash("Up to 20 recipients and 20,000 characters per message.", "error")
            else:
                mid = create_message(u["email"], recips, subject, body)
                audit(u["email"], mid, 1, 0, 0, "MESSAGE_SENT", "message encrypted and sent",
                      target=", ".join(recips))
                missing = [r for r in recips if not get_db().execute(
                    "SELECT 1 FROM users WHERE email=?", (r,)).fetchone()]
                flash("Encrypted message sent." + (
                    " Note: " + ", ".join(missing) + " has no SecureMail account yet and cannot open it until they enroll."
                    if missing else ""), "ok")
                return redirect(url_for("sent_detail", mid=mid))
        return render_template("compose.html", items=sent_items(u), active=None, section="compose",
                               pane_open=True, form=form)

    @app.route("/permission/<int:mid>", methods=["POST"])
    @role_required("sender")
    def permission(mid):
        u = current_user()
        target = request.form.get("recipient", "")
        allow = request.form.get("action") == "restore"
        if not set_permission(mid, target, allow, u["email"]):
            abort(403)
        flash(("Access restored for " if allow else "Access revoked for ") + target +
              ("." if allow else ". They will be denied on their next attempt."), "ok")
        return redirect(url_for("sent_detail", mid=mid))

    @app.route("/permission/<int:mid>/add", methods=["POST"])
    @role_required("sender")
    def permission_add(mid):
        u = current_user()
        target = request.form.get("recipient", "").strip().lower()
        if not EMAIL_RE.match(target):
            flash("Enter a valid email address.", "error")
        elif not add_recipient(mid, target, u["email"]):
            abort(403)
        else:
            flash(f"Access granted to {target}.", "ok")
        return redirect(url_for("sent_detail", mid=mid))

    # ---- recipient views ------------------------------------------------------------------
    def inbox_items(u):
        return get_db().execute(
            "SELECT m.id, m.subject, m.sent_at, s.email AS sender, COALESCE(s.name, s.email) AS sender_name"
            " FROM messages m JOIN permissions p ON p.message_id=m.id JOIN users s ON s.id=m.sender_id"
            " WHERE p.recipient_email=? ORDER BY m.id DESC", (u["email"],)).fetchall()

    @app.route("/inbox")
    @role_required("recipient")
    def inbox():
        return render_template("inbox.html", items=inbox_items(current_user()), active=None, section="inbox",
                               pane_open=False, msg=None)

    @app.route("/message/<int:mid>", methods=["GET", "POST"])
    @role_required("recipient")
    def open_message(mid):
        u, db = current_user(), get_db()
        if not db.execute("SELECT 1 FROM permissions WHERE message_id=? AND recipient_email=?",
                          (mid, u["email"])).fetchone():
            abort(404)                                  # not addressed to you: it does not exist for you
        msg = db.execute(
            "SELECT m.id, m.subject, m.sent_at, m.ciphertext, s.email AS sender,"
            " COALESCE(s.name, s.email) AS sender_name FROM messages m JOIN users s ON s.id=m.sender_id"
            " WHERE m.id=?", (mid,)).fetchone()
        res, attempted = None, False
        if request.method == "POST":
            res, attempted = evaluate_access(mid, u["email"], request.form.get("code", "")), True
        return render_template("inbox.html", items=inbox_items(u), active=mid, section="inbox", pane_open=True,
                               msg=msg, res=res, attempted=attempted, now=utcnow(),
                               cipher=msg["ciphertext"][:260].decode())

    # ---- security log / enrollment --------------------------------------------------------
    @app.route("/audit")
    @login_required
    def audit_view():
        u, db = current_user(), get_db()
        if u["role"] == "sender":
            rows = db.execute(
                "SELECT a.*, m.subject FROM audit a LEFT JOIN messages m ON m.id=a.message_id"
                " WHERE a.user_email=? OR a.message_id IN (SELECT id FROM messages WHERE sender_id=?)"
                " ORDER BY a.id DESC LIMIT 300", (u["email"], u["id"])).fetchall()
        else:
            rows = db.execute(
                "SELECT a.*, m.subject FROM audit a LEFT JOIN messages m ON m.id=a.message_id"
                " WHERE a.user_email=? ORDER BY a.id DESC LIMIT 200", (u["email"],)).fetchall()
        return render_template("audit.html", rows=rows, section="audit")

    @app.route("/enroll")
    @role_required("recipient")
    def enroll():
        u = current_user()
        uri = pyotp.TOTP(u["totp_secret"]).provisioning_uri(name=u["email"], issuer_name="SecureMail Prototype")
        buf = io.BytesIO()
        qrcode.make(uri).save(buf, format="PNG")
        qr = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
        return render_template("enroll.html", qr=qr, secret=u["totp_secret"], section="enroll")

    # ---- demo mode ------------------------------------------------------------------------
    def demo_only():
        if not app.config["DEMO_MODE"]:
            abort(404)

    @app.route("/phone/<email>")
    def phone(email):
        demo_only()
        u = get_db().execute("SELECT * FROM users WHERE email=? AND role='recipient'", (email.lower(),)).fetchone()
        if not u:
            abort(404)
        return render_template("phone.html", u=u)

    @app.route("/phone/<email>/code")
    def phone_code(email):
        demo_only()
        u = get_db().execute("SELECT totp_secret FROM users WHERE email=? AND role='recipient'",
                             (email.lower(),)).fetchone()
        if not u:
            abort(404)
        return jsonify(code=pyotp.TOTP(u["totp_secret"]).now(), remaining=30 - int(time.time() % 30))

    def coverage():
        rows = get_db().execute(
            "SELECT mfa_ok, perm_ok, outcome, COUNT(*) AS n FROM audit WHERE outcome IN ('GRANTED','DENIED')"
            " GROUP BY mfa_ok, perm_ok, outcome").fetchall()
        seen = {}
        for r in rows:
            seen.setdefault((r["mfa_ok"], r["perm_ok"]), {})[r["outcome"]] = r["n"]
        table = []
        for mfa, perm in ((1, 1), (1, 0), (0, 1), (0, 0)):
            expected = "GRANTED" if (mfa and perm) else "DENIED"
            got = seen.get((mfa, perm), {})
            wrong = sum(n for o, n in got.items() if o != expected)
            table.append(dict(mfa=mfa, perm=perm, expected=expected, count=sum(got.values()), wrong=wrong))
        return table

    @app.route("/demo")
    def demo():
        demo_only()
        recipients = get_db().execute("SELECT email,name FROM users WHERE role='recipient' ORDER BY id").fetchall()
        return render_template("demo.html", cov=coverage(), recipients=recipients, section="demo")

    @app.route("/demo/reset", methods=["POST"])
    def demo_reset():
        demo_only()
        reset_demo()
        session.clear()
        flash("Demo data reset. Sign in to start again.", "ok")
        return redirect(url_for("login"))

    return app


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT,
  password_hash TEXT NOT NULL, totp_secret TEXT NOT NULL, role TEXT NOT NULL,
  failed_mfa INTEGER DEFAULT 0, locked_until REAL, last_totp_step INTEGER DEFAULT 0,
  failed_login INTEGER DEFAULT 0, login_locked_until REAL);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, sender_id INTEGER NOT NULL, subject TEXT NOT NULL,
  ciphertext BLOB NOT NULL, wrapped_key BLOB NOT NULL, sent_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS permissions(
  message_id INTEGER NOT NULL, recipient_email TEXT NOT NULL, allowed INTEGER NOT NULL,
  granted_at TEXT, revoked_at TEXT, PRIMARY KEY(message_id, recipient_email));
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts TEXT, user_email TEXT, message_id INTEGER,
  password_ok INTEGER, mfa_ok INTEGER, perm_ok INTEGER, outcome TEXT, reason TEXT, target TEXT);
"""

if __name__ == "__main__":
    app = create_app()
    with app.app_context():
        if not app.get_db().execute("SELECT 1 FROM users LIMIT 1").fetchone():
            app.reset_demo()
            print("Empty database: loaded demo accounts and messages.")
    app.run(host="127.0.0.1", port=5000, debug=False)
