"""Next Gen Touchless Authentication - one-file Flask project.

Features: email-confirmation workflow, QR/TOTP setup, encrypted TOTP secrets,
passwordless login, recovery codes, session timeout, login logs, and a demo store.
"""

import base64
import hashlib
import io
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import pyotp
import qrcode
from cryptography.fernet import Fernet
from flask import Flask, flash, g, redirect, render_template_string, request, session, url_for
from markupsafe import Markup


app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("APP_SECRET_KEY", secrets.token_hex(32)),
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=20),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

Path(app.instance_path).mkdir(parents=True, exist_ok=True)
DATABASE_PATH = Path(
    os.environ.get(
        "TOUCHLESS_DATABASE", str(Path(app.instance_path) / "touchless_authentication.db")
    )
)
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
KEY_PATH = Path(app.instance_path) / "totp-encryption.key"

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
MOBILE_RE = re.compile(r"^\+?[1-9]\d{7,14}$")
TOKEN_TTL_SECONDS = 20 * 60

PRODUCTS = {
    1: {"name": "Cyber Watch", "price": 199, "icon": "⌚"},
    2: {"name": "Neural Link", "price": 499, "icon": "◉"},
    3: {"name": "Neon Boots", "price": 150, "icon": "♜"},
    4: {"name": "Quantum GPU", "price": 899, "icon": "▣"},
}


# -------------------------- configuration helpers -------------------------
def get_fernet():
    """Load the persistent local encryption key, or use APP_ENCRYPTION_KEY."""
    supplied_key = os.environ.get("APP_ENCRYPTION_KEY")
    if supplied_key:
        return Fernet(supplied_key.encode("utf-8"))
    if KEY_PATH.exists():
        key = KEY_PATH.read_bytes()
    else:
        key = Fernet.generate_key()
        KEY_PATH.write_bytes(key)
        try:
            os.chmod(KEY_PATH, 0o600)
        except OSError:
            pass
    return Fernet(key)


FERNET = get_fernet()


def encrypt_secret(secret):
    return FERNET.encrypt(secret.encode("utf-8"))


def decrypt_secret(encrypted_secret):
    return FERNET.decrypt(encrypted_secret).decode("utf-8")


def utc_now():
    return datetime.now(timezone.utc)


def display_time(value):
    if not value:
        return "First successful login"
    return value.replace("T", " ").replace("+00:00", " UTC")


def normalize_email(value):
    return value.strip().lower()


def normalize_mobile(value):
    return value.strip().replace(" ", "").replace("-", "")


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def recovery_hash(user_id, code):
    return hashlib.sha256(f"{user_id}:{code}".encode("utf-8")).hexdigest()


# ------------------------------ database layer ----------------------------
def get_db():
    if "db" not in g:
        db = sqlite3.connect(DATABASE_PATH)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        g.db = db
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                mobile TEXT NOT NULL UNIQUE,
                encrypted_totp_secret BLOB NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                confirmation_token_hash TEXT,
                confirmation_expires_at INTEGER,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE TABLE IF NOT EXISTS recovery_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL UNIQUE,
                used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                email TEXT NOT NULL,
                success INTEGER NOT NULL,
                reason TEXT NOT NULL,
                attempted_at TEXT NOT NULL,
                ip_address TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            );
            """
        )
        db.commit()


def log_attempt(db, email, success, reason, user_id=None):
    db.execute(
        """INSERT INTO login_attempts
           (user_id, email, success, reason, attempted_at, ip_address)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (
            user_id,
            email,
            int(success),
            reason,
            utc_now().isoformat(),
            request.remote_addr,
        ),
    )


def create_recovery_codes(db, user_id):
    """Replace existing codes and return eight new display-once recovery codes."""
    db.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
    codes = [secrets.token_hex(4).upper() for _ in range(8)]
    created_at = utc_now().isoformat()
    db.executemany(
        "INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
        [(user_id, recovery_hash(user_id, code), created_at) for code in codes],
    )
    return codes


def provisioning_qr_data_url(email, secret):
    uri = pyotp.TOTP(secret, interval=30, digits=6).provisioning_uri(
        name=email, issuer_name="NextGen Touchless Auth"
    )
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


# --------------------------- email delivery layer --------------------------
def confirmation_link(token):
    return url_for("confirm_email", token=token, _external=True)


def send_email(to_address, subject, body):
    """Send SMTP email only when configuration is supplied; otherwise use demo preview."""
    smtp_host = os.environ.get("SMTP_HOST")
    smtp_from = os.environ.get("SMTP_FROM")
    if not smtp_host or not smtp_from:
        print(f"\n[DEMO EMAIL to {to_address}]\n{subject}\n{body}\n")
        return False

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = smtp_from
    message["To"] = to_address
    message.set_content(body)

    try:
        port = int(os.environ.get("SMTP_PORT", "587"))
        username = os.environ.get("SMTP_USERNAME")
        password = os.environ.get("SMTP_PASSWORD")
        if os.environ.get("SMTP_USE_SSL") == "1":
            with smtplib.SMTP_SSL(smtp_host, port, timeout=15, context=ssl.create_default_context()) as server:
                if username and password:
                    server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(smtp_host, port, timeout=15) as server:
                server.ehlo()
                if os.environ.get("SMTP_USE_TLS", "1") == "1":
                    server.starttls(context=ssl.create_default_context())
                    server.ehlo()
                if username and password:
                    server.login(username, password)
                server.send_message(message)
        return True
    except (OSError, smtplib.SMTPException, ValueError) as error:
        print(f"SMTP delivery failed: {error}")
        return False


def issue_confirmation(db, user):
    token = secrets.token_urlsafe(32)
    db.execute(
        "UPDATE users SET confirmation_token_hash = ?, confirmation_expires_at = ? WHERE id = ?",
        (token_hash(token), int(utc_now().timestamp()) + TOKEN_TTL_SECONDS, user["id"]),
    )
    db.commit()
    link = confirmation_link(token)
    sent = send_email(
        user["email"],
        "Confirm your NextGen Touchless Auth account",
        "Open this confirmation link within 20 minutes to activate your account:\n\n" + link,
    )
    return link, sent


# -------------------------- session and page tools -------------------------
def valid_csrf():
    submitted = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    return bool(expected) and secrets.compare_digest(submitted, expected)


@app.context_processor
def shared_template_values():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {
        "csrf_token": session["csrf_token"],
        "is_logged_in": "user_id" in session,
        "cart_count": len(session.get("cart", [])),
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please authenticate before opening the dashboard.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def page(title, body_template, **context):
    body = render_template_string(body_template, **context)
    return render_template_string(BASE_HTML, title=title, body=Markup(body))


# ------------------------------- user interface ---------------------------
BASE_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }} | NextGen Auth</title>
  <style>
    :root { --aqua:#10f1cf; --aqua-dim:#0ba88f; --blue:#39aefb; --ink:#eefbff; --muted:#92aebc; --panel:#071114; --line:rgba(16,241,207,.38); --danger:#ff6978; }
    * { box-sizing:border-box; } body { margin:0; min-height:100vh; color:var(--ink); font:15px/1.45 Arial,sans-serif; background:#020607; }
    body::before { content:""; position:fixed; inset:0; z-index:-1; opacity:.44; background:radial-gradient(circle at 14% 8%,rgba(16,241,207,.11),transparent 31%),radial-gradient(circle at 88% 87%,rgba(57,174,251,.11),transparent 29%),linear-gradient(115deg,transparent 0 49%,rgba(16,241,207,.025) 50%,transparent 51%); }
    a { color:var(--aqua); } .nav { min-height:62px; padding:0 5vw; display:flex; align-items:center; justify-content:space-between; border-bottom:1px solid var(--line); background:rgba(2,6,7,.86); }
    .brand { color:#fff; font-weight:900; letter-spacing:1.6px; text-decoration:none; } .brand span { color:var(--aqua); }
    .nav-links { display:flex; align-items:center; gap:15px; font-size:13px; } .nav-links a { text-decoration:none; font-weight:700; }
    .layout { width:min(100% - 32px, 1120px); margin:0 auto; padding:42px 0; } .auth-layout { width:min(100% - 32px, 420px); min-height:calc(100vh - 62px); display:grid; place-items:center; padding:28px 0; }
    .card { position:relative; width:100%; padding:30px; border:1px solid var(--line); border-radius:12px; background:linear-gradient(145deg,rgba(8,21,25,.96),rgba(3,10,12,.96)); box-shadow:0 0 0 1px rgba(16,241,207,.07),0 0 26px rgba(16,241,207,.11); animation:enter .45s ease-out both; }
    .card::before { content:""; position:absolute; width:30px; height:30px; top:-1px; left:-1px; border-top:2px solid var(--aqua); border-left:2px solid var(--aqua); border-radius:12px 0 0 0; }
    h1 { margin:0; color:var(--aqua); font-size:20px; letter-spacing:1.2px; text-align:center; text-transform:uppercase; } h2 { margin:0 0 14px; font-size:21px; } p { margin:8px 0; } .lead { color:var(--muted); text-align:center; margin:13px 0 24px; }
    label { display:block; margin:15px 0 6px; color:#b2cbd4; font-size:12px; font-weight:700; } input { width:100%; border:1px solid rgba(141,177,186,.19); border-radius:4px; padding:11px 12px; outline:none; color:#fff; background:#0a1114; font:inherit; } input:focus { border-color:var(--aqua); box-shadow:0 0 0 3px rgba(16,241,207,.1); } .otp { letter-spacing:.34em; text-align:center; font-size:20px; font-weight:bold; }
    button,.button { display:inline-flex; align-items:center; justify-content:center; min-height:40px; border:1px solid var(--aqua); border-radius:3px; padding:10px 14px; color:#001813; background:var(--aqua); box-shadow:0 0 13px rgba(16,241,207,.24); cursor:pointer; text-decoration:none; font-weight:900; letter-spacing:.35px; text-transform:uppercase; font-size:11px; } button:hover,.button:hover { background:#60ffe6; } .button.outline,button.outline { color:var(--aqua); background:transparent; box-shadow:none; } .button.outline:hover,button.outline:hover { color:#001813; background:var(--aqua); } .button.danger { color:#fff; border-color:var(--danger); background:transparent; box-shadow:none; }.button.danger:hover { background:var(--danger); }
    .wide { width:100%; margin-top:21px; } .center { text-align:center; } .links { display:flex; justify-content:center; flex-wrap:wrap; gap:11px 18px; margin-top:19px; font-size:12px; }.links a { text-decoration:none; }
    .flash { margin:0 0 16px; padding:10px 12px; border-left:3px solid var(--aqua); background:rgba(16,241,207,.1); color:#d1fff7; font-size:13px; }.flash.error { border-color:var(--danger); color:#ffdce0; background:rgba(255,105,120,.1); }.flash.warning { border-color:#ffce55; color:#fff2c9; background:rgba(255,206,85,.1); }.flash.success { border-color:var(--aqua); }
    .qr { display:block; width:min(100%,225px); margin:21px auto 16px; padding:9px; border-radius:4px; background:#fff; } .notice { margin:15px 0; padding:10px; border:1px solid rgba(255,206,85,.4); color:#ffe8aa; background:rgba(255,206,85,.07); font-size:12px; }.preview { overflow-wrap:anywhere; }
    .code-list { display:grid; grid-template-columns:repeat(2,1fr); gap:8px; margin:16px 0; }.code { padding:8px; border:1px solid rgba(16,241,207,.35); background:#07191a; font-family:Consolas,monospace; color:#bafff2; text-align:center; }
    .dashboard-head { display:flex; align-items:center; justify-content:space-between; gap:16px; margin:0 0 26px; }.dashboard-head h1 { text-align:left; }.welcome { color:var(--muted); font-size:13px; }.cart { color:var(--aqua); font-size:12px; font-weight:bold; }
    .product-grid { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; }.product { min-height:245px; display:flex; flex-direction:column; align-items:center; padding:22px 16px 16px; border:1px solid rgba(137,167,177,.18); border-radius:8px; background:rgba(8,17,20,.82); text-align:center; }.product.featured { border-color:var(--line); box-shadow:0 0 18px rgba(16,241,207,.11); }.product-icon { width:83px; height:83px; display:grid; place-items:center; margin:0 0 16px; border:1px solid rgba(16,241,207,.45); border-radius:16px; color:var(--aqua); font-size:43px; text-shadow:0 0 12px var(--aqua); }.product h2 { margin:0; font-size:14px; }.price { margin:5px 0 18px; color:#fff; font-size:18px; font-weight:900; }.product form { width:100%; margin-top:auto; }.product button { width:100%; min-height:32px; padding:7px; font-size:10px; }
    .info-grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px; margin:20px 0; }.info { padding:14px; border:1px solid rgba(16,241,207,.22); background:rgba(6,20,21,.65); }.info span { display:block; color:var(--muted); font-size:10px; font-weight:800; letter-spacing:.7px; text-transform:uppercase; }.info strong { display:block; margin-top:5px; font-size:13px; overflow-wrap:anywhere; }
    table { width:100%; border-collapse:collapse; color:#d9e9ef; font-size:12px; } th,td { padding:10px; border-bottom:1px solid rgba(137,167,177,.17); text-align:left; } th { color:var(--aqua); font-size:10px; letter-spacing:.8px; text-transform:uppercase; }.success-text { color:var(--aqua); }.fail-text { color:var(--danger); }.section { margin-top:34px; }.section h2 { color:var(--aqua); text-transform:uppercase; letter-spacing:1px; font-size:15px; }.empty { color:var(--muted); font-size:13px; }
    @keyframes enter { from { opacity:0; transform:translateY(15px); } to { opacity:1; transform:translateY(0); } } @media(max-width:800px){.product-grid{grid-template-columns:repeat(2,1fr)}.info-grid{grid-template-columns:1fr}.dashboard-head{align-items:flex-start;flex-direction:column}} @media(max-width:450px){.card{padding:24px 18px}.product-grid{grid-template-columns:1fr}.nav{padding:0 16px}.nav-links{gap:10px}.layout,.auth-layout{width:min(100% - 24px,1120px)}}
  </style>
</head>
<body>
  <nav class="nav"><a class="brand" href="{{ url_for('home') }}">NEXTGEN <span>AUTH</span></a><div class="nav-links">{% if is_logged_in %}<a href="{{ url_for('dashboard') }}">Dashboard</a><span class="cart">Cart ({{ cart_count }})</span>{% else %}<a href="{{ url_for('register') }}">Register</a><a href="{{ url_for('login') }}">Login</a>{% endif %}</div></nav>
  <main class="{% if is_logged_in %}layout{% else %}auth-layout{% endif %}">
    <section class="card">
      {% with messages = get_flashed_messages(with_categories=true) %}{% for category, message in messages %}<div class="flash {{ category }}">{{ message }}</div>{% endfor %}{% endwith %}
      {{ body|safe }}
    </section>
  </main>
</body>
</html>
"""

HOME_BODY = """
<h1>Next Gen Touchless Authentication</h1>
<p class="lead">Passwordless access with email confirmation, an authenticator QR code, and time-based one-time passwords.</p>
<a class="button wide" href="{{ url_for('register') }}">Create account</a>
<div class="links"><a href="{{ url_for('login') }}">Already verified? Secure login</a><a href="{{ url_for('recover') }}">Recover account</a></div>
"""

REGISTER_BODY = """
<h1>Registration</h1>
<p class="lead">Verify your email before the QR code is created. Each email and mobile number can be used only once.</p>
<form method="post" novalidate>
  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
  <label for="email">Email address</label><input id="email" type="email" name="email" value="{{ email }}" autocomplete="email" required>
  <label for="mobile">Mobile number</label><input id="mobile" type="tel" name="mobile" value="{{ mobile }}" placeholder="+919876543210" autocomplete="tel" required>
  <button class="wide" type="submit">Send confirmation link</button>
</form>
<div class="links"><a href="{{ url_for('login') }}">Already verified? Login</a><a href="{{ url_for('recover') }}">Recover account</a></div>
"""

CONFIRM_SENT_BODY = """
<h1>Confirmation requested</h1>
<p class="lead">A verification link has been sent to <strong>{{ email }}</strong>. It expires in 20 minutes.</p>
{% if preview %}
  <div class="notice">SMTP is not configured, so this local demo shows the confirmation email link below. In a real deployment, the link is sent to the registered email inbox.</div>
  <p class="preview"><a href="{{ link }}">{{ link }}</a></p>
{% else %}
  <p class="center">Open the confirmation link in your email, then return to this app.</p>
{% endif %}
<div class="links"><a href="{{ url_for('login') }}">Go to login</a><a href="{{ url_for('register') }}">Back to registration</a></div>
"""

QR_SETUP_BODY = """
<h1>Identity verified</h1>
<p class="lead">Scan this QR code with Google Authenticator, Microsoft Authenticator, Authy, or another TOTP app.</p>
<img class="qr" src="{{ qr_image }}" alt="Authenticator setup QR code">
<div class="notice">Keep the QR code and recovery codes private. Anyone who obtains them can access your account.</div>
<h2 class="center">Backup recovery codes</h2>
<p class="lead">Save these codes now. Each one can be used only once if you lose your authenticator app.</p>
<div class="code-list">{% for code in recovery_codes %}<div class="code">{{ code }}</div>{% endfor %}</div>
<a class="button wide" href="{{ url_for('login') }}">Continue to secure login</a>
"""

LOGIN_BODY = """
<h1>Secure Login</h1>
<p class="lead">Enter the six-digit code currently displayed in your authenticator app.</p>
<form method="post" novalidate>
  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
  <label for="email">Registered email</label><input id="email" name="email" type="email" value="{{ email }}" autocomplete="email" required>
  <label for="otp">6-digit TOTP</label><input id="otp" class="otp" name="otp" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="000000" autocomplete="one-time-code" required>
  <button class="wide" type="submit">Authenticate</button>
</form>
<div class="links"><a href="{{ url_for('register') }}">Register</a><a href="{{ url_for('recover') }}">Lost authenticator?</a></div>
"""

RECOVER_BODY = """
<h1>Recover account</h1>
<p class="lead">Use one of the backup recovery codes shown when you completed QR setup. This creates a new authenticator QR code.</p>
<form method="post" novalidate>
  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
  <label for="email">Registered email</label><input id="email" name="email" type="email" value="{{ email }}" autocomplete="email" required>
  <label for="code">Recovery code</label><input id="code" class="otp" name="recovery_code" type="text" maxlength="8" placeholder="AB12CD34" autocomplete="off" required>
  <button class="wide" type="submit">Verify and reset QR</button>
</form>
<div class="links"><a href="{{ url_for('login') }}">Back to login</a></div>
"""

DASHBOARD_BODY = """
<div class="dashboard-head"><div><h1>Cyber Store</h1><p class="welcome">Welcome, {{ user['email'] }}</p></div><a class="button outline" href="{{ url_for('recover') }}">Recovery</a></div>
<div class="product-grid">
{% for product_id, product in products.items() %}
  <article class="product {% if product_id == 2 %}featured{% endif %}"><div class="product-icon">{{ product['icon'] }}</div><h2>{{ product['name'] }}</h2><div class="price">${{ product['price'] }}</div><form method="post" action="{{ url_for('add_to_cart', product_id=product_id) }}"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button type="submit">Add to cart</button></form></article>
{% endfor %}
</div>
<section class="section"><h2>Authentication profile</h2><div class="info-grid"><div class="info"><span>Email</span><strong>{{ user['email'] }}</strong></div><div class="info"><span>Mobile</span><strong>{{ user['mobile'] }}</strong></div><div class="info"><span>Last successful login</span><strong>{{ last_login }}</strong></div></div></section>
<section class="section"><h2>Recent authentication activity</h2>{% if attempts %}<table><thead><tr><th>Time</th><th>Result</th><th>Reason</th><th>IP</th></tr></thead><tbody>{% for item in attempts %}<tr><td>{{ format_time(item['attempted_at']) }}</td><td class="{% if item['success'] %}success-text{% else %}fail-text{% endif %}">{{ 'Success' if item['success'] else 'Failed' }}</td><td>{{ item['reason'] }}</td><td>{{ item['ip_address'] or 'Local device' }}</td></tr>{% endfor %}</tbody></table>{% else %}<p class="empty">No attempts recorded.</p>{% endif %}</section>
<section class="section"><form method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token }}"><button class="button danger" type="submit">Secure logout</button></form></section>
"""


# --------------------------------- routes ---------------------------------
@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.template_filter("format_time")
def format_time_filter(value):
    return display_time(value)


@app.route("/")
def home():
    return redirect(url_for("dashboard")) if "user_id" in session else page("Home", HOME_BODY)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return page("Registration", REGISTER_BODY, email="", mobile="")
    if not valid_csrf():
        flash("The form expired. Please submit it again.", "error")
        return redirect(url_for("register"))

    email = normalize_email(request.form.get("email", ""))
    mobile = normalize_mobile(request.form.get("mobile", ""))
    if not EMAIL_RE.fullmatch(email):
        flash("Enter a valid email address.", "error")
        return page("Registration", REGISTER_BODY, email=email, mobile=mobile)
    if not MOBILE_RE.fullmatch(mobile):
        flash("Enter a valid mobile number: 8-15 digits, with an optional leading +.", "error")
        return page("Registration", REGISTER_BODY, email=email, mobile=mobile)

    db = get_db()
    existing_email = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if existing_email:
        if existing_email["verified"]:
            flash("This email is already verified. Please log in.", "warning")
            return redirect(url_for("login"))
        link, sent = issue_confirmation(db, existing_email)
        flash("A new confirmation link has been generated.", "success")
        return page("Confirmation", CONFIRM_SENT_BODY, email=email, link=link, preview=not sent)
    if db.execute("SELECT id FROM users WHERE mobile = ?", (mobile,)).fetchone():
        flash("This mobile number is already linked to another account.", "error")
        return page("Registration", REGISTER_BODY, email=email, mobile=mobile)

    secret = pyotp.random_base32()
    cursor = db.execute(
        """INSERT INTO users (email, mobile, encrypted_totp_secret, created_at)
           VALUES (?, ?, ?, ?)""",
        (email, mobile, encrypt_secret(secret), utc_now().isoformat()),
    )
    db.commit()
    user = db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
    link, sent = issue_confirmation(db, user)
    return page("Confirmation", CONFIRM_SENT_BODY, email=email, link=link, preview=not sent)


@app.route("/confirm/<token>")
def confirm_email(token):
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE confirmation_token_hash = ?", (token_hash(token),)
    ).fetchone()
    if user is None or not user["confirmation_expires_at"] or user["confirmation_expires_at"] < int(utc_now().timestamp()):
        flash("This confirmation link is invalid or has expired. Register again to get a new link.", "error")
        return redirect(url_for("register"))

    db.execute(
        """UPDATE users
           SET verified = 1, confirmation_token_hash = NULL, confirmation_expires_at = NULL
           WHERE id = ?""",
        (user["id"],),
    )
    recovery_codes = create_recovery_codes(db, user["id"])
    db.commit()
    secret = decrypt_secret(user["encrypted_totp_secret"])
    return page(
        "Authenticator setup",
        QR_SETUP_BODY,
        qr_image=provisioning_qr_data_url(user["email"], secret),
        recovery_codes=recovery_codes,
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page("Secure login", LOGIN_BODY, email="")
    if not valid_csrf():
        flash("The form expired. Please try again.", "error")
        return redirect(url_for("login"))

    email = normalize_email(request.form.get("email", ""))
    otp = request.form.get("otp", "").strip().replace(" ", "")
    if not EMAIL_RE.fullmatch(email) or not re.fullmatch(r"\d{6}", otp):
        flash("Enter your email and the current 6-digit authenticator code.", "error")
        return page("Secure login", LOGIN_BODY, email=email)

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None:
        log_attempt(db, email, False, "Unknown email")
        db.commit()
        flash("The email or authenticator code is incorrect.", "error")
        return page("Secure login", LOGIN_BODY, email=email)
    if not user["verified"]:
        log_attempt(db, email, False, "Email not confirmed", user["id"])
        db.commit()
        flash("Confirm your email before logging in. Register again to resend the confirmation link.", "warning")
        return page("Secure login", LOGIN_BODY, email=email)

    try:
        valid = pyotp.TOTP(decrypt_secret(user["encrypted_totp_secret"]), interval=30, digits=6).verify(
            otp, valid_window=1
        )
    except Exception:
        valid = False
    if not valid:
        log_attempt(db, email, False, "Invalid TOTP", user["id"])
        db.commit()
        flash("Invalid or expired OTP. Wait for a new code and try again.", "error")
        return page("Secure login", LOGIN_BODY, email=email)

    prior_login = user["last_login_at"]
    now = utc_now().isoformat()
    db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user["id"]))
    log_attempt(db, email, True, "TOTP verified", user["id"])
    db.commit()
    session.clear()
    session.permanent = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["user_id"] = user["id"]
    session["prior_login"] = prior_login
    flash("Identity verified. Welcome to Cyber Store.", "success")
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = db.execute("SELECT id, email, mobile, last_login_at FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if user is None:
        session.clear()
        flash("Your session is no longer valid. Please log in again.", "error")
        return redirect(url_for("login"))
    attempts = db.execute(
        """SELECT success, reason, attempted_at, ip_address FROM login_attempts
           WHERE user_id = ? ORDER BY id DESC LIMIT 10""",
        (user["id"],),
    ).fetchall()
    return page(
        "Dashboard",
        DASHBOARD_BODY,
        user=user,
        attempts=attempts,
        products=PRODUCTS,
        last_login=display_time(session.get("prior_login")),
    )


@app.route("/cart/add/<int:product_id>", methods=["POST"])
@login_required
def add_to_cart(product_id):
    if not valid_csrf():
        flash("The form expired. Please try again.", "error")
        return redirect(url_for("dashboard"))
    product = PRODUCTS.get(product_id)
    if product is None:
        flash("That product does not exist.", "error")
    else:
        cart = list(session.get("cart", []))
        cart.append(product_id)
        session["cart"] = cart
        flash(f"{product['name']} added to your cart.", "success")
    return redirect(url_for("dashboard"))


@app.route("/recover", methods=["GET", "POST"])
def recover():
    if request.method == "GET":
        return page("Recover account", RECOVER_BODY, email="")
    if not valid_csrf():
        flash("The form expired. Please try again.", "error")
        return redirect(url_for("recover"))

    email = normalize_email(request.form.get("email", ""))
    code = request.form.get("recovery_code", "").strip().upper().replace("-", "").replace(" ", "")
    if not EMAIL_RE.fullmatch(email) or not re.fullmatch(r"[A-F0-9]{8}", code):
        flash("Enter your registered email and an 8-character recovery code.", "error")
        return page("Recover account", RECOVER_BODY, email=email)
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or not user["verified"]:
        flash("The email or recovery code is incorrect.", "error")
        return page("Recover account", RECOVER_BODY, email=email)

    row = db.execute(
        "SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used = 0",
        (user["id"], recovery_hash(user["id"], code)),
    ).fetchone()
    if row is None:
        flash("The email or recovery code is incorrect, expired, or already used.", "error")
        return page("Recover account", RECOVER_BODY, email=email)

    new_secret = pyotp.random_base32()
    db.execute("UPDATE recovery_codes SET used = 1 WHERE id = ?", (row["id"],))
    db.execute(
        "UPDATE users SET encrypted_totp_secret = ? WHERE id = ?",
        (encrypt_secret(new_secret), user["id"]),
    )
    recovery_codes = create_recovery_codes(db, user["id"])
    db.commit()
    flash("Recovery successful. Scan the new QR code; the old authenticator setup no longer works.", "success")
    return page(
        "New authenticator setup",
        QR_SETUP_BODY,
        qr_image=provisioning_qr_data_url(user["email"], new_secret),
        recovery_codes=recovery_codes,
    )


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    if not valid_csrf():
        flash("The form expired. Please try again.", "error")
        return redirect(url_for("dashboard"))
    session.clear()
    flash("You have been securely logged out.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    init_db()
    print("\nNextGen Auth is running. Open http://127.0.0.1:5000 in your browser.\n")
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
