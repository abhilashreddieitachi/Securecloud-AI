"""SecureCloud AI: secure file cloud storage using AI.

AI components (see ai/):
  * Sensitivity classifier  -> picks the encryption policy for every file
  * Threat scanner          -> blocks malware / disguised executables at upload
  * Anomaly detector (UEBA) -> step-up OTP and alerts on unusual behaviour
Run:  python app.py   ->  http://127.0.0.1:5001
"""
import hashlib
import hmac
import io
import json
import mimetypes
import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from ai.anomaly import AnomalyDetector, make_features
from ai.classifier import LEVELS, SensitivityClassifier
from ai.text_extract import extract_text
from ai.threat_scanner import scan
from crypto_engine import EnvelopeCipher, IntegrityError, KeyManager, split_fragments
from mailer import send_email
from storage import MultiCloudStorage

APP_ROOT = os.path.dirname(os.path.abspath(__file__))
PWD_METHOD = "pbkdf2:sha256:600000"
FRAGMENTS = 7

# Sensitivity -> security policy (chosen automatically by the AI classifier)
POLICY = {
    "public":       {"layers": ["AES-256-GCM"], "share_days": 90, "otp": False},
    "internal":     {"layers": ["AES-256-GCM"], "share_days": 30, "otp": False},
    "confidential": {"layers": ["AES-256-GCM", "ChaCha20-Poly1305"], "share_days": 7, "otp": False},
    "restricted":   {"layers": ["AES-256-GCM", "ChaCha20-Poly1305"], "share_days": 1, "otp": True},
}
MAX_FAILED_LOGINS, LOCK_MINUTES = 5, 15


def create_app(test_config=None):
    test_config = test_config or {}
    instance = test_config.get("INSTANCE", os.path.join(APP_ROOT, "instance"))
    app = Flask(__name__, instance_path=instance)
    os.makedirs(instance, exist_ok=True)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or _persistent_secret(instance),
        DATABASE=os.path.join(instance, "securecloud.db"),
        MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_MB", 50)) * 1024 * 1024,
        MASTER_KEY_PASSPHRASE=os.environ.get("MASTER_KEY_PASSPHRASE", "change-this-passphrase"),
        ADMIN_USER=os.environ.get("ADMIN_USER", "admin"),
        ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD", "Admin@12345"),
        ADMIN_EMAIL=os.environ.get("ADMIN_EMAIL", "admin@securecloud.local"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    app.config.update({k: v for k, v in test_config.items() if k != "INSTANCE"})

    app.cipher = EnvelopeCipher(KeyManager(os.path.join(instance, "keys"),
                                           app.config["MASTER_KEY_PASSPHRASE"]))
    app.storage = MultiCloudStorage(os.path.join(instance, "clouds"))
    app.classifier = SensitivityClassifier()
    app.detector = AnomalyDetector()
    app.clock = datetime.now   # replaceable in tests

    db = _connect(app.config["DATABASE"])
    with open(os.path.join(APP_ROOT, "schema.sql"), encoding="utf-8") as fh:
        db.executescript(fh.read())
    if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
        db.execute("INSERT INTO users(role,name,username,email,password_hash) VALUES ('admin',?,?,?,?)",
                   ("Administrator", app.config["ADMIN_USER"], app.config["ADMIN_EMAIL"],
                    generate_password_hash(app.config["ADMIN_PASSWORD"], method=PWD_METHOD)))
    db.commit()
    db.close()

    register_routes(app)
    return app


def _persistent_secret(instance):
    path = os.path.join(instance, "secret_key")
    if not os.path.exists(path):
        with open(path, "w") as fh:
            fh.write(secrets.token_hex(32))
    with open(path) as fh:
        return fh.read().strip()


def _connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def register_routes(app):
    # ------------------------------------------------------------ plumbing
    def db():
        if "db" not in g:
            g.db = _connect(app.config["DATABASE"])
        return g.db

    def now():
        return app.clock()

    def iso(dt):
        return dt.isoformat(timespec="seconds")

    @app.teardown_appcontext
    def _close(_e):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_urlsafe(32)
        return session["_csrf"]

    app.jinja_env.globals.update(csrf_token=csrf_token, LEVELS=LEVELS, POLICY=POLICY)
    app.jinja_env.filters["fromjson"] = json.loads

    @app.before_request
    def _csrf_check():
        if request.method == "POST":
            sent = request.form.get("_csrf", "")
            if not sent or not hmac.compare_digest(sent, session.get("_csrf", "")):
                abort(400, "Invalid or missing CSRF token")

    @app.errorhandler(413)
    def _too_big(_e):
        flash("File is too large.", "error")
        return redirect(url_for("upload"))

    def login_required(role=None):
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                if "uid" not in session or (role and session.get("role") != role):
                    flash("Please log in.", "error")
                    return redirect(url_for("login"))
                return fn(*a, **kw)
            return wrapper
        return deco

    def notify(uid, subject, body):
        row = db().execute("SELECT email FROM users WHERE id=?", (uid,)).fetchone()
        db().execute("INSERT INTO notifications(user_id,subject,body) VALUES (?,?,?)", (uid, subject, body))
        db().commit()
        if row:
            send_email(subject, body, row["email"])

    def alert(uid, severity, title, detail):
        db().execute("INSERT INTO alerts(user_id,severity,title,detail) VALUES (?,?,?,?)",
                     (uid, severity, title, detail))
        db().commit()

    # ------------------------------------------------------------ AI: behaviour
    def behaviour(uid, kind, sensitivity_idx=0, nbytes=0):
        t = now()
        hour_ago, day_ago = iso(t - timedelta(hours=1)), iso(t - timedelta(days=1))
        q = lambda sql, *a: db().execute(sql, a).fetchone()[0]  # noqa: E731
        ip = request.remote_addr or "?"
        seen_ips = {r[0] for r in db().execute(
            "SELECT DISTINCT ip FROM events WHERE user_id=? AND kind='login_ok'", (uid,))}
        feats = make_features(
            hour=t.hour + t.minute / 60, weekend=t.weekday() >= 5,
            actions_last_hour=q("SELECT COUNT(*) FROM events WHERE user_id=? AND created_at>=?", uid, hour_ago),
            downloads_last_hour=q("SELECT COUNT(*) FROM events WHERE user_id=? AND kind='download' "
                                  "AND created_at>=?", uid, hour_ago),
            failed_logins_24h=q("SELECT COUNT(*) FROM events WHERE user_id=? AND kind='login_fail' "
                                "AND created_at>=?", uid, day_ago),
            sensitivity=sensitivity_idx, new_ip=bool(seen_ips) and ip not in seen_ips, nbytes=nbytes)
        return feats, app.detector.assess(feats)

    def log_event(uid, kind, file_id=None, feats=None, assessment=None):
        db().execute("INSERT INTO events(user_id,kind,ip,file_id,features,risk,is_anomaly,created_at) "
                     "VALUES (?,?,?,?,?,?,?,?)",
                     (uid, kind, request.remote_addr, file_id, json.dumps(feats) if feats else None,
                      assessment.risk if assessment else 0,
                      int(assessment.is_anomaly) if assessment else 0, iso(now())))
        db().commit()

    # ------------------------------------------------------------ OTP step-up
    def issue_otp(uid, purpose):
        code = f"{secrets.randbelow(10**6):06d}"
        db().execute("UPDATE otps SET used=1 WHERE user_id=? AND purpose=?", (uid, purpose))
        db().execute("INSERT INTO otps(user_id,purpose,code_hash,expires_at) VALUES (?,?,?,?)",
                     (uid, purpose, hashlib.sha256(code.encode()).hexdigest(),
                      iso(now() + timedelta(minutes=10))))
        db().commit()
        notify(uid, "Your SecureCloud verification code",
               f"Verification code: {code}\nPurpose: {purpose}\nIt expires in 10 minutes.")

    def check_otp(uid, purpose, code):
        row = db().execute("SELECT * FROM otps WHERE user_id=? AND purpose=? AND used=0 "
                           "ORDER BY id DESC LIMIT 1", (uid, purpose)).fetchone()
        if not row or row["expires_at"] < iso(now()) or row["attempts"] >= 5:
            return False
        ok = hmac.compare_digest(hashlib.sha256(code.encode()).hexdigest(), row["code_hash"])
        db().execute("UPDATE otps SET attempts=attempts+1, used=? WHERE id=?", (int(ok), row["id"]))
        db().commit()
        return ok

    # ------------------------------------------------------------ auth
    @app.route("/")
    def index():
        if session.get("uid"):
            return redirect(url_for("admin_home" if session.get("role") == "admin" else "dashboard"))
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            f = request.form
            name, username = f.get("name", "").strip(), f.get("username", "").strip()
            email, pwd = f.get("email", "").strip().lower(), f.get("password", "")
            if not (name and username and email) or len(pwd) < 8:
                flash("Fill every field; the password needs at least 8 characters.", "error")
            else:
                try:
                    db().execute("INSERT INTO users(name,username,email,password_hash) VALUES (?,?,?,?)",
                                 (name, username, email, generate_password_hash(pwd, method=PWD_METHOD)))
                    db().commit()
                    flash("Account created. Please log in.", "ok")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("Username or email already registered.", "error")
        return render_template("register.html")

    def _start_session(user):
        session.clear()
        session.update(uid=user["id"], username=user["username"], role=user["role"])

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = db().execute("SELECT * FROM users WHERE username=?",
                                (request.form.get("username", ""),)).fetchone()
            if user and user["locked_until"] and user["locked_until"] > iso(now()):
                flash("Account temporarily locked after repeated failures. Try again later.", "error")
                return render_template("login.html")
            if user and user["status"] == "locked":
                flash("Account locked by the administrator.", "error")
                return render_template("login.html")
            if not user or not check_password_hash(user["password_hash"], request.form.get("password", "")):
                if user:
                    log_event(user["id"], "login_fail")
                    fails = db().execute(
                        "SELECT COUNT(*) FROM events WHERE user_id=? AND kind='login_fail' AND created_at>=?",
                        (user["id"], iso(now() - timedelta(minutes=LOCK_MINUTES)))).fetchone()[0]
                    if fails >= MAX_FAILED_LOGINS:
                        db().execute("UPDATE users SET locked_until=? WHERE id=?",
                                     (iso(now() + timedelta(minutes=LOCK_MINUTES)), user["id"]))
                        db().commit()
                        alert(user["id"], "high", "Brute-force attempt blocked",
                              f"{fails} failed logins for '{user['username']}' from {request.remote_addr}; "
                              f"account locked for {LOCK_MINUTES} minutes.")
                flash("Invalid username or password.", "error")
                return render_template("login.html")

            feats, a = behaviour(user["id"], "login")
            if a.is_anomaly and user["role"] != "admin":
                log_event(user["id"], "login_stepup", feats=feats, assessment=a)
                alert(user["id"], "medium", "Unusual login: verification required",
                      f"Risk {a.risk}/100 for '{user['username']}': {', '.join(a.reasons) or 'atypical pattern'}.")
                session.clear()
                session["pending_uid"] = user["id"]
                issue_otp(user["id"], "login")
                flash("This login looks unusual. Enter the verification code we sent you.", "warn")
                return redirect(url_for("verify_otp", purpose="login"))
            log_event(user["id"], "login_ok", feats=feats, assessment=a)
            _start_session(user)
            return redirect(url_for("index"))
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/verify/<any(login,download):purpose>", methods=["GET", "POST"])
    def verify_otp(purpose):
        uid = session.get("pending_uid") if purpose == "login" else session.get("uid")
        file_id = request.args.get("file", type=int)
        if not uid:
            return redirect(url_for("login"))
        if request.method == "POST":
            otp_purpose = purpose if purpose == "login" else f"download:{file_id}"
            if check_otp(uid, otp_purpose, request.form.get("code", "").strip()):
                if purpose == "login":
                    user = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    log_event(uid, "login_ok")
                    _start_session(user)
                    flash("Verified. Welcome back.", "ok")
                    return redirect(url_for("index"))
                grants = session.get("otp_files", {})
                grants[str(file_id)] = iso(now() + timedelta(minutes=10))
                session["otp_files"] = grants
                return redirect(url_for("download", fid=file_id))
            log_event(uid, "otp_fail", file_id=file_id)
            flash("Invalid or expired code.", "error")
        return render_template("verify.html", purpose=purpose, file_id=file_id)

    # ------------------------------------------------------------ user area
    @app.route("/dashboard")
    @login_required("user")
    def dashboard():
        rows = db().execute("SELECT * FROM files WHERE owner_id=? ORDER BY id DESC",
                            (session["uid"],)).fetchall()
        counts = {lvl: sum(1 for r in rows if r["sensitivity"] == lvl) for lvl in LEVELS}
        return render_template("dashboard.html", rows=rows, counts=counts)

    @app.route("/upload", methods=["GET", "POST"])
    @login_required("user")
    def upload():
        if request.method == "GET":
            return render_template("upload.html")
        up = request.files.get("file")
        title = request.form.get("title", "").strip() or (up.filename if up else "")
        desc = request.form.get("description", "").strip()
        if not up or not up.filename:
            flash("Choose a file.", "error")
            return render_template("upload.html")
        data = up.read()
        if not data:
            flash("The file is empty.", "error")
            return render_template("upload.html")
        orig = secure_filename(up.filename) or "file.bin"

        # 1) AI threat scan
        threat = scan(data, up.filename)
        if threat.verdict == "malicious":
            log_event(session["uid"], "upload_blocked")
            alert(session["uid"], "high", "Malicious upload blocked",
                  f"'{up.filename}' scored {threat.score}/100: {'; '.join(threat.reasons)}")
            return render_template("upload_result.html", blocked=True, threat=threat, name=up.filename)
        if threat.verdict == "suspicious":
            alert(session["uid"], "low", "Suspicious upload accepted",
                  f"'{up.filename}' scored {threat.score}/100: {'; '.join(threat.reasons)}")

        # 2) AI sensitivity classification -> policy
        text = extract_text(data, orig)
        cls = app.classifier.classify(text, orig, desc)
        policy = POLICY[cls.level]

        # 3) envelope encryption + fragmenting + multi-cloud placement
        ct, wrapped, meta = app.cipher.encrypt(data, policy["layers"])
        frags, hashes = split_fragments(ct, FRAGMENTS)
        mime = up.mimetype or mimetypes.guess_type(orig)[0] or "application/octet-stream"
        try:
            cur = db().execute(
                "INSERT INTO files(owner_id,title,orig_filename,mime,description,size,sha256,sensitivity,"
                "confidence,findings,tags,threat_score,threat_reasons,layers,wrapped_key,crypto_meta,"
                "frag_count,frag_hashes,placement) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (session["uid"], title, orig, mime, desc, len(data), hashlib.sha256(data).hexdigest(),
                 cls.level, cls.confidence, json.dumps(cls.findings),
                 json.dumps(cls.tags if cls.level in ("public", "internal") else []),
                 threat.score, json.dumps(threat.reasons), json.dumps(policy["layers"]), wrapped, meta,
                 FRAGMENTS, json.dumps(hashes), "[]"))
            fid = cur.lastrowid
            layout = app.storage.put(fid, frags)
            db().execute("UPDATE files SET placement=? WHERE id=?", (json.dumps(layout), fid))
            db().commit()
        except sqlite3.IntegrityError:
            db().rollback()
            flash("You already have a file with this title.", "error")
            return render_template("upload.html")
        log_event(session["uid"], "upload", file_id=fid)
        return render_template("upload_result.html", blocked=False, threat=threat, cls=cls,
                               policy=policy, name=title, layout=layout)

    def _authorize(fid):
        """Returns (file_row, via_share) or aborts."""
        f = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
        if not f:
            abort(404)
        if f["owner_id"] == session["uid"]:
            return f, False
        share = db().execute("SELECT * FROM shares WHERE file_id=? AND to_id=?",
                             (fid, session["uid"])).fetchone()
        if not share or share["expires_at"] < iso(now()):
            abort(403)
        return f, True

    @app.route("/files/<int:fid>/download")
    @login_required("user")
    def download(fid):
        f, _shared = _authorize(fid)
        lvl = LEVELS.index(f["sensitivity"])
        grant = session.get("otp_files", {}).get(str(fid))
        verified = grant is not None and grant >= iso(now())
        feats, a = behaviour(session["uid"], "download", lvl, f["size"])

        if not verified and (POLICY[f["sensitivity"]]["otp"] or a.is_anomaly):
            if a.is_anomaly:
                alert(session["uid"], "high" if lvl >= 2 else "medium", "Unusual download: verification required",
                      f"Risk {a.risk}/100 downloading '{f['title']}' ({f['sensitivity']}): "
                      f"{', '.join(a.reasons) or 'atypical pattern'}.")
            log_event(session["uid"], "download_stepup", fid, feats, a)
            issue_otp(session["uid"], f"download:{fid}")
            flash("Restricted file or unusual activity: enter the code we sent you."
                  if not a.is_anomaly else
                  f"Unusual activity detected (risk {a.risk}). Enter the verification code we sent you.", "warn")
            return redirect(url_for("verify_otp", purpose="download", file=fid))

        try:
            ct, repaired = app.storage.get(fid, f["frag_count"], json.loads(f["frag_hashes"]))
            data = app.cipher.decrypt(ct, f["wrapped_key"], f["crypto_meta"])
        except (ValueError, IntegrityError) as exc:
            alert(session["uid"], "high", "Integrity failure", f"File '{f['title']}': {exc}")
            flash("Integrity check failed: every replica of a fragment was damaged.", "error")
            return redirect(url_for("dashboard"))
        if repaired:
            alert(f["owner_id"], "low", "Fragments self-healed",
                  f"{repaired} damaged replica(s) of '{f['title']}' were repaired from healthy copies.")
        if session.get("otp_files", {}).pop(str(fid), None):
            session.modified = True
        log_event(session["uid"], "download", fid, feats, a)
        return send_file(io.BytesIO(data), mimetype=f["mime"], as_attachment=True,
                         download_name=f["orig_filename"])

    @app.route("/files/<int:fid>/share", methods=["POST"])
    @login_required("user")
    def share(fid):
        f = db().execute("SELECT * FROM files WHERE id=? AND owner_id=?", (fid, session["uid"])).fetchone()
        if not f:
            abort(404)
        to = db().execute("SELECT * FROM users WHERE username=? AND role='user'",
                          (request.form.get("username", "").strip(),)).fetchone()
        if not to or to["id"] == session["uid"]:
            flash("No such user to share with.", "error")
            return redirect(url_for("dashboard"))
        max_days = POLICY[f["sensitivity"]]["share_days"]
        days = max(1, min(request.form.get("days", type=int) or max_days, max_days))
        expires = iso(now() + timedelta(days=days))
        db().execute("INSERT INTO shares(file_id,to_id,expires_at) VALUES (?,?,?) "
                     "ON CONFLICT(file_id,to_id) DO UPDATE SET expires_at=excluded.expires_at",
                     (fid, to["id"], expires))
        db().commit()
        log_event(session["uid"], "share", fid)
        notify(to["id"], "A file was shared with you",
               f"{session['username']} shared '{f['title']}' ({f['sensitivity']}) with you until {expires}.")
        msg = f"Shared with {to['username']} for {days} day(s)."
        if days < (request.form.get("days", type=int) or 0):
            msg += f" AI policy limits {f['sensitivity']} files to {max_days} day(s)."
        flash(msg, "ok")
        return redirect(url_for("dashboard"))

    @app.route("/files/<int:fid>/delete", methods=["POST"])
    @login_required("user")
    def delete(fid):
        f = db().execute("SELECT * FROM files WHERE id=? AND owner_id=?", (fid, session["uid"])).fetchone()
        if not f:
            abort(404)
        app.storage.delete(fid, f["frag_count"])
        db().execute("DELETE FROM files WHERE id=?", (fid,))
        db().commit()
        flash(f"Deleted '{f['title']}' and all its cloud fragments.", "ok")
        return redirect(url_for("dashboard"))

    @app.route("/shared")
    @login_required("user")
    def shared():
        rows = db().execute(
            "SELECT f.*, s.expires_at, u.username AS owner FROM shares s JOIN files f ON f.id=s.file_id "
            "JOIN users u ON u.id=f.owner_id WHERE s.to_id=? AND s.expires_at>=? ORDER BY s.id DESC",
            (session["uid"], iso(now()))).fetchall()
        return render_template("shared.html", rows=rows)

    @app.route("/activity")
    @login_required()
    def activity():
        rows = db().execute("SELECT e.*, f.title FROM events e LEFT JOIN files f ON f.id=e.file_id "
                            "WHERE e.user_id=? ORDER BY e.id DESC LIMIT 100", (session["uid"],)).fetchall()
        return render_template("activity.html", rows=rows, title="My activity")

    @app.route("/inbox")
    @login_required()
    def inbox():
        rows = db().execute("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC",
                            (session["uid"],)).fetchall()
        return render_template("inbox.html", rows=rows)

    # ------------------------------------------------------------ admin
    @app.route("/admin")
    @login_required("admin")
    def admin_home():
        q = lambda sql, *a: db().execute(sql, a).fetchone()[0]  # noqa: E731
        day_ago = iso(now() - timedelta(days=1))
        stats = {
            "Users": q("SELECT COUNT(*) FROM users WHERE role='user'"),
            "Files": q("SELECT COUNT(*) FROM files"),
            "Open alerts": q("SELECT COUNT(*) FROM alerts WHERE status='open'"),
            "Blocked uploads": q("SELECT COUNT(*) FROM events WHERE kind='upload_blocked'"),
            "Anomalies (24h)": q("SELECT COUNT(*) FROM events WHERE is_anomaly=1 AND created_at>=?", day_ago),
        }
        by_level = {lvl: q("SELECT COUNT(*) FROM files WHERE sensitivity=?", lvl) for lvl in LEVELS}
        alerts = db().execute("SELECT a.*, u.username FROM alerts a LEFT JOIN users u ON u.id=a.user_id "
                              "ORDER BY a.status='open' DESC, a.id DESC LIMIT 50").fetchall()
        return render_template("admin.html", stats=stats, by_level=by_level, alerts=alerts,
                               nodes=app.storage.health(), trained_on=app.detector.trained_on)

    @app.route("/admin/alerts/<int:aid>/resolve", methods=["POST"])
    @login_required("admin")
    def resolve_alert(aid):
        db().execute("UPDATE alerts SET status='resolved' WHERE id=?", (aid,))
        db().commit()
        return redirect(url_for("admin_home"))

    @app.route("/admin/retrain", methods=["POST"])
    @login_required("admin")
    def retrain():
        rows = [json.loads(r[0]) for r in db().execute(
            "SELECT features FROM events WHERE features IS NOT NULL AND is_anomaly=0")]
        app.detector.fit(rows)
        flash(f"Anomaly model retrained on {app.detector.trained_on} samples "
              f"({len(rows)} real events + synthetic baseline).", "ok")
        return redirect(url_for("admin_home"))

    @app.route("/admin/users")
    @login_required("admin")
    def admin_users():
        rows = db().execute(
            "SELECT u.*, (SELECT COUNT(*) FROM files WHERE owner_id=u.id) AS nfiles, "
            "(SELECT MAX(risk) FROM events WHERE user_id=u.id) AS max_risk "
            "FROM users u WHERE role='user' ORDER BY id DESC").fetchall()
        return render_template("admin_users.html", rows=rows)

    @app.route("/admin/users/<int:uid>/<any(lock,unlock):action>", methods=["POST"])
    @login_required("admin")
    def set_lock(uid, action):
        db().execute("UPDATE users SET status=?, locked_until=NULL WHERE id=? AND role='user'",
                     ("locked" if action == "lock" else "active", uid))
        db().commit()
        flash(f"User {action}ed.", "ok")
        return redirect(url_for("admin_users"))

    @app.route("/admin/files")
    @login_required("admin")
    def admin_files():
        rows = db().execute("SELECT f.*, u.username AS owner FROM files f JOIN users u ON u.id=f.owner_id "
                            "ORDER BY f.id DESC").fetchall()
        return render_template("admin_files.html", rows=rows)

    @app.route("/admin/events")
    @login_required("admin")
    def admin_events():
        rows = db().execute("SELECT e.*, f.title, u.username FROM events e LEFT JOIN files f ON f.id=e.file_id "
                            "LEFT JOIN users u ON u.id=e.user_id ORDER BY e.id DESC LIMIT 200").fetchall()
        return render_template("activity.html", rows=rows, title="All activity", show_user=True)


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", 5001)),
                     debug=os.environ.get("FLASK_DEBUG") == "1")
