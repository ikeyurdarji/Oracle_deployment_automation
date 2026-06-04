#!/usr/bin/env python3
"""
Oracle Deploy Suite — Flask Web App
Run once on Mac, entire team accesses via browser
Requirements: pip install flask oracledb reportlab
"""

from flask import Flask, render_template, request, jsonify, send_file, session, redirect
import json, os, datetime, difflib, threading, uuid, io, platform, re, secrets, time
from functools import wraps

try:
    from werkzeug.security import generate_password_hash, check_password_hash
    def _hash_pw(pw: str) -> str:
        try:
            return generate_password_hash(pw)
        except (AttributeError, ValueError):
            return generate_password_hash(pw, method='pbkdf2:sha256')
    def _check_pw(stored: str, pw: str) -> bool:
        try:
            return check_password_hash(stored, pw)
        except (AttributeError, ValueError):
            return False
    _HASH_OK = True
except ImportError:
    _HASH_OK = False

try:
    from cryptography.fernet import Fernet
    import base64, hashlib
    _FERNET_OK = True
except ImportError:
    _FERNET_OK = False

try:
    import oracledb
    ORACLE_OK = True
    # Try thick mode first (required for many enterprise Oracle RAC/SCAN setups).
    # Falls back to thin mode silently if Instant Client is not installed.
    try:
        oracledb.init_oracle_client()
        _ORACLE_MODE = "thick"
    except Exception:
        _ORACLE_MODE = "thin"   # thin mode — works for most standard connections
except ImportError:
    ORACLE_OK = False
    _ORACLE_MODE = "none"

try:
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas as rl_canvas
    PDF_OK = True
except ImportError:
    PDF_OK = False

app = Flask(__name__)

CONFIG_FILE    = os.path.join(os.path.expanduser("~"), ".oracle_suite_web.json")
UPLOAD_FOLDER  = os.path.join(os.path.expanduser("~"), ".oracle_suite_uploads")
AUDIT_FILE     = os.path.join(os.path.expanduser("~"), ".oracle_suite_audit.jsonl")
LOGS_FOLDER    = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(LOGS_FOLDER, exist_ok=True)

# ── AUDIT LOG ─────────────────────────────────────────────────────────
_audit_lock = threading.Lock()

def write_audit(entry: dict):
    """Append one audit record (JSON Lines) to the persistent audit file."""
    entry.setdefault("ts", datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S"))
    with _audit_lock:
        with open(AUDIT_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")

# ── SECRET KEY — auto-generated on first run, persisted in config ─────
def _get_secret_key():
    """Load secret key from env var, then config file, or generate a new one."""
    if os.environ.get("ORACLE_SUITE_SECRET"):
        return os.environ["ORACLE_SUITE_SECRET"]
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE) as _f:
                _c = json.load(_f)
            if _c.get("secret_key"):
                return _c["secret_key"]
    except Exception:
        pass
    key = secrets.token_hex(32)
    try:
        _c = {}
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE) as _f:
                _c = json.load(_f)
        _c["secret_key"] = key
        with open(CONFIG_FILE, "w") as _f:
            json.dump(_c, _f, indent=2)
    except Exception:
        pass
    return key

app.secret_key  = _get_secret_key()

# ── DB PASSWORD ENCRYPTION (Fernet, keyed from secret_key) ────────────
_ENC_PREFIX = "enc:"   # marks an encrypted password value in JSON

def _fernet() -> "Fernet | None":
    """Return a Fernet instance derived from the app secret key, or None."""
    if not _FERNET_OK:
        return None
    raw_key = hashlib.sha256(app.secret_key.encode()).digest()   # 32 bytes
    b64_key = base64.urlsafe_b64encode(raw_key)
    return Fernet(b64_key)

def encrypt_db_pass(plaintext: str) -> str:
    """Encrypt a DB password for storage.  Returns enc:<token> or plaintext if unavailable."""
    f = _fernet()
    if not f or not plaintext:
        return plaintext
    return _ENC_PREFIX + f.encrypt(plaintext.encode()).decode()

def decrypt_db_pass(stored: str) -> str:
    """Decrypt a stored DB password.  Handles both encrypted and legacy plaintext."""
    if not stored or not stored.startswith(_ENC_PREFIX):
        return stored          # legacy plaintext — return as-is
    f = _fernet()
    if not f:
        return stored          # can't decrypt without library
    try:
        return f.decrypt(stored[len(_ENC_PREFIX):].encode()).decode()
    except Exception:
        return stored          # corrupted token — fall back

VALID_EXT = {
    ".pck": ("PACKAGE",   "Package"),
    ".prc": ("PROCEDURE", "Procedure"),
    ".fnc": ("FUNCTION",  "Function"),
    ".trg": ("TRIGGER",   "Trigger"),
    ".vw":  ("VIEW",      "View"),
    ".tps": ("TYPE",      "Type Spec"),
    ".tpb": ("TYPE BODY", "Type Body"),
    ".sql": ("UNKNOWN",   "SQL Script"),
}

# ── IN-MEMORY SESSION STORE ──────────────────────────────────────────
sessions       = {}            # session_id -> {files, deploy_log, compare_result}
_sessions_lock = threading.Lock()
_SESSION_TTL   = 7200          # 2 hours idle TTL (seconds)

def _session_cleanup_worker():
    """Background thread: evict sessions idle for more than _SESSION_TTL seconds."""
    while True:
        time.sleep(1800)
        cutoff = time.time() - _SESSION_TTL
        with _sessions_lock:
            stale = [k for k, v in sessions.items()
                     if v.get("_last_access", 0) < cutoff]
            for k in stale:
                sessions.pop(k, None)

threading.Thread(target=_session_cleanup_worker, daemon=True).start()

# ── LOGIN RATE LIMITER ────────────────────────────────────────────────
_login_attempts: dict = {}   # ip -> [timestamp, ...]
_MAX_ATTEMPTS   = 10
_LOCKOUT_SEC    = 300        # 5-minute lockout

def _check_rate_limit(ip: str) -> bool:
    """Return True if login is allowed, False if locked out."""
    now    = time.time()
    window = now - _LOCKOUT_SEC
    hits   = [t for t in _login_attempts.get(ip, []) if t > window]
    _login_attempts[ip] = hits
    return len(hits) < _MAX_ATTEMPTS

def _record_failed_login(ip: str):
    _login_attempts.setdefault(ip, []).append(time.time())

# ── CONFIG LOCK ───────────────────────────────────────────────────────
_config_lock = threading.Lock()

def _migrate_encrypt_passwords():
    """One-time migration: encrypt any plaintext DB passwords already in config."""
    if not _FERNET_OK:
        return
    try:
        if not os.path.exists(CONFIG_FILE):
            return
        with open(CONFIG_FILE) as f:
            cfg = json.load(f)
        changed = False
        for p in cfg.get("profiles", []):
            pw = p.get("pass", "")
            if pw and not pw.startswith(_ENC_PREFIX):
                p["pass"] = encrypt_db_pass(pw)
                changed = True
        if changed:
            with open(CONFIG_FILE, "w") as f:
                json.dump(cfg, f, indent=2)
            os.chmod(CONFIG_FILE, 0o600)
    except Exception:
        pass   # never crash startup

_migrate_encrypt_passwords()

# ── AUTH ─────────────────────────────────────────────────────────────
@app.before_request
def require_login():
    if request.endpoint in ('login_page', 'logout', 'static', None):
        return None
    if not session.get('logged_in'):
        if request.path.startswith('/api/'):
            return jsonify({'ok': False, 'error': 'Session expired. Please log in.', 'auth': False}), 401
        return redirect('/login')

@app.route('/login', methods=['GET', 'POST'])
def login_page():
    if session.get('logged_in'):
        return redirect('/')
    error = None
    if request.method == 'POST':
        ip       = request.remote_addr or "unknown"
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not _check_rate_limit(ip):
            error = 'Too many login attempts. Please wait 5 minutes.'
        else:
            cfg   = load_cfg()
            users = cfg.get('users', [{'username': 'admin', 'password': 'admin123', 'role': 'admin'}])
            user  = next((u for u in users if u['username'] == username), None)

            if not user:
                _record_failed_login(ip)
                write_audit({"action":"login_failed","username":username,"ip":ip,"result":"user_not_found"})
                error = 'Invalid username or password'
            else:
                stored_pw = user.get('password', '')
                valid = False
                if _HASH_OK and stored_pw.startswith(('pbkdf2:', 'scrypt:')):
                    valid = _check_pw(stored_pw, password)
                else:
                    valid = (stored_pw == password)
                if valid:
                    session.clear()
                    session['logged_in'] = True
                    session['username']  = username
                    session['role']      = user.get('role', 'user')
                    write_audit({"action":"login","username":username,"ip":ip,"result":"success","method":"password"})
                    return redirect('/')
                _record_failed_login(ip)
                write_audit({"action":"login_failed","username":username,"ip":ip,"result":"invalid_password"})
                error = 'Invalid username or password'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    write_audit({"action": "logout",
                 "username": session.get("username", "unknown"),
                 "ip": request.remote_addr or "unknown",
                 "result": "success"})
    session.clear()
    return redirect('/login')

def is_admin():
    # If role is explicitly set in session, use it
    if 'role' in session:
        return session['role'] == 'admin'
    # Fallback: treat the only/first user as admin if no role stored (legacy session)
    cfg   = load_cfg()
    users = cfg.get('users', [{'username': 'admin', 'password': 'admin123', 'role': 'admin'}])
    uname = session.get('username', '')
    user  = next((u for u in users if u['username'] == uname), None)
    if user:
        return user.get('role', 'user') == 'admin'
    return False

def admin_required():
    """Return a 403 JSON error if the current user is not an admin."""
    if not is_admin():
        return jsonify({"ok": False, "error": "Admin access required"}), 403
    return None

@app.route('/api/me', methods=['GET'])
def me():
    return jsonify({
        "username": session.get('username', ''),
        "role":     session.get('role', 'user')
    })

def get_session():
    sid = session.get("sid")
    with _sessions_lock:
        if not sid or sid not in sessions:
            sid = str(uuid.uuid4())
            session["sid"] = sid
            sessions[sid] = {"files": [], "deploy_log": [], "compare_result": None,
                             "_last_access": time.time()}
        else:
            sessions[sid]["_last_access"] = time.time()
    return sessions[sid]

# ── CONFIG ───────────────────────────────────────────────────────────
def load_cfg():
    with _config_lock:
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE) as f:
                    return json.load(f)
            except Exception:
                pass
    return {"profiles": [], "history": []}

def save_cfg(cfg):
    with _config_lock:
        with open(CONFIG_FILE, "w") as f:
            json.dump(cfg, f, indent=2)
        # Restrict to owner-only read/write — prevents other OS users seeing passwords
        os.chmod(CONFIG_FILE, 0o600)

# ── ROUTES ───────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html",
                           oracle_ok=ORACLE_OK,
                           pdf_ok=PDF_OK,
                           username=session.get('username', 'admin'))

@app.route("/api/profiles", methods=["GET"])
def get_profiles():
    cfg = load_cfg()
    # Don't send passwords to frontend
    safe = [{**p, "pass":"••••••"} for p in cfg["profiles"]]
    return jsonify(safe)

@app.route("/api/profiles", methods=["POST"])
def save_profile():
    cfg = load_cfg()
    data = request.json
    data["id"] = data.get("id") or str(datetime.datetime.now().timestamp())
    existing = next((i for i,p in enumerate(cfg["profiles"]) if p.get("id")==data["id"]), None)
    if existing is not None:
        # Keep existing stored password if frontend returned the masked placeholder
        if data.get("pass","").startswith("•"):
            data["pass"] = cfg["profiles"][existing].get("pass","")
        else:
            # New plaintext password entered — encrypt before storing
            data["pass"] = encrypt_db_pass(data["pass"])
        cfg["profiles"][existing] = data
    else:
        # New profile — encrypt the password
        data["pass"] = encrypt_db_pass(data.get("pass",""))
        cfg["profiles"].append(data)
    save_cfg(cfg)
    write_audit({"action": "profile_saved",
                 "username": session.get("username", "unknown"),
                 "ip": request.remote_addr or "unknown",
                 "profile": data.get("name", ""),
                 "env": data.get("env", "").upper(),
                 "result": "success"})
    return jsonify({"ok":True})

@app.route("/api/profiles/<pid>", methods=["DELETE"])
def delete_profile(pid):
    err = admin_required()
    if err: return err
    cfg = load_cfg()
    deleted = next((p.get("name", pid) for p in cfg["profiles"] if p.get("id")==pid), pid)
    cfg["profiles"] = [p for p in cfg["profiles"] if p.get("id")!=pid]
    save_cfg(cfg)
    write_audit({"action": "profile_deleted",
                 "username": session.get("username", "unknown"),
                 "ip": request.remote_addr or "unknown",
                 "profile": deleted,
                 "result": "success"})
    return jsonify({"ok":True})

@app.route("/api/profiles/<pid>/test", methods=["GET","POST"])
def test_connection(pid):
    if not ORACLE_OK:
        return jsonify({"ok":False,"error":"oracledb not installed on server"})
    cfg = load_cfg()
    p = next((x for x in cfg["profiles"] if x.get("id")==pid), None)
    if not p: return jsonify({"ok":False,"error":"Profile not found"})
    try:
        dsn = f"{p['host']}:{p['port']}/{p['svc']}"
        con = oracledb.connect(user=p["user"], password=decrypt_db_pass(p["pass"]), dsn=dsn)
        ver = con.version
        con.close()
        return jsonify({"ok":True,"version":ver})
    except Exception as e:
        return jsonify({"ok":False,"error":str(e)})

@app.route("/api/upload", methods=["POST"])
def upload_files():
    sess = get_session()
    existing_names = {f["name"] for f in sess["files"]}   # prevent duplicates
    uploaded = []
    for f in request.files.getlist("files"):
        ext = os.path.splitext(f.filename)[1].lower()
        if ext not in VALID_EXT: continue
        if f.filename in existing_names: continue         # skip already-queued file
        obj_type, type_label = VALID_EXT[ext]
        obj_name = os.path.splitext(f.filename)[0].upper()
        content = f.read()
        file_id = str(uuid.uuid4())
        file_path = os.path.join(UPLOAD_FOLDER, file_id+ext)
        with open(file_path,"wb") as fh: fh.write(content)
        size = len(content)
        sess["files"].append({
            "id":file_id, "name":f.filename, "ext":ext,
            "obj_type":obj_type, "type_label":type_label,
            "obj_name":obj_name, "path":file_path,
            "size":f"{size}B" if size<1024 else f"{size//1024}KB",
            "status":"pending", "backed":False, "deployed":False, "sel":True
        })
        existing_names.add(f.filename)
        uploaded.append(f.filename)
    new_files = [{k:v for k,v in f.items() if k!="path"}
                 for f in sess["files"] if f["name"] in set(uploaded)]
    return jsonify({"ok":True,"added":len(uploaded),"total":len(sess["files"]),
                    "files":new_files})

@app.route("/api/files", methods=["GET"])
def get_files():
    sess = get_session()
    safe = [{k:v for k,v in f.items() if k!="path"} for f in sess["files"]]
    return jsonify(safe)

@app.route("/api/files/clear", methods=["POST"])
def clear_files():
    sess = get_session()
    sess["files"] = []
    sess["deploy_log"] = []
    return jsonify({"ok":True})

@app.route("/api/deploy", methods=["POST"])
@app.route("/api/deploy/run", methods=["POST"])   # alias used by frontend
def deploy():
    if not ORACLE_OK:
        return jsonify({"ok":False,"error":"oracledb not installed. Run: pip install oracledb"})
    data = request.json
    profile_id = data.get("profile_id")
    cfg = load_cfg()
    p = next((x for x in cfg["profiles"] if x.get("id")==profile_id), None)
    if not p: return jsonify({"ok":False,"error":"Profile not found"})
    sess = get_session()
    file_ids = set(data.get("file_ids") or [])
    if file_ids:
        pending = [f for f in sess["files"] if f["id"] in file_ids and f["status"]=="pending"]
    else:
        pending = [f for f in sess["files"] if f.get("sel") and f["status"]=="pending"]
    if not pending: return jsonify({"ok":False,"error":"No pending files selected"})

    sess["job_log"] = []
    sess["job_done"] = False

    # Capture request-context values before entering background thread
    _audit_user = session.get("username", "unknown")
    _audit_ip   = request.remote_addr or "unknown"

    def run():
        _log_ts   = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        _log_path = os.path.join(LOGS_FOLDER, f"db_{_log_ts}.log")
        _log_fh   = open(_log_path, "w", encoding="utf-8", buffering=1)

        def jlog(msg, level=""):
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            sess["job_log"].append({"ts": ts, "msg": msg, "level": level})
            _log_fh.write(f"[{ts}] {msg}\n")

        dsn    = f"{p['host']}:{p['port']}/{p['svc']}"
        schema = (p.get("schema") or p["user"]).upper()
        jlog(f"Connecting → {p['user']}@{p['host']}/{p['svc']}", "info")
        try:
            con = oracledb.connect(user=p["user"], password=decrypt_db_pass(p["pass"]), dsn=dsn)
            jlog(f"Connected  Oracle {con.version}", "ok")
        except Exception as e:
            jlog(f"Connection failed: {e}", "err")
            sess["job_done"] = True
            return

        for i, f in enumerate(pending):
            jlog(f"── [{i+1}/{len(pending)}] {f['obj_name']}  ({f['type_label']})", "info")
            cur = con.cursor()

            # ── DEPLOY ────────────────────────────────────────────────
            f["status"] = "deploying"
            _audit = {                         # build audit entry for this file
                "action":   "deploy",
                "username": _audit_user,
                "ip":       _audit_ip,
                "profile":  p["name"],
                "env":      p.get("env","dev").upper(),
                "file":     f["name"],
                "object":   f["obj_name"],
                "type":     f["type_label"],
                "backup":   None,
                "backup_rows": None,
                "statements":  0,
                "result":   "error",
                "error":    None,
            }
            try:
                # utf-8-sig strips UTF-8 BOM (\xef\xbb\xbf) automatically
                with open(f["path"], "r", encoding="utf-8-sig", errors="ignore") as fh:
                    sql = fh.read()

                # Normalise line endings (Windows CRLF → LF) before splitting
                sql = sql.replace('\r\n', '\n').replace('\r', '\n')
                # Strip BOM character if still present (e.g. file saved as UTF-16 BOM)
                sql = sql.lstrip('\ufeff')

                # Split on bare "/" lines (SQL*Plus / PL/SQL Developer delimiter)
                stmts = [s.strip() for s in re.split(r'\n[ \t]*/[ \t]*(?:\n|$)', sql) if s.strip()]
                if not stmts:
                    stmts = [sql.strip()]

                # Fallback: plain .sql scripts that use ";" as delimiter (no "/" lines)
                if len(stmts) == 1 and f["obj_type"] == "UNKNOWN":
                    semi_stmts = [s.strip() for s in re.split(r';[ \t]*\n', stmts[0] + '\n') if s.strip()]
                    if len(semi_stmts) > 1:
                        stmts = semi_stmts

                def _strip_sql_comments(text):
                    """Remove -- line comments from SQL text."""
                    return re.sub(r'--[^\n]*', '', text).strip()

                def _stmt_kind(s):
                    # Strip comments before classifying so "-- comment\nDELETE" is DML
                    c = _strip_sql_comments(s)
                    if re.search(r'\b(INSERT|UPDATE|DELETE|MERGE)\b', c, re.IGNORECASE):   return 'DML'
                    if re.search(r'\b(SELECT|WITH)\b',                c, re.IGNORECASE):   return 'QUERY'
                    if re.search(r'\b(COMMIT|ROLLBACK|SAVEPOINT)\b',  c, re.IGNORECASE):   return 'TCL'
                    return 'DDL'

                # ── TABLE BACKUP (CTAS) before any statement runs ─────
                def _affected_tables(stmts):
                    """Return unique table names touched by DML in these statements.
                    Strips -- comments first so patterns like:
                        -- comment\nDELETE FROM TABLE_NAME
                    are correctly detected."""
                    seen, tables = set(), []
                    for s in stmts:
                        c = _strip_sql_comments(s)   # remove -- comments
                        # re.search (not re.match) finds DML anywhere in the statement
                        m = re.search(
                            r'\b(?:ALTER|TRUNCATE)\s+TABLE\s+(\w+)'
                            r'|\bUPDATE\s+(\w+)'
                            r'|\b(?:DELETE\s+FROM|INSERT\s+INTO|MERGE\s+INTO)\s+(\w+)',
                            c, re.IGNORECASE)
                        if m:
                            tbl = next(g for g in m.groups() if g)
                            tbl = tbl.upper()
                            if tbl not in seen:
                                seen.add(tbl)
                                tables.append(tbl)
                    return tables

                bkp_schema  = (p.get("backup_schema") or "BACKUP").upper()
                date_sfx    = datetime.datetime.now().strftime("%d%m%Y")

                # Table backup only makes sense for plain SQL scripts (.sql / UNKNOWN).
                # PL/SQL object files (package, procedure, function, trigger, view) may
                # contain DML/DDL inside their bodies — we must not mistake those for
                # tables that need a CTAS backup.
                affected = _affected_tables(stmts) if f["obj_type"] == "UNKNOWN" else []

                if affected:
                    jlog(f"  Backing up {len(affected)} table(s) → {bkp_schema}.*_{date_sfx}", "info")
                    for tbl in affected:
                        bkp_tbl = f"{bkp_schema}.{tbl}_{date_sfx}"
                        jlog(f"  Backup: CREATE TABLE {bkp_tbl} AS SELECT * FROM {tbl}")
                        try:
                            cur.execute(f"CREATE TABLE {bkp_tbl} AS SELECT * FROM {tbl}")
                            cur.execute(f"SELECT COUNT(*) FROM {bkp_tbl}")
                            cnt = cur.fetchone()[0]
                            jlog(f"    ✓ {cnt:,} row(s) backed up to {bkp_tbl}", "ok")
                            f["backed"] = True
                            _audit["backup"]      = bkp_tbl
                            _audit["backup_rows"] = cnt
                        except Exception as bkp_err:
                            err_str = str(bkp_err)
                            # ORA-00955: name is already used by an existing object
                            if "ORA-00955" in err_str or "already used" in err_str.lower():
                                jlog(f"    ⚠ Backup table {bkp_tbl} already exists — skipping backup, continuing deployment", "warn")
                                _audit["backup"] = f"{bkp_tbl} (already existed)"
                            else:
                                jlog(f"    ✗ Backup failed: {bkp_err}", "err")
                                raise   # stop deployment for unexpected errors

                jlog(f"  Executing {len(stmts)} statement(s)…")
                stmt_ok  = 0
                stmt_err = 0
                # For plain SQL scripts (UNKNOWN), continue past individual statement
                # errors so all statements run and a full error report is produced.
                # For PL/SQL objects, a single compilation error should stop the file.
                is_sql_script = (f["obj_type"] == "UNKNOWN")

                for si, stmt in enumerate(stmts, 1):
                    cleaned = stmt.strip()
                    # Strip trailing ";" only for pure SQL DDL (VIEW, TABLE, etc.)
                    # PL/SQL blocks (PACKAGE, PROCEDURE, FUNCTION, TRIGGER, TYPE,
                    # anonymous BEGIN/DECLARE) keep their semicolons — oracledb handles them.
                    is_plsql = bool(re.search(
                        r'\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:NON)?EDITIONABLE\s+)?'
                        r'(?:PACKAGE|PROCEDURE|FUNCTION|TRIGGER|TYPE)\b',
                        cleaned, re.IGNORECASE
                    )) or bool(re.match(r'\s*(?:DECLARE|BEGIN)\b', cleaned, re.IGNORECASE))
                    if not is_plsql:
                        cleaned = cleaned.rstrip(';').rstrip()
                    # Strip any leading invisible/non-printable characters (BOM remnants, etc.)
                    cleaned = cleaned.lstrip('\ufeff\x00\r\n\t ')
                    # Strip accidental leading numbering e.g. "1.ALTER TABLE" → "ALTER TABLE"
                    cleaned = re.sub(r'^\d+\.\s*', '', cleaned)
                    if not cleaned:
                        continue

                    kind    = _stmt_kind(cleaned)
                    preview = ' '.join(cleaned.split())
                    preview = preview[:80] + ('…' if len(preview) > 80 else '')
                    jlog(f"  [{si}/{len(stmts)}] {kind} → {preview}")

                    try:
                        cur.execute(cleaned)
                        _audit["statements"] += 1
                        if kind == 'DML':
                            rows = cur.rowcount
                            con.commit()
                            jlog(f"    ✓ Committed — {rows} row(s) affected", "ok")
                        elif kind == 'DDL':
                            jlog(f"    ✓ Done  (DDL auto-committed by Oracle)", "ok")
                        else:
                            jlog(f"    ✓ Done", "ok")
                        stmt_ok += 1
                    except Exception as stmt_err_ex:
                        jlog(f"    ✗ Error: {stmt_err_ex}", "err")
                        stmt_err += 1
                        if not is_sql_script:
                            raise   # PL/SQL files: abort on first error

                # For SQL scripts: summarise per-statement results and decide status
                if is_sql_script and stmt_err > 0:
                    jlog(f"  {stmt_ok} statement(s) succeeded, {stmt_err} failed.", "warn")
                    if stmt_ok == 0:
                        raise RuntimeError(
                            f"All {stmt_err} statement(s) failed — check errors above.")

                con.commit()   # final commit — catches any stray uncommitted DML

                # ── STATUS CHECK ──────────────────────────────────────
                # Plain SQL scripts have no DB object to verify — mark done directly
                if f["obj_type"] == "UNKNOWN":
                    f["deployed"] = True
                    f["status"]   = "done"
                    jlog("  ✓ Script executed successfully.", "ok")
                else:
                    types_to_check = (["PACKAGE","PACKAGE BODY"]
                                      if f["obj_type"] == "PACKAGE" else [f["obj_type"]])
                    all_valid = True
                    for ot in types_to_check:
                        cur.execute("SELECT STATUS FROM USER_OBJECTS "
                                    "WHERE OBJECT_NAME=:n AND OBJECT_TYPE=:t",
                                    n=f["obj_name"], t=ot)
                        row = cur.fetchone()
                        status = row[0] if row else "NOT FOUND"
                        icon = "✓" if status == "VALID" else "✗"
                        lvl  = "ok" if status == "VALID" else "err"
                        jlog(f"  {icon} {ot}: {status}", lvl)
                        if status != "VALID":
                            all_valid = False

                    # ── COMPILATION ERRORS (like PL/SQL Developer) ────
                    if not all_valid:
                        cur.execute("""SELECT LINE, POSITION, TYPE, TEXT
                                       FROM USER_ERRORS
                                       WHERE NAME=:n
                                       ORDER BY SEQUENCE""",
                                    n=f["obj_name"])
                        errs = cur.fetchall()
                        if errs:
                            jlog(f"  Compilation errors ({len(errs)}):", "err")
                            for ln, pos, etype, txt in errs:
                                jlog(f"    Line {ln}, Col {pos}  {etype}: {txt.strip()}", "err")
                        f["status"] = "error"
                    else:
                        f["deployed"] = True
                        f["status"]   = "done"

                _audit["result"] = "success"

            except Exception as e:
                f["status"] = "error"
                jlog(f"  ✗ Error: {e}", "err")
                _audit["result"] = "error"
                _audit["error"]  = str(e)

            write_audit(_audit)

            cfg["history"].insert(0, {
                "ts":      datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                "profile": p["name"],
                "env":     p.get("env","dev").upper(),
                "file":    f["name"],
                "type":    f["type_label"],
                "backup":  "saved" if f.get("backed") else "skipped",
                "deploy":  "VALID" if f.get("deployed") else "ERROR",
                "status":  f["status"],
            })

        con.close()
        cfg["history"] = cfg["history"][:500]
        save_cfg(cfg)
        errs = sum(1 for f in pending if f["status"] == "error")
        jlog("─" * 44)
        if errs == 0:
            jlog(f"All {len(pending)} object(s) deployed successfully.", "ok")
        else:
            jlog(f"{len(pending)-errs} succeeded, {errs} failed.", "warn")
        _log_fh.close()
        sess["job_done"] = True

    threading.Thread(target=run, daemon=True).start()
    return jsonify({"ok": True})

@app.route("/api/deploy/poll", methods=["GET"])
@app.route("/api/deploy/logs/<job_id>", methods=["GET"])   # alias used by frontend
def poll_deploy(job_id=None):
    sess = get_session()
    log  = sess.get("job_log", [])
    done = sess.get("job_done", False)
    # Frontend expects a flat list with optional {"done":true} sentinel at end
    entries = list(log)
    if done:
        entries.append({"done": True})
    return jsonify(entries)

@app.route("/api/deploy/upload", methods=["POST"])   # alias used by frontend
def deploy_upload():
    return upload_files()

# ── BACKUP DOWNLOAD ───────────────────────────────────────────────────
@app.route("/api/deploy/backup-download", methods=["POST"])
def backup_download():
    """Fetch current DDL from DB and return as a downloadable file."""
    if not ORACLE_OK:
        return jsonify({"ok":False,"error":"oracledb not installed"})
    data       = request.json
    profile_id = data.get("profile_id")
    obj_name   = data.get("obj_name","").upper()
    obj_type   = data.get("obj_type","PACKAGE")
    filename   = data.get("filename", obj_name.lower()+".sql")

    cfg  = load_cfg()
    prof = next((x for x in cfg["profiles"] if x.get("id")==profile_id), None)
    if not prof: return jsonify({"ok":False,"error":"Profile not found"})

    try:
        dsn    = f"{prof['host']}:{prof['port']}/{prof['svc']}"
        schema = (prof.get("schema") or prof["user"]).upper()
        con    = oracledb.connect(user=prof["user"], password=decrypt_db_pass(prof["pass"]), dsn=dsn)
        cur    = con.cursor()
        parts  = []

        # For .sql files the frontend sends obj_type="UNKNOWN" — resolve the real
        # Oracle object type from USER_OBJECTS so DBMS_METADATA works correctly.
        if obj_type == "UNKNOWN":
            cur.execute("""SELECT object_type FROM user_objects
                           WHERE object_name = :n
                           ORDER BY DECODE(object_type,
                               'PACKAGE',1,'PACKAGE BODY',2,'VIEW',3,
                               'PROCEDURE',4,'FUNCTION',5,'TRIGGER',6,4)""",
                        n=obj_name)
            row = cur.fetchone()
            if not row:
                con.close()
                return jsonify({"ok":False,"error":f"{obj_name} not found in database"})
            obj_type = row[0]

        types_to_fetch = ["PACKAGE","PACKAGE BODY"] if obj_type=="PACKAGE" else [obj_type]
        for ot in types_to_fetch:
            try:
                cur.execute("SELECT DBMS_METADATA.GET_DDL(:t,:n,:s) FROM DUAL",
                            t=ot, n=obj_name, s=schema)
                row = cur.fetchone()
                if row: parts.append(str(row[0]).strip())   # strip leading spaces DBMS_METADATA adds
            except Exception:
                pass  # object type not present (e.g. PACKAGE BODY may not exist)
        con.close()

        if not parts:
            return jsonify({"ok":False,"error":f"{obj_name} not found in database"})

        # Join parts with PL/SQL Developer-style delimiter, one "/" per statement
        ddl = "\n/\n".join(parts) + "\n/"
        # Normalise DDL to match PL/SQL Developer output
        ddl = re.sub(r'"[^"]+"\."([^"]+)"', r'\1', ddl)          # "SCHEMA"."OBJ" → OBJ
        ddl = re.sub(r'"([A-Z0-9_$#]+)"', r'\1', ddl)            # "OBJ" → OBJ
        ddl = re.sub(r'(CREATE\s+OR\s+REPLACE\s+)(?:NON)?EDITIONABLE\s+', r'\1', ddl)  # remove EDITIONABLE
        ddl = re.sub(r'\n{3,}', '\n\n', ddl)                      # collapse blank lines

        buf = io.BytesIO(ddl.encode("utf-8"))
        write_audit({"action": "backup",
                     "username": session.get("username", "unknown"),
                     "ip": request.remote_addr or "unknown",
                     "profile": prof["name"],
                     "env": prof.get("env", "dev").upper(),
                     "object": obj_name,
                     "type": obj_type,
                     "filename": filename,
                     "result": "success"})
        return send_file(buf, mimetype="text/plain",
                         as_attachment=True, download_name=filename)
    except Exception as e:
        write_audit({"action": "backup",
                     "username": session.get("username", "unknown"),
                     "ip": request.remote_addr or "unknown",
                     "profile": prof.get("name", "") if prof else "",
                     "object": obj_name,
                     "result": "error",
                     "error": str(e)})
        return jsonify({"ok":False,"error":str(e)})

@app.route("/api/compare", methods=["POST"])
def compare():
    if not ORACLE_OK:
        return jsonify({"ok":False,"error":"oracledb not installed on server"})
    data = request.json
    mode = data.get("mode","file-db")
    obj_name = data.get("obj_name","").upper()
    obj_type = data.get("obj_type","PACKAGE")
    cfg = load_cfg()

    def get_ddl(profile, obj_name, obj_type):
        dsn = f"{profile['host']}:{profile['port']}/{profile['svc']}"
        schema = (profile.get("schema") or profile["user"]).upper()
        con = oracledb.connect(user=profile["user"], password=decrypt_db_pass(profile["pass"]), dsn=dsn)
        cur = con.cursor()
        parts = []
        types_to_fetch = ["PACKAGE","PACKAGE BODY"] if obj_type=="PACKAGE" else [obj_type]
        for ot in types_to_fetch:
            try:
                cur.execute("SELECT DBMS_METADATA.GET_DDL(:t,:n,:s) FROM DUAL",
                            t=ot, n=obj_name, s=schema)
                row = cur.fetchone()
                if row: parts.append(str(row[0]).strip())   # strip leading spaces
            except Exception:
                pass  # object type not present (e.g. PACKAGE BODY may not exist)
        con.close()
        ddl = "\n/\n".join(parts)
        # Strip schema prefix: "SCHEMA"."OBJECT" → OBJECT
        ddl = re.sub(r'"[^"]+"\."([^"]+)"', r'\1', ddl)
        # Strip remaining quoted identifiers: "OBJECT" → OBJECT
        ddl = re.sub(r'"([A-Z0-9_$#]+)"', r'\1', ddl)
        # Remove Oracle-added EDITIONABLE / NONEDITIONABLE keywords
        ddl = re.sub(r'(CREATE\s+OR\s+REPLACE\s+)(?:NON)?EDITIONABLE\s+', r'\1', ddl)
        # Collapse runs of blank lines down to one blank line
        ddl = re.sub(r'\n{3,}', '\n\n', ddl)
        return ddl

    try:
        if mode=="file-db":
            right_id = data.get("right_profile_id")
            # Accept file content sent directly in the payload (preferred),
            # or fall back to a previously uploaded session file via file_id.
            left_content = data.get("file_content")
            file_name    = data.get("file_name", "file")
            if not left_content:
                file_id = data.get("file_id")
                sess = get_session()
                f = next((x for x in sess.get("files",[]) if x["id"]==file_id), None)
                if not f: return jsonify({"ok":False,"error":"No file content provided."})
                with open(f["path"],"r",errors="ignore") as fh:
                    left_content = fh.read()
                file_name = f["name"]
            left_label = f"FILE: {file_name}"
            right_prof = next((x for x in cfg["profiles"] if x.get("id")==right_id), None)
            if not right_prof: return jsonify({"ok":False,"error":"Right profile not found."})
            right_content = get_ddl(right_prof, obj_name, obj_type)
            right_label = f"DB: {right_prof['name']} [{right_prof.get('env','').upper()}]"
        else:
            left_id  = data.get("left_profile_id")
            right_id = data.get("right_profile_id")
            left_prof  = next((x for x in cfg["profiles"] if x.get("id")==left_id), None)
            right_prof = next((x for x in cfg["profiles"] if x.get("id")==right_id), None)
            if not left_prof or not right_prof:
                return jsonify({"ok":False,"error":"Profile(s) not found"})
            left_content  = get_ddl(left_prof,  obj_name, obj_type)
            left_label    = f"DB: {left_prof['name']} [{left_prof.get('env','').upper()}]"
            right_content = get_ddl(right_prof, obj_name, obj_type)
            right_label   = f"DB: {right_prof['name']} [{right_prof.get('env','').upper()}]"

        left_lines  = [l.rstrip() for l in left_content.splitlines()]
        right_lines = [l.rstrip() for l in right_content.splitlines()]

        # Build side-by-side diff
        matcher = difflib.SequenceMatcher(None, left_lines, right_lines)
        left_out = []; right_out = []
        for op,i1,i2,j1,j2 in matcher.get_opcodes():
            if op=="equal":
                for k in range(i2-i1):
                    left_out.append({"ln":i1+k+1,"text":left_lines[i1+k],"type":"same"})
                    right_out.append({"ln":j1+k+1,"text":right_lines[j1+k],"type":"same"})
            elif op=="replace":
                ml = max(i2-i1,j2-j1)
                for k in range(ml):
                    left_out.append({"ln":i1+k+1 if i1+k<len(left_lines) else "","text":left_lines[i1+k] if i1+k<len(left_lines) else "","type":"rem" if i1+k<len(left_lines) else "pad"})
                    right_out.append({"ln":j1+k+1 if j1+k<len(right_lines) else "","text":right_lines[j1+k] if j1+k<len(right_lines) else "","type":"add" if j1+k<len(right_lines) else "pad"})
            elif op=="delete":
                for k in range(i2-i1):
                    left_out.append({"ln":i1+k+1,"text":left_lines[i1+k],"type":"rem"})
                    right_out.append({"ln":"","text":"","type":"pad"})
            elif op=="insert":
                for k in range(j2-j1):
                    left_out.append({"ln":"","text":"","type":"pad"})
                    right_out.append({"ln":j1+k+1,"text":right_lines[j1+k],"type":"add"})

        added   = sum(1 for x in right_out if x["type"]=="add")
        removed = sum(1 for x in left_out  if x["type"]=="rem")
        same    = sum(1 for x in left_out  if x["type"]=="same")

        result = {"ok":True,"left_label":left_label,"right_label":right_label,
                  "left":left_out,"right":right_out,
                  "added":added,"removed":removed,"same":same,"changes":added+removed,
                  "obj_name":obj_name,"obj_type":obj_type}
        sess = get_session()
        sess["compare_result"] = result
        return jsonify(result)

    except Exception as e:
        return jsonify({"ok":False,"error":str(e)})

@app.route("/api/compare/pdf", methods=["GET","POST"])
def download_pdf():
    if not PDF_OK:
        return jsonify({"ok":False,"error":"reportlab not installed"})
    if request.method == "POST" and request.json:
        d = request.json
    else:
        sess = get_session()
        d = sess.get("compare_result")
    if not d: return jsonify({"ok":False,"error":"No compare result"})
    # ── fast canvas-based PDF (bypasses ReportLab Table for O(n) perf) ──

    PW, PH  = landscape(A4)   # 841.89 x 595.28 pt
    ML = MR = 8*mm
    UW      = PW - ML - MR

    now_str     = datetime.datetime.now().strftime("%d %b %Y  %H:%M:%S")
    obj_name    = str(d.get("obj_name",""))
    obj_type    = str(d.get("obj_type",""))
    left_label  = str(d.get("left_label","LEFT"))
    right_label = str(d.get("right_label","RIGHT"))
    added       = int(d.get("added",0))
    removed     = int(d.get("removed",0))
    n_same      = int(d.get("same",0))
    changes     = int(d.get("changes",0))

    # ── Beyond Compare palette ───────────────────────────────────────────
    C_H1       = colors.HexColor("#1A3050")
    C_H2       = colors.HexColor("#243B55")
    C_COL_L    = colors.HexColor("#D0E8FF")
    C_COL_R    = colors.HexColor("#C8FFD4")
    C_COL_TXT  = colors.HexColor("#1A2A3A")
    C_LN_BG    = colors.HexColor("#EFEFEF")
    C_LN_TXT   = colors.HexColor("#888888")
    C_SAME_BG  = colors.white
    C_SAME_TXT = colors.HexColor("#333333")
    C_REM_LN   = colors.HexColor("#FFB3BB")
    C_REM_BG   = colors.HexColor("#FFDCE0")
    C_REM_TXT  = colors.HexColor("#82071E")
    C_ADD_LN   = colors.HexColor("#85E89D")
    C_ADD_BG   = colors.HexColor("#CCFFD4")
    C_ADD_TXT  = colors.HexColor("#004D10")
    C_PAD_BG   = colors.HexColor("#F0F0F0")
    C_DIV      = colors.HexColor("#5B8DB8")

    # ── Layout (points) ──────────────────────────────────────────────────
    HDR_H  = 24*mm   # total header band height
    FTR_H  = 3*mm
    COLH   = 14.0    # column-header row height
    LH     = 9.0     # code line height
    FS     = 6.5     # font size

    LN_W  = 22.0
    DIV_W = 6.0
    CW    = (UW - 2*LN_W - DIV_W) / 2.0

    xLL = ML;  xLC = ML + LN_W          # left gutter / code x
    xDV = xLC + CW                       # divider x
    xRL = xDV + DIV_W;  xRC = xRL + LN_W  # right gutter / code x

    TOP_Y  = PH - HDR_H - COLH          # y of first line slot top edge
    BOT_Y  = FTR_H
    MAX_L  = int((TOP_Y - BOT_Y) / LH)  # lines per page

    MC = max(20, int(CW / (FS * 0.601)) - 2)  # max chars per code cell

    def safe(t):
        s = str(t or "").replace('\r','').replace('\t','    ')
        s = ''.join(c for c in s if ord(c) >= 32)
        return s.encode("latin-1", errors="ignore").decode("latin-1")[:MC]

    buf = io.BytesIO()
    cv  = rl_canvas.Canvas(buf, pagesize=landscape(A4))
    pno = [0]

    def page_header():
        pno[0] += 1
        half = HDR_H / 2
        hy   = PH - HDR_H          # bottom of header band
        # Two-tone background
        cv.setFillColor(C_H1);  cv.rect(ML, hy + half, UW, half, fill=1, stroke=0)
        cv.setFillColor(C_H2);  cv.rect(ML, hy,        UW, half, fill=1, stroke=0)
        # Title
        cv.setFillColor(colors.white);  cv.setFont("Helvetica-Bold", 9.5)
        title = "Oracle Deploy Suite  —  Diff Report"
        if obj_name:
            title += f"  ·  {obj_name}"
            if obj_type: title += f"  ({obj_type})"
        cv.drawString(ML+4, hy + half + 7, title)
        cv.drawRightString(ML+UW-4, hy + half + 7, f"Page {pno[0]}")
        cv.setFont("Helvetica", 6.5);  cv.setFillColor(colors.HexColor("#AABBCC"))
        cv.drawString(ML+4, hy + half + 1, f"Generated: {now_str}")
        # Stats
        cv.setFont("Helvetica-Bold", 7.5);  sx = ML + 4
        for lbl, col in [(f"+{added} Added","#3DC977"),(f"-{removed} Removed","#F07070"),
                         (f"{n_same} Unchanged","#AABBCC"),(f"{changes} Changes","#F5C842")]:
            cv.setFillColor(colors.HexColor(col));  cv.drawString(sx, hy + 5, lbl);  sx += 36*mm
        # Column headers
        cy = PH - HDR_H - COLH
        cv.setFillColor(C_COL_L);  cv.rect(xLL, cy, LN_W+CW, COLH, fill=1, stroke=0)
        cv.setFillColor(C_DIV);    cv.rect(xDV, cy, DIV_W,   COLH, fill=1, stroke=0)
        cv.setFillColor(C_COL_R);  cv.rect(xRL, cy, LN_W+CW, COLH, fill=1, stroke=0)
        cv.setFillColor(C_COL_TXT);  cv.setFont("Helvetica-Bold", 7.5)
        cv.drawString(xLC+3, cy+4, safe(left_label));  cv.drawString(xRC+3, cy+4, safe(right_label))

    def draw_row(y, lln, ltxt, rln, rtxt, lt, rt):
        # Backgrounds (6 rects per row, direct canvas — no layout engine)
        cv.setFillColor(C_REM_LN if lt=="rem" else C_PAD_BG if lt=="pad" else C_LN_BG)
        cv.rect(xLL, y, LN_W, LH, fill=1, stroke=0)
        cv.setFillColor(C_REM_BG if lt=="rem" else C_PAD_BG if lt=="pad" else C_SAME_BG)
        cv.rect(xLC, y, CW,   LH, fill=1, stroke=0)
        cv.setFillColor(C_DIV)
        cv.rect(xDV, y, DIV_W, LH, fill=1, stroke=0)
        cv.setFillColor(C_ADD_LN if rt=="add" else C_PAD_BG if rt=="pad" else C_LN_BG)
        cv.rect(xRL, y, LN_W, LH, fill=1, stroke=0)
        cv.setFillColor(C_ADD_BG if rt=="add" else C_PAD_BG if rt=="pad" else C_SAME_BG)
        cv.rect(xRC, y, CW,   LH, fill=1, stroke=0)
        # Text
        ty = y + 1.8
        cv.setFont("Courier", FS - 0.5);  cv.setFillColor(C_LN_TXT)
        if lln: cv.drawRightString(xLC-2, ty, lln)
        if rln: cv.drawRightString(xRC-2, ty, rln)
        cv.setFont("Courier", FS)
        cv.setFillColor(C_REM_TXT if lt=="rem" else C_SAME_TXT)
        if ltxt: cv.drawString(xLC+2, ty, ltxt)
        cv.setFillColor(C_ADD_TXT if rt=="add" else C_SAME_TXT)
        if rtxt: cv.drawString(xRC+2, ty, rtxt)

    # ── Main rendering loop — O(n) direct draw, no table layout ──────────
    pairs  = list(zip(d["left"], d["right"]))
    page_header()
    line_y = TOP_Y
    lcount = 0

    for l, r in pairs:
        lt = l.get("type") or l.get("tag","same")
        rt = r.get("type") or r.get("tag","same")
        lln = str(l["ln"]) if l.get("ln") not in ("",None) else ""
        rln = str(r["ln"]) if r.get("ln") not in ("",None) else ""
        lpfx = "- " if lt=="rem" else "  "
        rpfx = "+ " if rt=="add" else "  "
        if lcount >= MAX_L:
            cv.showPage();  page_header();  line_y = TOP_Y;  lcount = 0
        line_y -= LH
        draw_row(line_y, lln, lpfx+safe(l.get("text","")),
                         rln, rpfx+safe(r.get("text","")), lt, rt)
        lcount += 1

    if not pairs:
        line_y -= LH
        cv.setFillColor(colors.HexColor("#F0F4F8"))
        cv.rect(ML, line_y, UW, LH*2, fill=1, stroke=0)
        cv.setFillColor(colors.HexColor("#4A5568"));  cv.setFont("Helvetica-Oblique", 8)
        cv.drawString(ML+6, line_y+4, "Files are identical — no differences found.")

    cv.save()
    buf.seek(0)
    sname = re.sub(r'[^A-Za-z0-9_]', '_', obj_name) if obj_name else "report"
    fname = f"diff_{sname}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    return send_file(buf, mimetype="application/pdf",
                     as_attachment=True, download_name=fname)

@app.route("/api/users", methods=["GET"])
def get_users():
    cfg   = load_cfg()
    users = cfg.get("users", [{"username":"admin","password":"admin123","role":"admin"}])
    safe  = [{"username":u["username"],"role":u.get("role","user")} for u in users]
    return jsonify(safe)

@app.route("/api/users", methods=["POST"])
def save_user():
    err = admin_required()
    if err: return err
    data     = request.json or {}
    username = data.get("username","").strip()
    role     = data.get("role","user")
    password = data.get("password","").strip()
    if not username:
        return jsonify({"ok":False,"error":"Username required"})
    cfg   = load_cfg()
    users = cfg.get("users",[{"username":"admin","password":"admin123","role":"admin"}])
    idx   = next((i for i,u in enumerate(users) if u["username"]==username), None)
    if idx is not None:
        users[idx]["role"] = role
        if password:
            users[idx]["password"] = _hash_pw(password) if _HASH_OK else password
    else:
        new = {"username":username,"role":role}
        if password:
            new["password"] = _hash_pw(password) if _HASH_OK else password
        users.append(new)
    cfg["users"] = users
    save_cfg(cfg)
    write_audit({"action": "user_saved",
                 "username": session.get("username", "unknown"),
                 "ip": request.remote_addr or "unknown",
                 "target_user": username,
                 "role": role,
                 "result": "success"})
    return jsonify({"ok":True})

@app.route("/api/users/<uname>", methods=["DELETE"])
def delete_user(uname):
    err = admin_required()
    if err: return err
    if uname == session.get("username"):
        return jsonify({"ok":False,"error":"Cannot delete your own account"})
    cfg   = load_cfg()
    users = cfg.get("users",[])
    cfg["users"] = [u for u in users if u["username"] != uname]
    save_cfg(cfg)
    write_audit({"action": "user_deleted",
                 "username": session.get("username", "unknown"),
                 "ip": request.remote_addr or "unknown",
                 "target_user": uname,
                 "result": "success"})
    return jsonify({"ok":True})

@app.route("/api/change-password", methods=["POST"])
def change_password():
    """Allow a logged-in user to change their own password."""
    data        = request.json or {}
    current_pw  = data.get("current_password", "")
    new_pw      = data.get("new_password", "")
    username    = session.get("username", "")
    if not username:
        return jsonify({"ok": False, "error": "Not authenticated"})
    if not new_pw or len(new_pw) < 8:
        return jsonify({"ok": False, "error": "New password must be at least 8 characters"})
    cfg   = load_cfg()
    users = cfg.get("users", [{"username": "admin", "password": "admin123", "role": "admin"}])
    idx   = next((i for i, u in enumerate(users) if u["username"] == username), None)
    if idx is None:
        return jsonify({"ok": False, "error": "User not found"})
    stored = users[idx].get("password", "")
    # Verify current password
    if _HASH_OK and stored.startswith(("pbkdf2:", "scrypt:")):
        valid = _check_pw(stored, current_pw)
    else:
        valid = (stored == current_pw)
    if not valid:
        write_audit({"action": "password_changed",
                     "username": username,
                     "ip": request.remote_addr or "unknown",
                     "result": "error",
                     "error": "incorrect current password"})
        return jsonify({"ok": False, "error": "Current password is incorrect"})
    # Store new password (hashed if werkzeug available)
    users[idx]["password"] = _hash_pw(new_pw) if _HASH_OK else new_pw
    cfg["users"] = users
    save_cfg(cfg)
    write_audit({"action": "password_changed",
                 "username": username,
                 "ip": request.remote_addr or "unknown",
                 "changed_at": datetime.datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
                 "result": "success"})
    return jsonify({"ok": True})

@app.route("/api/invalid-objects", methods=["GET","POST"])
def invalid_objects():
    """Return all INVALID objects for the given profile."""
    if not ORACLE_OK:
        return jsonify({"ok":False,"error":"oracledb not installed"})
    profile_id = request.args.get("profile_id") or (request.json or {}).get("profile_id")
    cfg  = load_cfg()
    p    = next((x for x in cfg["profiles"] if x.get("id")==profile_id), None)
    if not p: return jsonify({"ok":False,"error":"Profile not found"})
    try:
        dsn = f"{p['host']}:{p['port']}/{p['svc']}"
        con = oracledb.connect(user=p["user"], password=decrypt_db_pass(p["pass"]), dsn=dsn)
        cur = con.cursor()
        cur.execute("""
            SELECT object_name, object_type,
                   TO_CHAR(last_ddl_time,'DD-MM-YYYY HH24:MI:SS') AS last_ddl
            FROM   user_objects
            WHERE  status = 'INVALID'
            ORDER  BY object_type, object_name
        """)
        rows = cur.fetchall()
        con.close()
        objects = [{"name":r[0],"type":r[1],"last_ddl":r[2] or ""} for r in rows]
        return jsonify({"ok":True,"objects":objects,"count":len(objects)})
    except Exception as e:
        return jsonify({"ok":False,"error":str(e)})

@app.route("/api/recompile", methods=["POST"])
def recompile():
    """Recompile a list of objects (or all invalid ones if none supplied)."""
    if not ORACLE_OK:
        return jsonify({"ok":False,"error":"oracledb not installed"})
    data       = request.json or {}
    profile_id = data.get("profile_id")
    objects    = data.get("objects")   # list of {name,type} or None = all invalid

    cfg  = load_cfg()
    p    = next((x for x in cfg["profiles"] if x.get("id")==profile_id), None)
    if not p: return jsonify({"ok":False,"error":"Profile not found"})

    sess = get_session()
    sess["job_log"]  = []
    sess["job_done"] = False

    _audit_user = session.get("username", "unknown")
    _audit_ip   = request.remote_addr or "unknown"

    def run():
        def jlog(msg, level=""):
            sess["job_log"].append({"ts":datetime.datetime.now().strftime("%H:%M:%S"),
                                    "msg":msg,"level":level})
        ok_cnt = err_cnt = 0
        objs_attempted = []
        try:
            dsn = f"{p['host']}:{p['port']}/{p['svc']}"
            con = oracledb.connect(user=p["user"], password=decrypt_db_pass(p["pass"]), dsn=dsn)
            jlog(f"Connected  Oracle {con.version}", "ok")
            cur = con.cursor()

            # If no objects given, fetch all invalid objects from DB
            if not objects:
                cur.execute("""SELECT object_name, object_type FROM user_objects
                               WHERE status='INVALID' ORDER BY object_type, object_name""")
                objs = [{"name":r[0],"type":r[1]} for r in cur.fetchall()]
            else:
                objs = objects

            if not objs:
                jlog("No invalid objects found — nothing to recompile.", "ok")
                con.close(); sess["job_done"] = True; return

            jlog(f"Recompiling {len(objs)} object(s)…", "info")

            for obj in objs:
                name  = obj["name"]
                otype = obj["type"]

                # Build the correct ALTER … COMPILE statement
                if   otype == "PACKAGE BODY":  sql = f"ALTER PACKAGE {name} COMPILE BODY"
                elif otype == "TYPE BODY":      sql = f"ALTER TYPE {name} COMPILE BODY"
                elif otype in ("PACKAGE","PROCEDURE","FUNCTION",
                               "TRIGGER","VIEW","TYPE"):
                    sql = f"ALTER {otype} {name} COMPILE"
                else:
                    jlog(f"  ⚠ {otype} {name} — skipped (unsupported type)", "warn")
                    continue

                jlog(f"  {otype} {name}…")
                obj_result = "error"
                try:
                    cur.execute(sql)
                    cur.execute("SELECT status FROM user_objects "
                                "WHERE object_name=:n AND object_type=:t",
                                n=name, t=otype)
                    row    = cur.fetchone()
                    status = row[0] if row else "NOT FOUND"
                    if status == "VALID":
                        jlog(f"    ✓ {name} → VALID", "ok")
                        ok_cnt += 1
                        obj_result = "success"
                    else:
                        jlog(f"    ✗ {name} → still INVALID", "err")
                        cur.execute("""SELECT LINE, POSITION, TEXT FROM user_errors
                                       WHERE name=:n ORDER BY SEQUENCE""", n=name)
                        for ln, pos, txt in cur.fetchall():
                            jlog(f"      Line {ln}, Col {pos}: {txt.strip()}", "err")
                        err_cnt += 1
                except Exception as e:
                    jlog(f"    ✗ Error: {e}", "err")
                    err_cnt += 1
                objs_attempted.append({"name":name,"type":otype,"result":obj_result})

            jlog("─" * 44)
            if err_cnt == 0:
                jlog(f"All {ok_cnt} object(s) compiled successfully.", "ok")
            else:
                jlog(f"{ok_cnt} compiled OK, {err_cnt} still invalid.", "warn")
            con.close()
        except Exception as e:
            jlog(f"Connection failed: {e}", "err")
        finally:
            sess["job_done"] = True
            write_audit({
                "action":       "recompile",
                "username":     _audit_user,
                "ip":           _audit_ip,
                "profile":      p["name"],
                "env":          p.get("env","dev").upper(),
                "objects":      objs_attempted,
                "compiled_ok":  ok_cnt,
                "still_invalid":err_cnt,
                "result":       "success" if err_cnt == 0 else "partial" if ok_cnt > 0 else "error",
            })

    threading.Thread(target=run, daemon=True).start()
    return jsonify({"ok":True})

@app.route("/api/audit", methods=["GET"])
def get_audit():
    """Return paginated audit log entries with optional filters."""
    f_env       = request.args.get("env","").upper()
    f_user      = request.args.get("user","")
    f_result    = request.args.get("result","")
    f_action    = request.args.get("action","")
    f_date_from = request.args.get("date_from","")   # YYYY-MM-DD
    f_date_to   = request.args.get("date_to","")     # YYYY-MM-DD
    page        = max(1, int(request.args.get("page",1)))
    per_page    = min(200, int(request.args.get("per_page",100)))

    # Parse date bounds once (ts stored as DD-MM-YYYY HH:MM:SS)
    dt_from = dt_to = None
    try:
        if f_date_from:
            dt_from = datetime.datetime.strptime(f_date_from, "%Y-%m-%d")
        if f_date_to:
            dt_to   = datetime.datetime.strptime(f_date_to,   "%Y-%m-%d").replace(
                          hour=23, minute=59, second=59)
    except ValueError:
        pass

    entries = []
    if os.path.exists(AUDIT_FILE):
        with _audit_lock:
            with open(AUDIT_FILE, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line: continue
                    try:
                        e = json.loads(line)
                        if f_env    and e.get("env","").upper() != f_env:    continue
                        if f_user   and e.get("username","")    != f_user:   continue
                        if f_result and e.get("result","")      != f_result: continue
                        if f_action and e.get("action","")      != f_action: continue
                        if dt_from or dt_to:
                            try:
                                ets = datetime.datetime.strptime(
                                    e.get("ts",""), "%d-%m-%Y %H:%M:%S")
                                if dt_from and ets < dt_from: continue
                                if dt_to   and ets > dt_to:   continue
                            except ValueError:
                                pass   # keep entry if ts unparseable
                        entries.append(e)
                    except Exception:
                        pass
    entries.reverse()   # most recent first
    total  = len(entries)
    start  = (page-1)*per_page
    return jsonify({"ok":True,"entries":entries[start:start+per_page],
                    "total":total,"page":page,"pages":max(1,(total+per_page-1)//per_page)})

@app.route("/api/audit/clear", methods=["POST"])
def clear_audit():
    err = admin_required()
    if err: return err
    with _audit_lock:
        open(AUDIT_FILE,"w").close()
    write_audit({"action":"audit_cleared","username":session.get("username","unknown"),
                 "ip":request.remote_addr or "unknown"})
    return jsonify({"ok":True})

@app.route("/api/history", methods=["GET","DELETE"])
def get_history():
    cfg = load_cfg()
    if request.method == "DELETE":
        err = admin_required()
        if err: return err
        cfg["history"] = []
        save_cfg(cfg)
        return jsonify({"ok":True})
    return jsonify(cfg["history"][:200])

@app.route("/api/history/clear", methods=["POST"])
def clear_history():
    err = admin_required()
    if err: return err
    cfg = load_cfg()
    cfg["history"] = []
    save_cfg(cfg)
    write_audit({"action": "history_cleared",
                 "username": session.get("username", "unknown"),
                 "ip": request.remote_addr or "unknown",
                 "result": "success"})
    return jsonify({"ok":True})

@app.route("/api/status", methods=["GET"])
def status():
    import socket
    hostname = socket.gethostname()
    try: ip = socket.gethostbyname(hostname)
    except Exception: ip = "unknown"
    return jsonify({
        "oracle_ok": ORACLE_OK,
        "oracle_mode": _ORACLE_MODE,
        "pdf_ok": PDF_OK,
        "python": platform.python_version(),
        "os": platform.system(),
        "hostname": hostname,
        "ip": ip
    })

if __name__ == "__main__":
    import socket
    hostname = socket.gethostname()
    try: ip = socket.gethostbyname(hostname)
    except Exception: ip = "127.0.0.1"

    # Warn if default credentials are still in use
    _cfg_check = load_cfg()
    _users      = _cfg_check.get("users", [{"username": "admin", "password": "admin123", "role": "admin"}])
    _default_pw = any(u.get("password") == "admin123" for u in _users)

    print("\n" + "="*55)
    print("  Oracle Deploy Suite — Web Server")
    print("="*55)
    print(f"  Local:    http://localhost:5000")
    print(f"  Network:  http://{ip}:5000")
    print(f"  Share this URL with your team ↑")
    print(f"  oracledb:  {'✓ installed' if ORACLE_OK else '✗ missing — pip install oracledb'}{' ['+_ORACLE_MODE+' mode]' if ORACLE_OK else ''}")
    print(f"  reportlab: {'✓ installed' if PDF_OK else '✗ missing — pip install reportlab'}")
    print(f"  hashing:   {'✓ werkzeug' if _HASH_OK else '⚠ plaintext (pip install werkzeug)'}")
    print(f"  db creds:  {'✓ Fernet encrypted in config' if _FERNET_OK else '⚠ plaintext (pip install cryptography)'}")
    if _default_pw:
        print("  ⚠  WARNING: Default password 'admin123' is in use.")
        print("     Change it in ~/.oracle_suite_web.json before sharing.")
    print("="*55 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=False)
