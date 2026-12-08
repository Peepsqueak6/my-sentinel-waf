from flask import Flask, g, request, jsonify, render_template
import sqlite3
import re
import time
from datetime import datetime, timedelta
from collections import defaultdict
import threading

app = Flask(__name__)
DATABASE = "waf.db"

# ====================== CONFIG ======================
RATE_LIMIT = 10          # max requests per minute (keep low for testing)
BLOCK_DURATION = 30    # 30 seconds
# ====================================================

request_counts = defaultdict(list)
blocked_ips = {}
lock = threading.Lock()

# ====================== Detection Rules ======================
SQLI_PATTERNS = [
    re.compile(r"(\%27)|(\')|(--)|(\%23)|(#)", re.I),
    re.compile(r"((\%3D)|(=))[^\n]*((\%27)|(\')|(--)|(\%3B)|(;))", re.I),
    re.compile(r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))", re.I),
    re.compile(r"((\%27)|(\'))union", re.I),
    re.compile(r"UNION(\s+ALL)?\s+SELECT", re.I),
    re.compile(r"SELECT.+FROM", re.I),
    re.compile(r"INSERT\s+INTO", re.I),
    re.compile(r"DROP\s+TABLE", re.I),
]

XSS_PATTERNS = [
    re.compile(r"<script[^>]*>.*?</script>", re.I | re.S),
    re.compile(r"javascript\s*:", re.I),
    re.compile(r"on\w+\s*=", re.I),
    re.compile(r"<iframe", re.I),
    re.compile(r"<img[^>]+src\s*=\s*['\"]?javascript:", re.I),
    re.compile(r"alert\s*\(", re.I),
    re.compile(r"document\.cookie", re.I),
]
# =============================================================

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        db.execute("""
            CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT,
                method TEXT,
                path TEXT,
                query TEXT,
                body TEXT,
                is_blocked INTEGER,
                reason TEXT,
                attack_type TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                blocked_until DATETIME
            )
        """)
        db.commit()
        print("Database initialized successfully!")

def log_request(ip, method, path, query, body, is_blocked, reason, attack_type=None):
    db = get_db()
    db.execute(
        """INSERT INTO requests 
           (ip, method, path, query, body, is_blocked, reason, attack_type)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (ip, method, path, query, body[:500] if body else "", is_blocked, reason, attack_type)
    )
    db.commit()

def detect_attack(text: str):
    if not text:
        return None, None

    for pattern in SQLI_PATTERNS:
        if pattern.search(text):
            return "SQL Injection", "Potential SQL Injection detected"

    for pattern in XSS_PATTERNS:
        if pattern.search(text):
            return "XSS", "Potential Cross-Site Scripting detected"

    return None, None

def is_rate_limited(ip: str) -> bool:
    now = time.time()
    with lock:
        request_counts[ip] = [t for t in request_counts[ip] if now - t < 60]
        if len(request_counts[ip]) >= RATE_LIMIT:
            return True
        request_counts[ip].append(now)
        return False

def is_temporarily_blocked(ip: str) -> bool:
    with lock:
        if ip in blocked_ips:
            if time.time() < blocked_ips[ip]:
                return True
            else:
                del blocked_ips[ip]
        return False

def block_ip(ip: str, reason: str):
    with lock:
        blocked_ips[ip] = time.time() + BLOCK_DURATION

    db = get_db()
    until = (datetime.utcnow() + timedelta(seconds=BLOCK_DURATION)).isoformat()
    db.execute(
        "INSERT OR REPLACE INTO blocked_ips (ip, reason, blocked_until) VALUES (?, ?, ?)",
        (ip, reason, until)
    )
    db.commit()

@app.before_request
def waf_inspect():
    # Don't protect the dashboard itself
    if request.path.startswith("/dashboard") or request.path == "/unblock":
     return

    ip = request.remote_addr or "unknown"
    method = request.method
    path = request.path
    query = request.query_string.decode("utf-8", errors="ignore")
    body = ""

    if request.is_json:
        body = str(request.get_json(silent=True) or "")
    elif request.form:
        body = str(dict(request.form))

    full_payload = f"{path} {query} {body}"

    # 1. Temporary block check
    if is_temporarily_blocked(ip):
        log_request(ip, method, path, query, body, 1, "IP temporarily blocked", "Blocked IP")
        return jsonify({"error": "Your IP is temporarily blocked"}), 403

    # 2. Rate limiting
    if is_rate_limited(ip):
        block_ip(ip, "Rate limit exceeded")
        log_request(ip, method, path, query, body, 1, "Rate limit exceeded", "Rate Limit")
        return jsonify({"error": "Too many requests. IP blocked temporarily."}), 429

    # 3. Attack detection
    attack_type, reason = detect_attack(full_payload)
    if attack_type:
        block_ip(ip, reason)
        log_request(ip, method, path, query, body, 1, reason, attack_type)
        return jsonify({"error": f"Blocked by WAF: {reason}"}), 403

    # Allowed
    log_request(ip, method, path, query, body, 0, "Allowed")

@app.route("/")
def home():
    return """
    <h1>SENTINEL WAF is running... </h1>
    <p>Rate limiting and temporary IP blocking are active.</p>
    <hr>
    <p><strong>Test links:</strong></p>
    <ul>
        <li><a href="/?q=hello">Normal request</a></li>
        <li><a href="/?q=' OR 1=1 --">SQL Injection attempt</a></li>
        <li><a href="/?q=<script>alert(1)</script>">XSS attempt</a></li>
        <li><a href="/dashboard"><strong>Open Dashboard</strong></a></li>
    </ul>
    """

@app.route("/dashboard")
def dashboard():
    db = get_db()

    total = db.execute("SELECT COUNT(*) as c FROM requests").fetchone()["c"]
    blocked = db.execute("SELECT COUNT(*) as c FROM requests WHERE is_blocked = 1").fetchone()["c"]
    sqli = db.execute("SELECT COUNT(*) as c FROM requests WHERE attack_type = 'SQL Injection'").fetchone()["c"]
    xss = db.execute("SELECT COUNT(*) as c FROM requests WHERE attack_type = 'XSS'").fetchone()["c"]

    top_ips = db.execute("""
        SELECT ip, COUNT(*) as cnt, SUM(is_blocked) as blocked_cnt
        FROM requests
        GROUP BY ip
        ORDER BY cnt DESC
        LIMIT 10
    """).fetchall()

    recent = db.execute("""
        SELECT * FROM requests
        ORDER BY timestamp DESC
        LIMIT 30
    """).fetchall()

    return render_template(
        "dashboard.html",
        total=total,
        blocked=blocked,
        sqli=sqli,
        xss=xss,
        top_ips=top_ips,
        recent=recent
    )
    
@app.route("/unblock")
def unblock():
    ip = request.remote_addr or "unknown"

    # Remove from in-memory block list
    with lock:
        if ip in blocked_ips:
            del blocked_ips[ip]

    # Remove from database
    db = get_db()
    db.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
    db.commit()

    return """
    <h2>IP Unblocked Successfully</h2>
    <p>Your IP has been removed from the temporary block list.</p>
    <p><a href="/dashboard">← Back to Dashboard</a></p>
    <p><a href="/">Go to Home</a></p>
    """

if __name__ == "__main__":
    init_db()
    print("WAF starting on http://127.0.0.1:5000")
    print("Dashboard → http://127.0.0.1:5000/dashboard")
    app.run(debug=True, use_reloader=False)