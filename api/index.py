import os
import json
import re
import asyncio
from datetime import datetime
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, HTTPException, Header, Depends, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
import libsql
import bcrypt
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="ThreatLens TIP", docs_url=None, redoc_url=None, openapi_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Environment & Database Setup ─────────────────────────────────────────────

TURSO_DATABASE_URL = os.getenv("TURSO_DATABASE_URL", "libsql://threatlens-ahmedfouad.aws-eu-west-1.turso.io")
TURSO_AUTH_TOKEN = os.getenv("TURSO_AUTH_TOKEN", "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJhIjoicnciLCJleHAiOjE3ODgxODIzMTIsImlhdCI6MTc4NzU3NzUxMiwiaWQiOiIwMWEwMzNlYi0wYjAxLTcxNjQtYWJkZC1hOTU4MTMwYTQ1YzIiLCJraWQiOiJIZDBRNkpnN2Z4RW5YV1BlMEZ4ekNjZ3J4WlBBVmdEZjdvTGQxMnVBejlBIiwicmlkIjoiZTg3OGYxNWQtNDg1Yy00NWQ5LTgyMGEtM2Q2MGZiNWEzNDY0In0.2dRKz6vPkZ2P1B2R4hq3o7xKDiQTHBHbN_2dh7FqLQs6fsSLFl6l9eWqwZcBq3WqXQZr4P1fYZriyxrtxAMJCg")
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "threatlens2024")

def get_db():
    """Central connection helper for Turso Database via libsql."""
    return libsql.connect(
        database=TURSO_DATABASE_URL,
        auth_token=TURSO_AUTH_TOKEN
    )

def init_db():
    conn = get_db()

    conn.execute("""CREATE TABLE IF NOT EXISTS lookups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT, type TEXT, timestamp TEXT,
        result TEXT, severity TEXT, recommendation TEXT,
        feedback TEXT
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY, value TEXT
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS custom_sources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT, endpoint TEXT, api_key TEXT,
        header_name TEXT, method TEXT DEFAULT 'GET', enabled INTEGER DEFAULT 1
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS malicious_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT UNIQUE, type TEXT, severity TEXT,
        added_at TEXT, source TEXT, reason TEXT
    )""")
    
    try:
        conn.execute("ALTER TABLE malicious_targets ADD COLUMN reason TEXT")
        conn.commit()
    except Exception:
        pass

    for k in ["virustotal_key", "abuseipdb_key", "shodan_key"]:
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", [k, ""])

    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'analyst',
        avatar_color TEXT DEFAULT '#00d4ff',
        is_active INTEGER DEFAULT 1,
        created_at TEXT NOT NULL,
        last_login TEXT
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT, source TEXT, alert_type TEXT,
        source_ip TEXT, destination_ip TEXT, affected_host TEXT, affected_user TEXT,
        severity TEXT NOT NULL, status TEXT DEFAULT 'open',
        kill_chain_stage TEXT, kill_chain_depth REAL,
        ai_verdict TEXT, ai_confidence REAL, is_false_positive INTEGER DEFAULT 0,
        containment_actions TEXT, jira_ticket TEXT, tip_lookup_id INTEGER,
        created_at TEXT NOT NULL, updated_at TEXT, assigned_to TEXT, resolved_at TEXT, raw_data TEXT
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS incident_timeline (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL, action TEXT NOT NULL,
        actor TEXT, details TEXT, timestamp TEXT NOT NULL,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER, type TEXT NOT NULL, requested_by TEXT, approved_by TEXT,
        status TEXT DEFAULT 'pending', reason TEXT, details TEXT, created_at TEXT NOT NULL, resolved_at TEXT,
        FOREIGN KEY (incident_id) REFERENCES incidents(id)
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hostname TEXT, ip_address TEXT, asset_type TEXT DEFAULT 'server',
        criticality TEXT DEFAULT 'MEDIUM', business_unit TEXT, owner TEXT,
        location TEXT, os TEXT, status TEXT DEFAULT 'active', last_seen TEXT, created_at TEXT NOT NULL
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS shifts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        analyst_id INTEGER, analyst_name TEXT, shift_start TEXT NOT NULL, shift_end TEXT,
        handover_notes TEXT, priority_actions TEXT, open_incidents_snapshot TEXT, created_at TEXT NOT NULL,
        FOREIGN KEY (analyst_id) REFERENCES users(id)
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS audit_trail (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER, username TEXT, action TEXT NOT NULL, target_type TEXT,
        target_id TEXT, details TEXT, ip_address TEXT, timestamp TEXT NOT NULL
    )""")
    
    conn.execute("""CREATE TABLE IF NOT EXISTS grc_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT NOT NULL, title TEXT NOT NULL, description TEXT, regulation TEXT,
        deadline TEXT, status TEXT DEFAULT 'open', priority TEXT DEFAULT 'MEDIUM',
        assigned_to TEXT, created_at TEXT NOT NULL, updated_at TEXT
    )""")

    conn.execute("""CREATE TABLE IF NOT EXISTS grc_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_type TEXT NOT NULL, entry_id TEXT UNIQUE, incident_id TEXT,
        control_domain TEXT, description TEXT, failed_control TEXT, regulation_ref TEXT,
        likelihood INTEGER, impact INTEGER, risk_score INTEGER, risk_rating TEXT,
        policy_name TEXT, violation_type TEXT, subject TEXT, severity TEXT, asset TEXT,
        discovered_via TEXT, risk_level TEXT, recommendation TEXT, remediation_deadline TEXT,
        status TEXT DEFAULT 'OPEN', created_at TEXT NOT NULL, updated_at TEXT, source TEXT DEFAULT 'n8n'
    )""")

    res = conn.execute("SELECT COUNT(*) FROM users")
    user_count = res.fetchone()[0]

    if user_count == 0:
        hashed = bcrypt.hashpw("ThreatLens2024!".encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        conn.execute("""
            INSERT INTO users (username, display_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, ["admin", "CISO Admin", hashed, "ciso", datetime.utcnow().isoformat()])

    conn.commit()
    conn.close()

# ── Helper Utilities ─────────────────────────────────────────────────────────

def get_setting(key: str) -> str:
    conn = get_db()
    c = conn.execute("SELECT value FROM settings WHERE key=?", (key,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else ""

def save_lookup(target, target_type, result, severity, recommendation):
    conn = get_db()
    conn.execute(
        "INSERT INTO lookups (target, type, timestamp, result, severity, recommendation) VALUES (?, ?, ?, ?, ?, ?)",
        (target, target_type, datetime.utcnow().isoformat(), json.dumps(result), severity, recommendation)
    )
    conn.commit()
    conn.close()

def is_malicious_in_db(target: str):
    conn = get_db()
    c = conn.execute("SELECT severity FROM malicious_targets WHERE target=?", (target,))
    row = c.fetchone()
    conn.close()
    return row[0] if row else None

def add_to_malicious_db(target, target_type, severity, source="auto", reason=None):
    conn = get_db()
    conn.execute(
        "INSERT OR REPLACE INTO malicious_targets (target, type, severity, added_at, source, reason) VALUES (?, ?, ?, ?, ?, ?)",
        (target, target_type, severity, datetime.utcnow().isoformat(), source, reason)
    )
    conn.commit()
    conn.close()

def detect_type(target: str) -> str:
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target):
        return "ip"
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", target):
        return "hash"
    return "domain"

# ── API Integration Helpers ──────────────────────────────────────────────────

def check_virustotal(target, target_type):
    key = get_setting("virustotal_key")
    if not key:
        return {"error": "No API key configured"}
    try:
        if target_type == "ip":
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{target}"
        elif target_type == "hash":
            url = f"https://www.virustotal.com/api/v3/files/{target}"
        else:
            url = f"https://www.virustotal.com/api/v3/domains/{target}"
        r = requests.get(url, headers={"x-apikey": key}, timeout=10)
        return r.json()
    except Exception as e:
        return {"error": str(e)}

def check_abuseipdb(target, target_type):
    if target_type != "ip":
        return {"error": "AbuseIPDB only supports IPs"}
    key = get_setting("abuseipdb_key")
    if not key:
        return {"error": "No API key configured"}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": target, "maxAgeInDays": 90, "verbose": True},
            timeout=10
        )
        return r.json()
    except Exception as e:
        return {"error": str(e)}

def check_shodan(target, target_type):
    if target_type != "ip":
        return {"error": "Shodan only supports IPs"}
    key = get_setting("shodan_key")
    if not key:
        return {"error": "No API key configured"}
    try:
        r = requests.get(
            f"https://api.shodan.io/shodan/host/{target}?key={key}",
            timeout=10
        )
        return r.json()
    except Exception as e:
        return {"error": str(e)}

def check_custom_sources(target):
    conn = get_db()
    c = conn.execute("SELECT name, endpoint, api_key, header_name, method FROM custom_sources WHERE enabled=1")
    sources = c.fetchall()
    conn.close()
    results = {}
    for name, endpoint, api_key, header_name, method in sources:
        try:
            url = endpoint.replace("{ip}", target).replace("{target}", target).replace("{hash}", target)
            headers = {}
            if api_key and header_name:
                headers[header_name] = api_key
            method = (method or "GET").upper()
            if method == "POST":
                headers["Content-Type"] = "application/json"
                r = requests.post(url, headers=headers, json={"query": "get_info", "hash": target}, timeout=10)
            else:
                r = requests.get(url, headers=headers, timeout=10)
            results[name] = r.json()
        except Exception as e:
            results[name] = {"error": str(e)}
    return results

def build_network_info(vt, abuse, shodan, target_type):
    if target_type == "hash":
        return {"country": "N/A", "organization": "N/A", "open_ports": []}
    country, organization, open_ports = "", "", []
    try:
        c = (abuse or {}).get("data", {}).get("countryCode") or ""
        if c: country = c
        o = (abuse or {}).get("data", {}).get("isp") or ""
        if o: organization = o
    except: pass
    try:
        ports = (shodan or {}).get("ports") or []
        if isinstance(ports, list): open_ports = ports
    except: pass
    if not country:
        try:
            c = (shodan or {}).get("country_code") or ""
            if c: country = c
        except: pass
    if not organization:
        try:
            o = (shodan or {}).get("org") or (shodan or {}).get("isp") or ""
            if o: organization = o
        except: pass
    if not country:
        try:
            c = (vt or {}).get("data", {}).get("attributes", {}).get("country") or ""
            if c: country = c
        except: pass
    if not organization:
        try:
            o = (vt or {}).get("data", {}).get("attributes", {}).get("as_owner") or ""
            if o: organization = o
        except: pass
    if not country: country = "unknown"
    if not organization: organization = "unknown"
    return {"country": country, "organization": organization, "open_ports": open_ports}

def backfill_network_info():
    conn = get_db()
    c = conn.execute("SELECT id, type, result FROM lookups")
    rows = c.fetchall()
    fixed = 0
    for rid, ttype, result_raw in rows:
        try:
            res = json.loads(result_raw)
        except:
            continue
        vt = res.get("virustotal", {})
        abuse = res.get("abuseipdb", {})
        shodan = res.get("shodan", {})
        new_ni = build_network_info(vt, abuse, shodan, ttype)
        old_ni = res.get("network_info", {}) or {}
        if new_ni != old_ni and new_ni.get("country") not in ("", "unknown", "N/A"):
            res["network_info"] = new_ni
            conn.execute("UPDATE lookups SET result=? WHERE id=?", (json.dumps(res), rid))
            fixed += 1
    conn.commit()
    conn.close()
    return fixed

ABUSE_CATEGORY_MITRE = {
    14: {"id": "T1595.001", "name": "Active Scanning: Scanning IP Blocks", "tactic": "Reconnaissance", "reason": "Reported for port scanning activity"},
    18: {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "reason": "Reported for brute-force login attempts"},
    5:  {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "reason": "Reported for FTP brute-force attempts"},
    22: {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "reason": "Reported for SSH brute-force attempts"},
    15: {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "reason": "Reported for hacking/exploitation activity"},
    21: {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "reason": "Reported for web application attacks"},
    16: {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "reason": "Reported for SQL injection attempts"},
    4:  {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact", "reason": "Reported for DDoS activity"},
    7:  {"id": "T1566", "name": "Phishing", "tactic": "Initial Access", "reason": "Reported for phishing activity"},
    9:  {"id": "T1090", "name": "Proxy", "tactic": "Command and Control", "reason": "Reported as an open proxy"},
    13: {"id": "T1090", "name": "Proxy", "tactic": "Command and Control", "reason": "Reported as a VPN exit node used for abuse"},
    20: {"id": "T1584", "name": "Compromise Infrastructure", "tactic": "Resource Development", "reason": "Reported as a previously exploited/compromised host"},
}

def map_mitre_techniques(vt, abuse, shodan, known_severity=None):
    techniques = {}
    def add(t):
        if t["id"] not in techniques:
            techniques[t["id"]] = dict(t)
        else:
            existing_reason = techniques[t["id"]]["reason"]
            if t["reason"] not in existing_reason:
                techniques[t["id"]]["reason"] = existing_reason + "; " + t["reason"]

    try:
        mal = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("malicious", 0)
        if mal > 0:
            add({"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control",
                 "reason": f"Flagged malicious by {mal} security vendor(s) on VirusTotal"})
    except: pass

    try:
        reports = abuse.get("data", {}).get("reports", []) or []
        seen_cats = set()
        for r in reports:
            for cat in r.get("categories", []) or []:
                seen_cats.add(cat)
        for cat in seen_cats:
            if cat in ABUSE_CATEGORY_MITRE:
                add(ABUSE_CATEGORY_MITRE[cat])
    except: pass

    try:
        vulns = shodan.get("vulns", {}) or {}
        if len(vulns) > 0:
            add({"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access",
                 "reason": f"{len(vulns)} known CVE(s) detected on exposed services"})
    except: pass

    try:
        ports = shodan.get("ports", []) or []
        risky = {23: "Telnet", 3389: "RDP", 445: "SMB", 1433: "MSSQL"}
        exposed = [f"{p}/{risky[p]}" for p in ports if p in risky]
        if exposed:
            add({"id": "T1133", "name": "External Remote Services", "tactic": "Initial Access",
                 "reason": "Exposed remote-access port(s): " + ", ".join(exposed)})
    except: pass

    if known_severity:
        add({"id": "T1584", "name": "Compromise Infrastructure", "tactic": "Resource Development",
             "reason": "Previously confirmed malicious infrastructure in local threat database"})

    return list(techniques.values())

def calculate_severity(vt_raw, abuse_raw, shodan_raw, target_type="ip"):
    score = 0
    malicious = 0
    abuse_confidence = 0
    try:
        stats = vt_raw.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        score += malicious * 15
        score += suspicious * 5
        rep = vt_raw.get("data", {}).get("attributes", {}).get("reputation", 0)
        if rep < -50: score += 15
    except: pass
    if target_type == "ip":
        try:
            abuse_confidence = abuse_raw.get("data", {}).get("abuseConfidenceScore", 0)
            is_whitelisted = abuse_raw.get("data", {}).get("isWhitelisted", False)
            if not is_whitelisted:
                score += abuse_confidence * 0.5
        except: pass
        try:
            vulns = shodan_raw.get("vulns", {})
            score += len(vulns) * 8
            ports = shodan_raw.get("ports", [])
            dangerous = [p for p in ports if p in [23, 3389, 445, 1433]]
            if malicious > 0 or abuse_confidence > 50:
                score += len(dangerous) * 3
        except: pass
    score = min(score, 100)
    if score >= 80: return "CRITICAL", "Block"
    elif score >= 50: return "HIGH", "Block"
    elif score >= 20: return "MEDIUM", "Investigate"
    else: return "LOW", "Monitor"

# ── Models ────────────────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    ip: Optional[str] = None
    target: Optional[str] = None

class MaliciousRequest(BaseModel):
    target: str
    type: Optional[str] = None
    severity: Optional[str] = "HIGH"
    reason: Optional[str] = None

class CustomSourceRequest(BaseModel):
    name: str
    endpoint: str
    api_key: Optional[str] = ""
    header_name: Optional[str] = "Authorization"
    method: Optional[str] = "GET"

class AdminSettingsRequest(BaseModel):
    virustotal_key: Optional[str] = ""
    abuseipdb_key: Optional[str] = ""
    shodan_key: Optional[str] = ""

class FeedbackRequest(BaseModel):
    lookup_id: int
    correct: bool

# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.on_event("startup")
def startup():
    init_db()
    try:
        n = backfill_network_info()
        print(f"[startup] backfilled network_info for {n} historical lookup(s)")
    except Exception as e:
        print(f"[startup] backfill skipped: {e}")

@app.post("/analyze/ip")
def analyze_ip(req: AnalyzeRequest):
    target = (req.ip or req.target or "").strip()
    if not target:
        raise HTTPException(400, "No target provided")

    target_type = detect_type(target)
    known_severity = is_malicious_in_db(target)

    vt = check_virustotal(target, target_type)
    abuse = check_abuseipdb(target, target_type)
    shodan = check_shodan(target, target_type)
    custom = check_custom_sources(target)

    severity, recommendation = calculate_severity(vt, abuse, shodan, target_type)

    if known_severity:
        severity = known_severity
        recommendation = "Block"

    if severity in ["HIGH", "CRITICAL"]:
        add_to_malicious_db(target, target_type, severity, source="auto")

    score = 0
    try:
        stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        score += malicious * 15
        score += suspicious * 5
        rep = vt.get("data", {}).get("attributes", {}).get("reputation", 0)
        if rep < -50: score += 15
    except:
        malicious = 0
    try:
        abuse_confidence = abuse.get("data", {}).get("abuseConfidenceScore", 0)
        is_whitelisted = abuse.get("data", {}).get("isWhitelisted", False)
        if not is_whitelisted:
            score += abuse_confidence * 0.5
    except:
        abuse_confidence = 0
    try:
        score += len(shodan.get("vulns", {})) * 8
    except: pass
    score = int(min(score, 100))

    indicators = []
    try:
        mal = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("malicious", 0)
        susp = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("suspicious", 0)
        if mal > 0: indicators.append(f"{mal} malicious detections on VirusTotal")
        if susp > 0 and mal == 0: indicators.append(f"{susp} suspicious detections on VirusTotal")
    except: pass
    try:
        conf = abuse.get("data", {}).get("abuseConfidenceScore", 0)
        whitelisted = abuse.get("data", {}).get("isWhitelisted", False)
        if conf > 50 and not whitelisted:
            indicators.append(f"{conf}% abuse confidence score")
        if whitelisted:
            indicators.append("IP is whitelisted — trusted source")
    except: pass
    try:
        vulns = list(shodan.get("vulns", {}).keys())
        if vulns: indicators.append(f"{len(vulns)} known CVEs detected")
    except: pass

    if known_severity:
        indicators.insert(0, "Known malicious target — in local blacklist")

    network_info = build_network_info(vt, abuse, shodan, target_type)
    mitre_techniques = map_mitre_techniques(vt, abuse, shodan, known_severity) if target_type != "hash" else []

    result = {
        "target": target,
        "type": target_type,
        "timestamp": datetime.utcnow().isoformat(),
        "source": "ThreatLens Intelligence",
        "severity": severity,
        "recommendation": recommendation,
        "auto_blocked": bool(known_severity) or severity in ["HIGH", "CRITICAL"],
        "threat_score": score,
        "indicators": indicators,
        "mitre_techniques": mitre_techniques,
        "virustotal": vt,
        "abuseipdb": abuse if target_type == "ip" else {"info": "Not applicable for hash"},
        "shodan": shodan if target_type == "ip" else {"info": "Not applicable for hash"},
        "custom_sources": custom,
        "network_info": network_info
    }

    save_lookup(target, target_type, result, severity, recommendation)
    return result

@app.post("/analyze/domain")
def analyze_domain(req: AnalyzeRequest):
    return analyze_ip(req)

@app.get("/history")
def get_history():
    conn = get_db()
    c = conn.execute("SELECT id, target, type, timestamp, severity, recommendation FROM lookups ORDER BY id DESC LIMIT 100")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "target": r[1], "type": r[2], "timestamp": r[3], "severity": r[4], "recommendation": r[5]} for r in rows]

@app.get("/history/{id}")
def get_lookup_detail(id: int):
    conn = get_db()
    c = conn.execute("SELECT result FROM lookups WHERE id=?", (id,))
    row = c.fetchone()
    conn.close()
    if not row: raise HTTPException(404, "Not found")
    return json.loads(row[0])

@app.get("/geo/{ip}")
def geo_lookup(ip: str):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", params={"fields": "status,lat,lon"}, timeout=5)
        return r.json()
    except Exception as e:
        return {"status": "fail", "message": str(e)}

def check_admin(key: Optional[str]):
    if key != ADMIN_SECRET:
        raise HTTPException(403, "Forbidden")

@app.get("/admin/settings")
def get_settings(x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    return {k: get_setting(k) for k in ["virustotal_key", "abuseipdb_key", "shodan_key"]}

@app.post("/admin/settings")
def save_settings(req: AdminSettingsRequest, x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    conn = get_db()
    for key, val in req.dict().items():
        if val: conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (key, val))
    conn.commit()
    conn.close()
    return {"status": "saved"}

@app.get("/admin/sources")
def get_sources(x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    conn = get_db()
    c = conn.execute("SELECT id, name, endpoint, header_name, method, enabled FROM custom_sources")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "name": r[1], "endpoint": r[2], "header_name": r[3], "method": r[4], "enabled": r[5]} for r in rows]

@app.post("/admin/sources")
def add_source(req: CustomSourceRequest, x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    conn = get_db()
    conn.execute("INSERT INTO custom_sources (name, endpoint, api_key, header_name, method) VALUES (?, ?, ?, ?, ?)",
                 (req.name, req.endpoint, req.api_key, req.header_name, req.method))
    conn.commit()
    conn.close()
    return {"status": "added"}

@app.delete("/admin/sources/{id}")
def delete_source(id: int, x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    conn = get_db()
    conn.execute("DELETE FROM custom_sources WHERE id=?", (id,))
    conn.commit()
    conn.close()
    return {"status": "deleted"}

@app.get("/admin/malicious")
def get_malicious(x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    conn = get_db()
    c = conn.execute("SELECT id, target, type, severity, added_at, source, reason FROM malicious_targets ORDER BY id DESC")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "target": r[1], "type": r[2], "severity": r[3], "added_at": r[4], "source": r[5], "reason": r[6]} for r in rows]

@app.post("/admin/malicious")
def add_malicious(req: MaliciousRequest, x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    target_type = req.type or detect_type(req.target)
    add_to_malicious_db(req.target, target_type, req.severity, source="manual", reason=req.reason)
    return {"status": "added", "target": req.target, "type": target_type}

@app.delete("/admin/malicious/{id}")
def delete_malicious(id: int, x_admin_key: Optional[str] = Header(None)):
    check_admin(x_admin_key)
    conn = get_db()
    conn.execute("DELETE FROM malicious_targets WHERE id=?", (id,))
    conn.commit()
    conn.close()
    return {"status": "deleted"}

@app.post("/feedback")
def submit_feedback(req: FeedbackRequest):
    conn = get_db()
    conn.execute("UPDATE lookups SET feedback=? WHERE id=?", ("correct" if req.correct else "wrong", req.lookup_id))
    conn.commit()
    conn.close()
    return {"status": "saved"}

@app.get("/stats")
def get_stats():
    conn = get_db()
    today = datetime.utcnow().strftime("%Y-%m-%d")
    
    c = conn.execute("SELECT COUNT(*) FROM lookups WHERE timestamp LIKE ?", (f"{today}%",))
    today_count = c.fetchone()[0]

    c = conn.execute("SELECT severity, COUNT(*) FROM lookups WHERE timestamp LIKE ? GROUP BY severity", (f"{today}%",))
    severity_today = dict(c.fetchall())

    c = conn.execute("SELECT severity, COUNT(*) FROM lookups GROUP BY severity")
    severity_total = dict(c.fetchall())

    try:
        c = conn.execute("SELECT feedback, COUNT(*) FROM lookups WHERE feedback IS NOT NULL GROUP BY feedback")
        feedback = dict(c.fetchall())
    except:
        feedback = {}

    c = conn.execute("SELECT target, severity, recommendation, timestamp FROM lookups ORDER BY id DESC LIMIT 5")
    recent = [{"target": r[0], "severity": r[1], "recommendation": r[2], "timestamp": r[3]} for r in c.fetchall()]

    correct = feedback.get("correct", 0)
    wrong = feedback.get("wrong", 0)
    total_feedback = correct + wrong
    accuracy = round((correct / total_feedback) * 100) if total_feedback > 0 else None

    country_data = {}
    try:
        c = conn.execute("SELECT result, severity, target, timestamp FROM lookups WHERE severity IN ('HIGH','CRITICAL') ORDER BY id DESC LIMIT 500")
        rows2 = c.fetchall()
        for row in rows2:
            try:
                res = json.loads(row[0])
                sev = row[1]
                target = row[2]
                ni = res.get("network_info", {})
                country = ni.get("country", "")
                if country and country not in ("unknown", "N/A", ""):
                    if country not in country_data:
                        country_data[country] = {"count": 0, "critical": 0, "high": 0, "ips": []}
                    country_data[country]["count"] += 1
                    if sev == "CRITICAL":
                        country_data[country]["critical"] += 1
                    else:
                        country_data[country]["high"] += 1
                    if len(country_data[country]["ips"]) < 5:
                        country_data[country]["ips"].append({"ip": target, "severity": sev})
            except: continue
    except: pass

    conn.close()

    return {
        "today_count": today_count,
        "severity_today": severity_today,
        "severity_total": severity_total,
        "accuracy": accuracy,
        "recent_lookups": recent,
        "country_data": country_data
    }