import sqlite3
import json
from risk_engine import evaluate_cis_compliance

DB_NAME = "device_monitor.db"

def get_connection():
    conn = sqlite3.connect(DB_NAME, timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS devices(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT,
        mac TEXT UNIQUE,
        vendor TEXT,
        os_guess TEXT DEFAULT 'Unknown',
        open_ports TEXT DEFAULT '[]',
        last_seen TEXT
    )
    """)

    try:
        cur.execute("ALTER TABLE devices ADD COLUMN os_guess TEXT DEFAULT 'Unknown'")
    except sqlite3.OperationalError:
        pass
    try:
        cur.execute("ALTER TABLE devices ADD COLUMN open_ports TEXT DEFAULT '[]'")
    except sqlite3.OperationalError:
        pass

    cur.execute("""
    CREATE TABLE IF NOT EXISTS trusted_devices(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT UNIQUE,
        vendor TEXT,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS blacklist_devices(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT UNIQUE,
        vendor TEXT,
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS scan_history(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_time TEXT,
        total INTEGER,
        known INTEGER,
        unknown INTEGER,
        high INTEGER,
        avg_cis_score REAL DEFAULT 0
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS activity_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_time TEXT,
        event_type TEXT,
        description TEXT
    )
    """)

    conn.commit()
    conn.close()

def normalize_mac(mac):
    return str(mac).replace("-", ":").upper().strip()

def add_log(event_type, description):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO activity_logs(event_time,event_type,description)
    VALUES(datetime('now','localtime'),?,?)
    """, (event_type, description))
    conn.commit()
    conn.close()

def get_logs(limit=50):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = cur.fetchall()
    conn.close()
    return rows

def save_devices(devices):
    conn = get_connection()
    cur = conn.cursor()

    for d in devices:
        mac = normalize_mac(d.get("mac", "Unknown"))
        ip = d.get("ip", "Unknown")
        vendor = d.get("vendor", "Unknown")
        os_guess = d.get("os_guess", "Unknown")
        open_ports = json.dumps(d.get("open_ports", []), ensure_ascii=False)

        if mac in ["UNKNOWN", "", "NONE"]:
            continue

        cur.execute("""
        INSERT INTO devices(ip, mac, vendor, os_guess, open_ports, last_seen)
        VALUES(?, ?, ?, ?, ?, datetime('now','localtime'))
        ON CONFLICT(mac) DO UPDATE SET
            ip=excluded.ip,
            vendor=excluded.vendor,
            os_guess=excluded.os_guess,
            open_ports=excluded.open_ports,
            last_seen=datetime('now','localtime')
        """, (ip, mac, vendor, os_guess, open_ports))

    conn.commit()
    conn.close()
    save_history()

def get_all_devices():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM devices ORDER BY last_seen DESC")
    rows = cur.fetchall()
    conn.close()
    return rows

def get_device_by_mac(mac):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM devices WHERE UPPER(mac)=?", (normalize_mac(mac),))
    row = cur.fetchone()
    conn.close()
    return row

def trust_device(mac, vendor="Unknown"):
    mac = normalize_mac(mac)
    dev = get_device_by_mac(mac)
    if dev:
        vendor = dev["vendor"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM blacklist_devices WHERE mac=?", (mac,))
    cur.execute("""
    INSERT OR IGNORE INTO trusted_devices(mac,vendor,created_at)
    VALUES(?,?,datetime('now','localtime'))
    """, (mac, vendor))
    conn.commit()
    conn.close()

def untrust_device(mac):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM trusted_devices WHERE mac=?", (normalize_mac(mac),))
    conn.commit()
    conn.close()

def get_trusted():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM trusted_devices ORDER BY id DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def block_device(mac, vendor="Unknown"):
    mac = normalize_mac(mac)
    dev = get_device_by_mac(mac)
    if dev:
        vendor = dev["vendor"]
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM trusted_devices WHERE mac=?", (mac,))
    cur.execute("""
    INSERT OR IGNORE INTO blacklist_devices(mac,vendor,created_at)
    VALUES(?,?,datetime('now','localtime'))
    """, (mac, vendor))
    conn.commit()
    conn.close()

def unblock_device(mac):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM blacklist_devices WHERE mac=?", (normalize_mac(mac),))
    conn.commit()
    conn.close()

def get_black():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM blacklist_devices ORDER BY id DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows

def build_dashboard():
    devices = [dict(r) for r in get_all_devices()]
    trusted_rows = get_trusted()
    blacklist_rows = get_black()

    trusted_macs = {normalize_mac(r["mac"]) for r in trusted_rows}
    blacklist_macs = {normalize_mac(r["mac"]) for r in blacklist_rows}

    total = len(devices)
    known = 0
    unknown = 0
    blocked = 0
    high = 0
    total_cis_score = 0.0

    for d in devices:
        mac = normalize_mac(d["mac"])
        if mac in blacklist_macs:
            d["status"] = "Blocked"
            blocked += 1
        elif mac in trusted_macs:
            d["status"] = "Known"
            known += 1
        else:
            d["status"] = "Unknown"
            unknown += 1

        try:
            d["parsed_ports"] = json.loads(d.get("open_ports") or "[]")
        except Exception:
            d["parsed_ports"] = []

        cis_score, risk_score, risk_level, summary, audit_details = evaluate_cis_compliance(d)
        d["cis_score"] = cis_score
        d["risk_score"] = risk_score
        d["risk_level"] = risk_level
        d["cis_summary"] = summary
        d["cis_audit"] = audit_details

        total_cis_score += cis_score
        if risk_level == "High":
            high += 1

    avg_cis = round(total_cis_score / total, 1) if total > 0 else 100.0
    return devices, trusted_rows, blacklist_rows, total, known, unknown, blocked, high, avg_cis

def save_history():
    devices, trusted, blacklist, total, known, unknown, blocked, high, avg_cis = build_dashboard()
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO scan_history(scan_time,total,known,unknown,high,avg_cis_score)
    VALUES(datetime('now','localtime'),?,?,?,?,?)
    """, (total, known, unknown, high, avg_cis))
    conn.commit()
    conn.close()

def get_history():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_history ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()
    return rows