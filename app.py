from flask import Flask, render_template, request, redirect, url_for, session, send_file, jsonify
from functools import wraps
import csv
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter

from database import (
    init_db, add_log, get_logs, get_history, save_devices, build_dashboard,
    trust_device, untrust_device, block_device, unblock_device
)
from scanner import scan_network
from agent import ask_security_agent

app = Flask(__name__)
app.secret_key = "super_secret_lan_guard_key"

init_db()

def auth(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrap

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        u = request.form.get("u") or request.form.get("username")
        p = request.form.get("p") or request.form.get("password")

        if u == "admin" and p in ["123", "123456", "admin"]:
            session["user"] = "admin"
            add_log("LOGIN", "Admin đăng nhập hệ thống")
            return redirect(url_for("home"))
        error = "Sai tài khoản hoặc mật khẩu"

    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    add_log("LOGOUT", "Admin đăng xuất hệ thống")
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
@auth
def home():
    devices, trusted, blacklist, total, known, unknown, blocked, high, avg_cis = build_dashboard()
    logs = get_logs(8)
    return render_template(
        "index.html",
        username=session["user"],
        devices=devices,
        trusted=trusted,
        blacklist=blacklist,
        total=total,
        known=known,
        unknown=unknown,
        blocked=blocked,
        high=high,
        avg_cis=avg_cis,
        logs=logs
    )

@app.route("/scan", methods=["POST"])
@auth
def scan():
    found = scan_network(deep_scan=True)
    save_devices(found)
    add_log("SCAN", f"Quét mạng & Audit CIS phát hiện {len(found)} thiết bị")
    return redirect(url_for("home"))

@app.route("/auto_scan", methods=["POST"])
@auth
def auto_scan():
    found = scan_network(deep_scan=True)
    save_devices(found)
    add_log("AUTO_SCAN", f"Tự động quét & Audit CIS phát hiện {len(found)} thiết bị")
    return jsonify({"ok": True, "count": len(found)})

@app.route("/simulate_attack", methods=["POST"])
@auth
def simulate_attack():
    fake_devices = [
        {
            "ip": "192.168.1.240",
            "mac": "DE:AD:BE:EF:00:01",
            "vendor": "Unknown / Spoofed MAC",
            "os_guess": "Linux / Unix OS",
            "open_ports": [
                {"port": 23, "service": "Telnet", "severity": "Critical", "note": "CIS 2.3.1"},
                {"port": 21, "service": "FTP", "severity": "High", "note": "CIS 2.2.9"}
            ]
        },
        {
            "ip": "192.168.1.241",
            "mac": "DE:AD:BE:EF:00:02",
            "vendor": "Unknown / Spoofed MAC",
            "os_guess": "Windows OS",
            "open_ports": [
                {"port": 445, "service": "SMB", "severity": "High", "note": "CIS Windows 2.3.10"},
                {"port": 3389, "service": "RDP", "severity": "High", "note": "CIS Windows 18.9.65"}
            ]
        }
    ]
    save_devices(fake_devices)
    add_log("ATTACK_SIM", "Mô phỏng xâm nhập: phát hiện 2 thiết bị lạ mở cổng Telnet/SMB/RDP vi phạm CIS")
    return redirect(url_for("home"))

@app.route("/trust/<mac>", methods=["POST"])
@auth
def trust(mac):
    trust_device(mac)
    add_log("TRUST", f"Đã đánh dấu tin cậy thiết bị {mac}")
    return redirect(url_for("home"))

@app.route("/untrust/<mac>", methods=["POST"])
@auth
def untrust(mac):
    untrust_device(mac)
    add_log("UNTRUST", f"Đã gỡ thiết bị tin cậy {mac}")
    return redirect(url_for("home"))

@app.route("/block/<mac>", methods=["POST"])
@auth
def block(mac):
    block_device(mac)
    add_log("BLOCK", f"Đã chặn thiết bị {mac}")
    return redirect(url_for("home"))

@app.route("/unblock/<mac>", methods=["POST"])
@auth
def unblock(mac):
    unblock_device(mac)
    add_log("UNBLOCK", f"Đã mở chặn thiết bị {mac}")
    return redirect(url_for("home"))

@app.route("/trusted")
@auth
def trusted():
    devices, trusted_devs, blacklist, total, known, unknown, blocked, high, avg_cis = build_dashboard()
    return render_template("trusted.html", rows=trusted_devs)

@app.route("/blacklist")
@auth
def blacklist():
    devices, trusted_devs, blacklist_devs, total, known, unknown, blocked, high, avg_cis = build_dashboard()
    return render_template("blacklist.html", rows=blacklist_devs)

@app.route("/history")
@auth
def history():
    rows = get_history()
    return render_template("history.html", rows=rows)

@app.route("/activity")
@auth
def activity():
    logs = get_logs(100)
    return render_template("activity.html", rows=logs)

@app.route("/api/device/<mac>/cis", methods=["GET"])
@auth
def device_cis_detail(mac):
    devices, *_ = build_dashboard()
    target = mac.replace("-", ":").upper()
    for d in devices:
        if d["mac"].upper() == target:
            return jsonify({
                "ip": d["ip"],
                "mac": d["mac"],
                "os_guess": d.get("os_guess"),
                "cis_score": d["cis_score"],
                "risk_level": d["risk_level"],
                "open_ports": d.get("parsed_ports", []),
                "cis_audit": d["cis_audit"]
            })
    return jsonify({"error": "Device not found"}), 404

@app.route("/export")
@auth
def export():
    devices, *_ = build_dashboard()
    file = "lan_report.csv"

    with open(file, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["IP", "MAC", "Vendor", "OS Guess", "Status", "CIS Score (%)", "Risk Level", "CIS Violations", "Last Seen"])
        for d in devices:
            w.writerow([
                d.get("ip"), d.get("mac"), d.get("vendor"), d.get("os_guess"),
                d.get("status"), d.get("cis_score"), d.get("risk_level"),
                d.get("cis_summary"), d.get("last_seen")
            ])

    add_log("EXPORT_CSV", "Xuất báo cáo tuân thủ CIS dạng CSV")
    return send_file(file, as_attachment=True)

@app.route("/export_pdf")
@auth
def export_pdf():
    devices, trusted, blacklist, total, known, unknown, blocked, high, avg_cis = build_dashboard()
    file = "lan_report.pdf"

    c = canvas.Canvas(file, pagesize=letter)
    y = 750

    c.setFont("Helvetica-Bold", 15)
    c.drawString(40, y, "LAN GUARD ENTERPRISE - CIS BENCHMARKS AUDIT REPORT")
    y -= 25

    c.setFont("Helvetica", 11)
    c.drawString(40, y, f"Total: {total} | Known: {known} | Unknown: {unknown} | Blocked: {blocked} | Avg CIS Score: {avg_cis}%")
    y -= 25

    for d in devices:
        line = f"{d.get('ip')} | {d.get('mac')} | {d.get('os_guess')} | {d.get('status')} | CIS: {d.get('cis_score')}% ({d.get('risk_level')})"
        c.drawString(40, y, line[:98])
        y -= 18
        if y < 60:
            c.showPage()
            y = 750

    c.save()
    add_log("EXPORT_PDF", "Xuất báo cáo tuân thủ CIS dạng PDF")
    return send_file(file, as_attachment=True)

@app.route("/api/ai_chat", methods=["POST"])
@auth
def ai_chat():
    try:
        data = request.get_json()
        user_message = data.get("message", "")
        if not user_message:
            return jsonify({"reply": "Vui lòng nhập câu hỏi của bạn."})

        reply = ask_security_agent(user_message)
        return jsonify({"reply": reply})
    except Exception as e:
        return jsonify({"reply": f"Lỗi AI Agent: {str(e)}"})

if __name__ == "__main__":
    app.run(debug=True, port=5001)