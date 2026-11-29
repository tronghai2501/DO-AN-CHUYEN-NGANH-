import re
import json
import urllib.request
from datetime import datetime

from scanner import scan_network
from database import (
    save_devices,
    build_dashboard,
    block_device,
    trust_device,
    add_log
)

# ==============================================================================
# CẤU HÌNH LOCAL AI (OLLAMA OFFLINE - KHÔNG CẦN API KEY, KHÔNG LỘ DỮ LIỆU LAN)
# ==============================================================================
OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3.2"

# ==================== 5 @TOOL THỰC THI CỤC BỘ ====================

def tool_scan_lan_network() -> dict:
    """Quét chủ động mạng LAN (ARP + Port Scan + OS Fingerprinting) và chấm điểm CIS."""
    found = scan_network(deep_scan=True)
    save_devices(found)
    add_log("AI_TOOL_SCAN", f"AI Agent kích hoạt quét LAN, phát hiện {len(found)} thiết bị")
    return {"status": "success", "scanned_count": len(found), "devices": found}

def tool_get_cis_compliance_report() -> dict:
    """Lấy báo cáo tổng hợp điểm tuân thủ CIS và danh sách thiết bị rủi ro."""
    devices, _, _, total, known, unknown, blocked, high, avg_cis = build_dashboard()
    return {
        "total": total,
        "known": known,
        "unknown": unknown,
        "blocked": blocked,
        "high": high,
        "avg_cis": avg_cis,
        "devices": devices
    }

def tool_inspect_device_cis(target_ip_or_mac: str) -> dict:
    """Kiểm tra chi tiết 10 tiêu chí CIS Benchmarks (PASS/FAIL) của một IP hoặc MAC."""
    devices, *_ = build_dashboard()
    target = target_ip_or_mac.strip().upper()
    for d in devices:
        if d["ip"].upper() == target or d["mac"].upper() == target:
            return d
    return None

def tool_isolate_malicious_device(mac_address: str) -> dict:
    """Cô lập thiết bị nguy hiểm vào danh sách chặn (Blacklist) theo chuẩn CIS-12.1."""
    block_device(mac_address)
    add_log("AI_TOOL_BLOCK", f"AI Agent tự động chặn thiết bị vi phạm: {mac_address}")
    return {"status": "blocked", "mac": mac_address}

def generate_remediation_commands(device: dict) -> str:
    """Sinh câu lệnh khắc phục kỹ thuật (Bash / PowerShell) dựa trên các cổng và rule CIS bị FAIL."""
    ports = {p["port"] for p in device.get("parsed_ports", [])}
    cmds = []
    if 23 in ports:
        cmds.append("`sudo systemctl stop telnet.socket && sudo systemctl disable telnet.socket` *(Tắt Telnet - CIS-2.3.1)*")
    if 21 in ports:
        cmds.append("`sudo systemctl stop vsftpd && sudo apt remove vsftpd -y` *(Gỡ bỏ FTP - CIS-2.2.9)*")
    if 445 in ports or 139 in ports:
        cmds.append("`Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force` *(Vô hiệu hóa SMBv1 - CIS-WIN-2.3.10)*")
    if 3389 in ports:
        cmds.append("`Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1` *(Bật NLA cho RDP - CIS-WIN-18.9.65)*")
    if 3306 in ports:
        cmds.append("`sudo sed -i 's/0.0.0.0/127.0.0.1/g' /etc/mysql/mysql.conf.d/mysqld.cnf && sudo systemctl restart mysql` *(Khóa cổng MySQL - CIS-DB-4.1)*")
    if device.get("status") != "Known":
        cmds.append(f"Xác minh chủ sở hữu hoặc đưa MAC `{device['mac']}` vào **Blacklist** trên Switch Port Security *(CIS-1.1 / CIS-12.1)*.")
    return "\n".join([f"    • {c}" for c in cmds]) if cmds else "    • Không cần thực thi lệnh vá lỗi bổ sung."

def try_local_ollama(prompt: str, context_summary: str) -> str:
    """Thử kết nối Ollama chạy local trên máy (nếu người dùng có bật Ollama)."""
    try:
        system_prompt = (
            "Bạn là LAN Guard AI Security Agent chuyên đánh giá an toàn mạng nội bộ theo chuẩn CIS Benchmarks. "
            "Chỉ sử dụng dữ liệu thực tế được cung cấp dưới đây để trả lời ngắn gọn, chuyên nghiệp bằng tiếng Việt:\n"
            f"{context_summary}\n\nCâu hỏi của quản trị viên: {prompt}"
        )
        req = urllib.request.Request(
            OLLAMA_URL,
            data=json.dumps({"model": OLLAMA_MODEL, "prompt": system_prompt, "stream": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("response"):
                return data["response"].strip()
    except Exception:
        return None
    return None

# ==============================================================================
# HÀM ĐIỀU PHỐI CHÍNH (LOCAL REACT SECURITY AGENT - ZERO API KEY)
# ==============================================================================

def ask_security_agent(prompt: str) -> str:
    q = prompt.lower().strip()
    executed_tools = []

    # 1. Nhận diện ý định QUÉT MẠNG (Reasoning -> Action: tool_scan_lan_network)
    if any(k in q for k in ["quét", "scan", "rà soát lại", "cập nhật mạng"]):
        scan_res = tool_scan_lan_network()
        executed_tools.append(f"tool_scan_lan_network() ➔ tìm thấy {scan_res['scanned_count']} thiết bị")

    # Trích xuất IP hoặc MAC từ câu hỏi nếu có
    ip_match = re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", prompt)
    mac_match = re.search(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", prompt)
    target_id = ip_match.group(0) if ip_match else (mac_match.group(0).replace("-", ":").upper() if mac_match else None)

    # 2. Nhận diện ý định CHẶN / BLOCK THIẾT BỊ (Reasoning -> Action: tool_isolate_malicious_device)
    if any(k in q for k in ["chặn", "block", "cô lập", "khóa"]) and target_id:
        dev = tool_inspect_device_cis(target_id)
        if dev:
            tool_isolate_malicious_device(dev["mac"])
            executed_tools.append(f"tool_inspect_device_cis('{target_id}')")
            executed_tools.append(f"tool_isolate_malicious_device('{dev['mac']}')")
            badge = f"⚙️ **[Agent Reasoning & Action]:** `{' ➔ '.join(executed_tools)}`\n\n"
            return (
                badge +
                f"🛡️ **[Đã thực thi cô lập thiết bị vi phạm]**\n"
                f"- **Đối tượng:** `{dev['ip']}` (`{dev['mac']}`)\n"
                f"- **Hành động:** Đã đưa vào danh sách **Blacklist** và ghi nhận nhật ký tuân thủ **CIS-12.1**.\n"
                f"- **Lưu ý:** Bạn có thể tải lại trang (F5) để cập nhật trạng thái **Blocked** trên bảng giám sát."
            )

    # 3. Nhận diện ý định SOI CHI TIẾT 1 THIẾT BỊ THEO IP / MAC (Action: tool_inspect_device_cis)
    if target_id:
        dev = tool_inspect_device_cis(target_id)
        if dev:
            executed_tools.append(f"tool_inspect_device_cis('{target_id}')")
            failed_rules = [r for r in dev["cis_audit"] if r["status"] == "FAIL"]
            failed_text = "\n".join(
                [f"  + **[{r['rule_id']}]** {r['title']}: {r['evidence']}" for r in failed_rules]
            ) or "  + Thiết bị đạt chuẩn 10/10 tiêu chí CIS đã kiểm tra."

            remediation_cmds = generate_remediation_commands(dev)
            badge = f"⚙️ **[Agent Reasoning & Action]:** `{' ➔ '.join(executed_tools)}`\n\n"
            return (
                badge +
                f"🔍 **[Kết quả kiểm toán CIS Benchmarks cho `{dev['ip']}`]**\n"
                f"- **Định danh:** MAC `{dev['mac']}` | Vendor: **{dev['vendor']}** | OS: **{dev.get('os_guess')}**\n"
                f"- **Điểm tuân thủ CIS:** **{dev['cis_score']}%** (Mức rủi ro: **{dev['risk_level']}**)\n"
                f"- **Các tiêu chí CIS bị vi phạm (FAIL):**\n{failed_text}\n"
                f"- **Lệnh kỹ thuật khuyến nghị khắc phục (Remediation):**\n{remediation_cmds}"
            )
        else:
            return f"⚠️ Không tìm thấy thiết bị có địa chỉ `{target_id}` trong cơ sở dữ liệu mạng LAN hiện tại."

    # 4. Báo cáo tổng quan toàn mạng & Gọi Ollama Local nếu đang bật (Action: tool_get_cis_compliance_report)
    summary_data = tool_get_cis_compliance_report()
    executed_tools.append("tool_get_cis_compliance_report()")

    total = summary_data["total"]
    known = summary_data["known"]
    unknown = summary_data["unknown"]
    blocked = summary_data["blocked"]
    high = summary_data["high"]
    avg_cis = summary_data["avg_cis"]
    devices = summary_data["devices"]

    context_str = (
        f"Tổng thiết bị: {total}, Tin cậy: {known}, Chưa xác thực: {unknown}, Đã chặn: {blocked}, "
        f"Rủi ro cao: {high}, Điểm CIS trung bình: {avg_cis}%. "
        f"Danh sách thiết bị: " + ", ".join([f"{d['ip']} (CIS {d['cis_score']}%, {d['status']})" for d in devices[:6]])
    )

    # Nếu người dùng hỏi câu mở rộng và máy có bật Ollama local thì để Ollama trả lời dựa trên context nội bộ
    if not any(k in q for k in ["quét", "scan", "tổng quan", "báo cáo", "rủi ro"]):
        ollama_reply = try_local_ollama(prompt, context_str)
        if ollama_reply:
            return f"🔒 **[Local Ollama AI + @tool Context]:** `{' ➔ '.join(executed_tools)}`\n\n{ollama_reply}"

    # Sắp xếp tìm thiết bị có điểm CIS thấp nhất để cảnh báo ưu tiên
    sorted_devs = sorted(devices, key=lambda x: x["cis_score"])
    badge = f"⚙️ **[Agent Reasoning & Action]:** `{' ➔ '.join(executed_tools)}`\n\n"

    report = (
        badge +
        f"🛡️ **[Báo cáo đánh giá an toàn mạng LAN theo chuẩn CIS]**\n"
        f"- **Quy mô mạng nội bộ:** **{total}** thiết bị (Tin cậy: **{known}** | Chưa xác thực: **{unknown}** | Đã chặn: **{blocked}**).\n"
        f"- **Điểm tuân thủ CIS trung bình:** **{avg_cis}%** (Có **{high}** thiết bị ở mức rủi ro Cao).\n"
    )

    if sorted_devs and sorted_devs[0]["cis_score"] < 100:
        worst = sorted_devs[0]
        report += (
            f"- **Thiết bị cần ưu tiên xử lý nhất:** `{worst['ip']}` (`{worst['mac']}`) — Chỉ đạt **{worst['cis_score']}% CIS**.\n"
            f"  + **Lỗi ghi nhận:** {worst['cis_summary']}\n"
            f"  + **Gợi ý thao tác:** Gõ *\"Kiểm tra lỗi CIS của {worst['ip']}\"* để xem câu lệnh vá lỗi chi tiết hoặc *\"Chặn {worst['ip']}\"* để cô lập."
        )
    else:
        report += "- **Đánh giá:** Toàn bộ thiết bị trong mạng LAN đều đang tuân thủ tốt các tiêu chí CIS Benchmarks."

    return report