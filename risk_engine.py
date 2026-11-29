import json

CIS_BENCHMARK_RULES = [
    {
        "rule_id": "CIS-1.1",
        "title": "Kiểm soát & Định danh tài sản phần cứng (Asset Inventory)",
        "level": "Level 1",
        "weight": 20,
        "remediation": "Xác minh chủ sở hữu thiết bị, đưa vào danh sách Trusted hoặc cô lập vào VLAN khách."
    },
    {
        "rule_id": "CIS-1.4",
        "title": "Xác thực nhà cung cấp phần cứng (OUI/MAC Vendor Validation)",
        "level": "Level 1",
        "weight": 10,
        "remediation": "Kiểm tra dấu hiệu giả mạo MAC (MAC Spoofing) hoặc bật tính năng MAC Randomization."
    },
    {
        "rule_id": "CIS-2.3.1",
        "title": "Vô hiệu hóa dịch vụ Telnet không mã hóa (Port 23)",
        "level": "Level 1",
        "weight": 15,
        "remediation": "Tắt dịch vụ telnetd/Telnet Server và chuyển sang sử dụng SSHv2."
    },
    {
        "rule_id": "CIS-2.2.9",
        "title": "Vô hiệu hóa dịch vụ FTP truyền dữ liệu dạng rõ (Port 21)",
        "level": "Level 1",
        "weight": 10,
        "remediation": "Gỡ bỏ vsftpd/IIS FTP hoặc thay thế bằng SFTP/FTPS có mã hóa TLS."
    },
    {
        "rule_id": "CIS-4.8",
        "title": "Hạn chế dịch vụ HTTP không mã hóa (Port 80)",
        "level": "Level 1",
        "weight": 8,
        "remediation": "Cấu hình chuyển hướng toàn bộ HTTP (80) sang HTTPS (443) với chứng chỉ TLS."
    },
    {
        "rule_id": "CIS-WIN-2.3.10",
        "title": "Giới hạn giao thức chia sẻ tệp SMB/NetBIOS (Port 139, 445)",
        "level": "Level 1",
        "weight": 12,
        "remediation": "Vô hiệu hóa SMBv1, bật SMB Signing và chặn port 445 từ các phân mạng không tin cậy."
    },
    {
        "rule_id": "CIS-WIN-18.9.65",
        "title": "Bảo vệ dịch vụ Remote Desktop RDP (Port 3389)",
        "level": "Level 1",
        "weight": 10,
        "remediation": "Bật Network Level Authentication (NLA) và giới hạn IP được phép kết nối RDP qua Firewall."
    },
    {
        "rule_id": "CIS-DB-4.1",
        "title": "Không phơi bày cổng Cơ sở dữ liệu trực tiếp ra mạng LAN (3306/1433)",
        "level": "Level 2",
        "weight": 10,
        "remediation": "Cấu hình bind-address = 127.0.0.1 hoặc chỉ cho phép IP máy chủ ứng dụng kết nối."
    },
    {
        "rule_id": "CIS-12.1",
        "title": "Tuân thủ danh sách kiểm soát truy cập (Blacklist Enforcement)",
        "level": "Level 1",
        "weight": 25,
        "remediation": "Chặn địa chỉ MAC trên Switch Port Security / DHCP Snooping ngay lập tức."
    },
    {
        "rule_id": "CIS-9.2",
        "title": "Giảm thiểu bề mặt tấn công - Giới hạn số lượng cổng mở (Attack Surface)",
        "level": "Level 2",
        "weight": 10,
        "remediation": "Rà soát và tắt các tiến trình lắng nghe (listening services) không cần thiết bằng netstat/ss."
    }
]

def evaluate_cis_compliance(device):
    status = device.get("status", "Unknown")
    vendor = device.get("vendor", "Unknown")
    mac = device.get("mac", "Unknown")
    open_ports_raw = device.get("open_ports", [])

    if isinstance(open_ports_raw, str):
        try:
            open_ports = json.loads(open_ports_raw)
        except Exception:
            open_ports = []
    else:
        open_ports = open_ports_raw or []

    port_numbers = {p["port"] for p in open_ports}

    audit_details = []
    total_weight = sum(r["weight"] for r in CIS_BENCHMARK_RULES)
    passed_weight = 0
    failed_reasons = []

    for rule in CIS_BENCHMARK_RULES:
        rid = rule["rule_id"]
        passed = True
        evidence = "Tuân thủ tiêu chuẩn"

        if rid == "CIS-1.1":
            if status != "Known":
                passed = False
                evidence = f"Trạng thái thiết bị là '{status}', chưa nằm trong danh mục Trusted Assets."
        elif rid == "CIS-1.4":
            if vendor == "Unknown" or "Spoofed" in vendor or mac.startswith(("02:", "06:", "0A:", "0E:", "DE:AD")):
                passed = False
                evidence = f"OUI MAC ({mac[:8]}) không xác định hoặc có dấu hiệu giả mạo/ngẫu nhiên."
        elif rid == "CIS-2.3.1":
            if 23 in port_numbers:
                passed = False
                evidence = "Phát hiện cổng 23 (Telnet) đang mở trên mạng LAN."
        elif rid == "CIS-2.2.9":
            if 21 in port_numbers:
                passed = False
                evidence = "Phát hiện cổng 21 (FTP) đang mở trên mạng LAN."
        elif rid == "CIS-4.8":
            if 80 in port_numbers and 443 not in port_numbers:
                passed = False
                evidence = "Chỉ mở cổng 80 (HTTP), thiếu cổng 443 (HTTPS)."
        elif rid == "CIS-WIN-2.3.10":
            if 445 in port_numbers or 139 in port_numbers:
                passed = False
                evidence = "Phát hiện cổng SMB/NetBIOS (139/445) đang lắng nghe."
        elif rid == "CIS-WIN-18.9.65":
            if 3389 in port_numbers:
                passed = False
                evidence = "Phát hiện cổng Remote Desktop (3389) mở ra toàn mạng LAN."
        elif rid == "CIS-DB-4.1":
            if 3306 in port_numbers or 1433 in port_numbers:
                passed = False
                evidence = "Phát hiện cổng Database (MySQL/MSSQL) mở ra mạng LAN."
        elif rid == "CIS-12.1":
            if status == "Blocked":
                passed = False
                evidence = "Thiết bị nằm trong danh sách Blacklist vi phạm chính sách an ninh."
        elif rid == "CIS-9.2":
            if len(port_numbers) >= 4:
                passed = False
                evidence = f"Phát hiện {len(port_numbers)} cổng dịch vụ mở đồng thời ({sorted(list(port_numbers))})."

        if passed:
            passed_weight += rule["weight"]
        else:
            failed_reasons.append(f"[{rid}] {rule['title']}")

        audit_details.append({
            "rule_id": rid,
            "title": rule["title"],
            "level": rule["level"],
            "status": "PASS" if passed else "FAIL",
            "evidence": evidence,
            "remediation": rule["remediation"] if not passed else "Không cần hành động"
        })

    cis_score = round((passed_weight / total_weight) * 100, 1)
    risk_score = round(100 - cis_score)

    if status == "Blocked" or cis_score < 50:
        risk_level = "High"
    elif cis_score < 80:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    summary = "; ".join(failed_reasons) if failed_reasons else "Đạt chuẩn tuân thủ CIS Benchmarks"
    return cis_score, risk_score, risk_level, summary, audit_details