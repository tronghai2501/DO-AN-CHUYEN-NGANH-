import subprocess
import re
import socket
from concurrent.futures import ThreadPoolExecutor

CIS_MONITORED_PORTS = {
    21: ("FTP", "High", "CIS 2.2.9 - Giao thức truyền tệp không mã hóa"),
    22: ("SSH", "Low", "CIS 5.2 - Cần kiểm tra cấu hình Root Login & Key Auth"),
    23: ("Telnet", "Critical", "CIS 2.3.1 - Dịch vụ Telnet truyền plaintext cực kỳ nguy hiểm"),
    25: ("SMTP", "Medium", "CIS 2.2.15 - Dịch vụ Mail Server cần cấu hình relay an toàn"),
    53: ("DNS", "Low", "CIS 2.2.8 - Dịch vụ phân giải tên miền"),
    80: ("HTTP", "Medium", "CIS 4.8 - Giao thức Web không mã hóa TLS/SSL"),
    135: ("MS-RPC", "Medium", "CIS Windows 18.9 - Cổng RPC cần giới hạn truy cập nội bộ"),
    139: ("NetBIOS", "High", "CIS Windows 2.3.11 - NetBIOS dễ bị khai thác rò rỉ thông tin"),
    443: ("HTTPS", "Low", "Giao thức Web có mã hóa TLS"),
    445: ("SMB", "High", "CIS Windows 2.3.10 - Nguy cơ khai thác EternalBlue / Ransomware"),
    1433: ("MSSQL", "High", "CIS Database - Cổng cơ sở dữ liệu mở trực tiếp ra LAN"),
    3306: ("MySQL", "High", "CIS Database - Cổng MySQL mở trực tiếp ra LAN"),
    3389: ("RDP", "High", "CIS Windows 18.9.65 - Remote Desktop cần giới hạn NLA & Firewall"),
    5900: ("VNC", "High", "CIS 2.2 - Dịch vụ điều khiển từ xa thiếu mã hóa mạnh"),
    8080: ("HTTP-Proxy", "Medium", "Cổng dịch vụ Web phụ / Quản trị")
}

def is_bad_ip(ip):
    return (
        ip.startswith("169.254") or
        ip.startswith("224.") or
        ip.startswith("239.") or
        ip.startswith("255.") or
        ip == "127.0.0.1" or
        ip.endswith(".255")
    )

def guess_vendor(mac):
    prefix = mac[:8].upper()
    vendors = {
        "B4:0C:25": "Palo Alto Networks",
        "00:50:56": "VMware Virtual NIC",
        "00:0C:29": "VMware Workstation",
        "08:00:27": "Oracle VirtualBox",
        "00:04:A5": "Cisco Systems",
        "70:CF:49": "Apple Inc.",
        "60:45:2E": "Intel Corporate",
        "8C:F8:C5": "Intel Corporate",
        "DC:A6:32": "Raspberry Pi",
        "F4:F5:D8": "Google Inc.",
        "00:1A:2B": "Ayecom / Router",
        "DE:AD:BE": "Unknown / Spoofed MAC"
    }
    return vendors.get(prefix, "Unknown")

def check_single_port(ip, port, timeout=0.35):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                service, severity, note = CIS_MONITORED_PORTS[port]
                return {
                    "port": port,
                    "service": service,
                    "severity": severity,
                    "note": note
                }
    except Exception:
        pass
    return None

def scan_ports_for_host(ip):
    open_ports = []
    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = [executor.submit(check_single_port, ip, p) for p in CIS_MONITORED_PORTS.keys()]
        for f in futures:
            res = f.result()
            if res:
                open_ports.append(res)
    return sorted(open_ports, key=lambda x: x["port"])

def fingerprint_os(open_ports, vendor):
    ports = {p["port"] for p in open_ports}
    if 445 in ports or 3389 in ports or 135 in ports:
        return "Windows OS"
    if 22 in ports and 445 not in ports:
        return "Linux / Unix OS"
    if "Apple" in vendor:
        return "macOS / iOS"
    if "Cisco" in vendor or "Palo Alto" in vendor:
        return "Network Appliance"
    return "Generic / IoT Device"

def scan_network(deep_scan=True):
    devices = []
    try:
        result = subprocess.check_output("arp -a", encoding="utf-8", errors="ignore")
        pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{11,17})"
        matches = re.findall(pattern, result)

        seen_macs = set()
        for ip, mac in matches:
            if is_bad_ip(ip):
                continue
            clean_mac = mac.replace("-", ":").upper()
            if clean_mac in ["FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"] or clean_mac in seen_macs:
                continue
            seen_macs.add(clean_mac)

            vendor = guess_vendor(clean_mac)
            open_ports = scan_ports_for_host(ip) if deep_scan else []
            os_guess = fingerprint_os(open_ports, vendor)

            devices.append({
                "ip": ip,
                "mac": clean_mac,
                "vendor": vendor,
                "os_guess": os_guess,
                "open_ports": open_ports
            })
        return devices
    except Exception as e:
        print("SCAN ERROR:", e)
        return []