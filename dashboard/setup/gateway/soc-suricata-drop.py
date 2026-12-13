#!/usr/bin/python3
# /var/ossec/active-response/bin/soc-suricata-drop.py  (Gateway, root:wazuh, quyền 750)
# Wazuh Active Response (G5-05) cho cảnh báo Suricata: chặn IP nguồn trên Gateway, tự gỡ khi hết timeout.
# Lý do cần script riêng: firewall-drop có sẵn của Wazuh đọc trường "srcip", còn cảnh báo Suricata (eve.json)
# dùng trường "src_ip" nên firewall-drop không lấy được IP.
# Giao thức Wazuh 4.x: nhận JSON qua stdin ("add"/"delete"), với "add" gửi "check_keys" rồi chờ "continue"/"abort".
import ipaddress
import json
import os
import subprocess
import time
import sys
from datetime import datetime

LOG_FILE = "/var/ossec/logs/active-responses.log"
IPT = ["/usr/sbin/iptables", "-w", "10"]   # -w: chờ khóa xtables nếu tiến trình khác đang dùng iptables
CHAIN = "SOC_AUTO"
STATE_FILE = "/var/lib/soc-block/auto"   # thời điểm chặn, để Dashboard hiển thị (dùng chung với soc-block status)
PROTECTED = [ipaddress.ip_network(n) for n in ("10.0.0.0/24", "172.16.10.0/24", "127.0.0.0/8", "0.0.0.0/8", "192.168.100.1/32")]
NAME = sys.argv[0]


def log(msg):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{datetime.now():%Y/%m/%d %H:%M:%S} {NAME}: {msg}\n")
    except OSError:
        pass


def read_json_line():
    line = sys.stdin.readline()
    return json.loads(line) if line.strip() else {}


def ipt(*args):
    return subprocess.run([*IPT, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def ensure_chain():
    if ipt("-n", "-L", CHAIN) != 0:
        ipt("-N", CHAIN)
    for base in ("INPUT", "FORWARD"):
        if ipt("-C", base, "-j", CHAIN) != 0:
            ipt("-I", base, "1", "-j", CHAIN)


def save_time(ip, add):
    """Ghi/xóa thời điểm chặn của IP trong STATE_FILE (dòng: '<ip> <epoch>')."""
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        lines = []
        if os.path.exists(STATE_FILE):
            with open(STATE_FILE) as f:
                lines = [l for l in f if l.split(" ")[0] != ip]
        if add:
            lines.append(f"{ip} {int(time.time())}\n")
        with open(STATE_FILE, "w") as f:
            f.writelines(lines)
    except OSError:
        pass


def main():
    msg = read_json_line()
    command = msg.get("command")
    alert = (msg.get("parameters") or {}).get("alert") or {}
    data = alert.get("data") or {}
    src = data.get("src_ip") or data.get("srcip")
    if command not in ("add", "delete") or not src:
        log(f"Bo qua: command={command} src_ip={src}")
        return
    try:
        ip = ipaddress.ip_address(src)
    except ValueError:
        log(f"IP khong hop le: {src}")
        return
    if ip.version != 4 or any(ip in n for n in PROTECTED):
        log(f"Tu choi chan IP thuoc dai duoc bao ve: {ip}")
        return

    if command == "add":
        # Báo cho Wazuh khóa định danh lần chặn này (để không chặn trùng và để gỡ đúng khi hết timeout)
        print(json.dumps({"version": 1, "origin": {"name": NAME, "module": "active-response"},
                          "command": "check_keys", "parameters": {"keys": [str(ip)]}}))
        sys.stdout.flush()
        reply = read_json_line()
        if reply.get("command") != "continue":
            log(f"Wazuh yeu cau abort (IP {ip} dang bi chan)")
            return
        ensure_chain()
        if ipt("-C", CHAIN, "-s", str(ip), "-j", "DROP") != 0:
            ipt("-A", CHAIN, "-s", str(ip), "-j", "DROP")
        save_time(str(ip), add=True)
        log(f"Da chan {ip} (rule {alert.get('rule', {}).get('id')}: {alert.get('rule', {}).get('description')})")
    else:
        while ipt("-C", CHAIN, "-s", str(ip), "-j", "DROP") == 0:
            if ipt("-D", CHAIN, "-s", str(ip), "-j", "DROP") != 0:
                break
        save_time(str(ip), add=False)
        log(f"Het timeout, da go chan {ip}")


if __name__ == "__main__":
    main()
