"""
response.py - Chặn IP trên Gateway theo quyết định của chuyên viên SOC (G5-04, Human-in-the-loop).

Luồng: Dashboard (nút "Phê duyệt chặn") -> execute_block(ip) -> SSH (paramiko) từ SOC Core tới
socblock@10.0.0.1 -> forced command /usr/local/sbin/soc-gate -> sudo /usr/local/sbin/soc-block block <IP>
-> iptables -A SOC_BLOCK -s <IP> -j DROP (chain SOC_BLOCK gắn vào INPUT và FORWARD của Gateway).

An toàn nhiều lớp:
  - SOC Core chỉ gửi được 3 lệnh: "block <IP>", "unblock <IP>", "list" (forced command trên Gateway).
  - User socblock chỉ được sudo đúng 1 script soc-block; không có mật khẩu, không có shell tương tác.
  - Từ chối chặn dải được bảo vệ (mạng nội bộ, mạng quản trị, loopback, chính Gateway) ở cả 2 phía.
  - Chỉ tin Gateway có host key trong ~/.ssh/known_hosts (RejectPolicy, chống giả mạo Gateway).

Chế độ (biến môi trường MINISOC_RESPONSE_MODE):
  auto (mặc định): có khóa ~/.ssh/minisoc_gateway -> "ssh" (chặn thật); chưa có -> "dry-run"
  ssh / dry-run   : ép chế độ

Kiểm thử bằng dòng lệnh (chạy bằng đúng user chạy Dashboard, trong thư mục dashboard):
  python3 response.py list
  python3 response.py block 203.0.113.99
  python3 response.py unblock 203.0.113.99
  python3 response.py status                 # IP đang bị chặn: chuyên viên (SOC_BLOCK) và tự động (SOC_AUTO)
  python3 response.py unblock-auto <IP>      # gỡ sớm chặn tự động của Wazuh Active Response
"""
import ipaddress
import json
import os
import sys
from pathlib import Path

GATEWAY_HOST = os.getenv("MINISOC_GATEWAY_HOST", "10.0.0.1")
GATEWAY_USER = os.getenv("MINISOC_GATEWAY_USER", "socblock")
GATEWAY_PORT = int(os.getenv("MINISOC_GATEWAY_PORT", "22"))
KEY_FILE = Path(os.getenv("MINISOC_GATEWAY_KEY", "~/.ssh/minisoc_gateway")).expanduser()
KNOWN_HOSTS = Path("~/.ssh/known_hosts").expanduser()
PROTECTED = [ipaddress.ip_network(n) for n in
             ("10.0.0.0/24", "172.16.10.0/24", "127.0.0.0/8", "0.0.0.0/8", "192.168.100.1/32")]


def response_mode() -> str:
    mode = os.getenv("MINISOC_RESPONSE_MODE", "auto").strip().lower()
    if mode in ("ssh", "dry-run"):
        return mode
    return "ssh" if KEY_FILE.exists() else "dry-run"


def block_command(ip: str) -> str:
    return f"iptables -A SOC_BLOCK -s {ip} -j DROP"


def _check_ip(ip: str) -> str:
    addr = ipaddress.ip_address(str(ip).strip())
    if addr.version != 4:
        raise ValueError("Chỉ hỗ trợ IPv4")
    if any(addr in net for net in PROTECTED):
        raise ValueError(f"{addr} thuộc dải được bảo vệ (mạng nội bộ / quản trị / Gateway), không chặn")
    return str(addr)


def _ssh(command: str):
    """Chạy 1 lệnh trên Gateway qua SSH, trả về (mã thoát, stdout, stderr)."""
    import paramiko  # nhập muộn: chế độ dry-run / mô phỏng không cần paramiko
    client = paramiko.SSHClient()
    client.load_host_keys(str(KNOWN_HOSTS))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(GATEWAY_HOST, port=GATEWAY_PORT, username=GATEWAY_USER, key_filename=str(KEY_FILE), timeout=8,
                       banner_timeout=8, auth_timeout=8, allow_agent=False, look_for_keys=False)
        _, stdout, stderr = client.exec_command(command, timeout=15)
        code = stdout.channel.recv_exit_status()
        return code, stdout.read().decode(errors="replace").strip(), stderr.read().decode(errors="replace").strip()
    finally:
        client.close()


def _result(executed, mode, ip, message, output="", action="block"):
    cmd = {"block": block_command(ip), "unblock": f"iptables -D SOC_BLOCK -s {ip} -j DROP",
           "unblock-auto": f"iptables -D SOC_AUTO -s {ip} -j DROP"}.get(action, "")
    return {"executed": executed, "mode": mode, "target": f"Gateway {GATEWAY_HOST}",
            "command": cmd if mode != "rejected" else "", "message": message, "output": output}


def _run(action: str, ip: str, force_dry_run=False) -> dict:
    try:
        ip = _check_ip(ip)
    except ValueError as e:
        return _result(False, "rejected", str(ip), f"Không thực thi: {e}", action=action)
    mode = "dry-run" if force_dry_run else response_mode()
    if mode == "dry-run":
        why = "chế độ mô phỏng" if force_dry_run else f"chưa có khóa {KEY_FILE} hoặc MINISOC_RESPONSE_MODE=dry-run"
        return _result(False, "dry-run", ip, f"Dry-run ({why}): quyết định được ghi nhận, không thực thi trên Gateway.", action=action)
    try:
        code, out, err = _ssh(f"{action} {ip}")
    except Exception as e:  # lỗi mạng, khóa, host key...
        return _result(False, "ssh-error", ip, f"Không kết nối hoặc không thực thi được trên Gateway: {type(e).__name__}: {e}", action=action)
    if code == 0:
        messages = {"BLOCKED": "Đã chặn IP trên Gateway.", "ALREADY_BLOCKED": "IP đã bị chuyên viên chặn từ trước trên Gateway.",
                    "UNBLOCKED": "Đã gỡ chặn IP trên Gateway.", "NOT_BLOCKED": "IP hiện không bị chặn (có thể đã tự hết hạn)."}
        return _result(True, "ssh", ip, messages.get(out.split(" ")[0], "Gateway đã thực thi lệnh."), out, action=action)
    return _result(False, "ssh-error", ip, f"Gateway từ chối lệnh (mã {code}): {err or out}", out, action=action)


def execute_block(ip: str, incident_id: str = "", force_dry_run: bool = False) -> dict:
    return _run("block", ip, force_dry_run)


def unblock_ip(ip: str, auto: bool = False, force_dry_run: bool = False) -> dict:
    """Gỡ chặn: auto=False -> chặn do chuyên viên (SOC_BLOCK); auto=True -> chặn tự động của Wazuh AR (SOC_AUTO)."""
    return _run("unblock-auto" if auto else "unblock", ip, force_dry_run)


def gateway_status() -> dict:
    """Danh sách IP đang bị chặn trên Gateway (đọc trực tiếp iptables qua lệnh 'status').
    Trả về {"ok": bool, "manual": [{"ip", "since"}], "auto": [...], "error": str|None}."""
    out = {"ok": False, "manual": [], "auto": [], "error": None}
    if response_mode() != "ssh":
        out["error"] = "dry-run"
        return out
    try:
        code, stdout, stderr = _ssh("status")
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out
    if code != 0 or not stdout.strip().endswith("OK"):
        out["error"] = f"mã {code}: {stderr or stdout}"[:300]
        return out
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] in ("MANUAL", "AUTO"):
            since = int(parts[2]) if parts[2].isdigit() else None
            out["manual" if parts[0] == "MANUAL" else "auto"].append({"ip": parts[1], "since": since})
    out["ok"] = True
    return out


def list_blocked() -> str:
    code, out, err = _ssh("list")
    return out if code == 0 else f"Lỗi (mã {code}): {err}"


if __name__ == "__main__":
    args = sys.argv[1:]
    if args == ["list"]:
        print(list_blocked())
    elif args == ["status"]:
        print(json.dumps(gateway_status(), ensure_ascii=False, indent=2))
    elif len(args) == 2 and args[0] in ("block", "unblock", "unblock-auto"):
        res = execute_block(args[1]) if args[0] == "block" else unblock_ip(args[1], auto=args[0] == "unblock-auto")
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res["executed"] else 1)
    else:
        print(f"Chế độ hiện tại: {response_mode()}  (Gateway {GATEWAY_USER}@{GATEWAY_HOST}, khóa {KEY_FILE})")
        print("Cách dùng: python3 response.py list | status | block <IPv4> | unblock <IPv4> | unblock-auto <IPv4>")
