import os
import re
import glob
import json
import sys
import pandas as pd
from datetime import datetime, timedelta
from typing import Optional
from langchain_core.tools import tool
from wazuh_indexer_client import WazuhIndexerClient
from threat_intel import ThreatIntelClient

# Khởi tạo các client dùng chung
wazuh_client = WazuhIndexerClient()
ti_client = ThreatIntelClient()

# Danh sách các dịch vụ nền Ubuntu desktop/OS gây nhiễu khi truy vấn syslog tổng quát
NOISY_SERVICES = {
    "dbus-daemon", "ubuntu-appindicators@ubuntu.com", "gdm-password]",
    "gdm-session-worker]", "gnome-shell", "snapd", "systemd-resolved",
    "networkmanager", "avahi-daemon", "acpid", "colord", "rtkit-daemon",
    "wpa_supplicant", "cron", "health_monitor", "spice-vdagent",
    "packagekit", "fwupdmgr", "polkitd", "anacron", "systemd"
}


def get_local_tz_offset() -> str:
    """Lấy múi giờ thực tế từ normalized_alerts.jsonl để tránh lệch UTC (+07:00)."""
    if os.path.exists("normalized_alerts.jsonl"):
        try:
            with open("normalized_alerts.jsonl", "r", encoding="utf-8") as f:
                first_line = f.readline().strip()
                if first_line:
                    ts = json.loads(first_line).get("timestamp", "")
                    dt = pd.to_datetime(ts)
                    if dt.tzinfo is not None:
                        offset = dt.strftime("%z")
                        return f"{offset[:3]}:{offset[3:]}"
        except Exception:
            pass
    return "+07:00"


def sanitize_log_text(text: str, max_len: int = 500) -> str:
    """Task G4-08: Làm sạch ký tự điều khiển và giới hạn độ dài từng dòng log."""
    if not text:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text))
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "... [TRUNCATED]"
    return cleaned


# ==============================================================================
# TASK G4-05: THREAT INTELLIGENCE (Tích hợp check_abuseipdb)
# ==============================================================================
@tool
def check_abuseipdb(ip: str) -> str:
    """
    Tra cứu điểm uy tín độc hại (Abuse Confidence Score) và lịch sử báo cáo của địa chỉ IP từ Threat Intelligence.
    Đầu vào:
      - ip: Địa chỉ IP nguồn cần kiểm tra độ nguy hiểm.
    Đầu ra: Chuỗi JSON chứa điểm tin cậy độc hại, tổng số báo cáo, quốc gia và nhà cung cấp mạng.
    """
    result = ti_client.check_ip(ip)
    return json.dumps(result, ensure_ascii=False, indent=2)


# ==============================================================================
# TASK G4-06: ASSET CONTEXT (Xây asset inventory và tool check_asset(ip))
# ==============================================================================
@tool
def check_asset(ip: str) -> str:
    """
    Tra cứu thông tin tài sản trong hệ thống theo địa chỉ IP từ file assets.json.
    Đầu vào:
      - ip: Địa chỉ IP của máy cần kiểm tra.
    Đầu ra: Chuỗi JSON chứa hostname, role, criticality_level và criticality_score.
    """
    asset_file = "assets.json"
    if not os.path.exists(asset_file):
        return json.dumps({
            "error": f"Không tìm thấy file cấu hình tài sản {asset_file}",
            "ip": ip
        }, ensure_ascii=False)

    try:
        with open(asset_file, "r", encoding="utf-8") as f:
            assets = json.load(f)
    except Exception as e:
        return json.dumps({
            "error": f"Lỗi đọc file {asset_file}: {str(e)}",
            "ip": ip
        }, ensure_ascii=False)

    is_known_asset = ip in assets
    asset_info = assets.get(ip, assets.get("default", {}))

    result = {
        "ip": ip,
        "in_inventory": is_known_asset,
        "hostname": asset_info.get("hostname", "Unknown"),
        "role": asset_info.get("role", "Standard Endpoint"),
        "criticality_level": asset_info.get("criticality_level", "Low"),
        "criticality_score": float(asset_info.get("criticality_score", 5.0))
    }
    return json.dumps(result, ensure_ascii=False, indent=2)


# ==============================================================================
# TASK G4-03: AGENT TOOL (Truy vấn raw log từ /var/log/remote/ & OpenSearch)
# ==============================================================================
def _read_remote_syslog_files(ip: str, service: Optional[str], dt_start: datetime, dt_end: datetime) -> tuple[list, list]:
    """Đọc trực tiếp file log thô do Rsyslog lưu trữ tại /var/log/remote/<ip>/<service>/<YYYY-MM-DD>.log."""
    base_dir = f"/var/log/remote/{ip}"
    if not os.path.exists(base_dir):
        return [], []

    dates = sorted(list({
        dt_start.strftime("%Y-%m-%d"),
        dt_end.strftime("%Y-%m-%d")
    }))

    matched_lines = []
    perm_errors = []
    for d_str in dates:
        year = d_str[:4]
        if service:
            pattern = os.path.join(base_dir, f"*{service}*", f"{d_str}.log")
        else:
            pattern = os.path.join(base_dir, "*", f"{d_str}.log")

        for filepath in glob.glob(pattern):
            svc_name = os.path.basename(os.path.dirname(filepath))
            # Lọc bỏ các dịch vụ nền desktop/OS nếu không được yêu cầu cụ thể
            if not service and svc_name.lower() in NOISY_SERVICES:
                continue

            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if len(line) < 16:
                            continue
                        try:
                            ts_part = " ".join(line[:15].split())
                            line_dt = datetime.strptime(f"{year} {ts_part}", "%Y %b %d %H:%M:%S")
                            if dt_start <= line_dt <= dt_end:
                                matched_lines.append({
                                    "timestamp": line_dt.strftime("%Y-%m-%d %H:%M:%S"),
                                    "service": svc_name,
                                    "raw_line": sanitize_log_text(line)
                                })
                        except ValueError:
                            continue
            except PermissionError:
                perm_errors.append(filepath)
                continue

    matched_lines.sort(key=lambda x: x["timestamp"])
    return matched_lines, perm_errors


@tool
def query_rsyslog(
    ip: str,
    service: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    margin_minutes: int = 2
) -> str:
    """
    Truy vấn raw log hệ thống (rsyslog, auth.log, sshd, syslog) theo IP, dịch vụ và khoảng thời gian.
    Đầu vào:
      - ip: Địa chỉ IP máy chủ cần kiểm tra log (ưu tiên IP nạn nhân, ví dụ '10.0.0.10').
      - service: Tên dịch vụ cần lọc (ví dụ: 'sshd', 'sudo', 'vsftpd' (log FTP), 'demo-web' (log ứng dụng web dạng JSON: đăng nhập, tìm kiếm, upload, ping, đọc file - kèm kết quả), 'demo-web-access' (access log web)). Để trống nếu lấy tất cả.
      - start_time: Thời điểm bắt đầu sự cố (YYYY-MM-DD HH:MM:SS).
      - end_time: Thời điểm kết thúc sự cố (YYYY-MM-DD HH:MM:SS).
      - margin_minutes: Độ mở rộng biên thời gian trước/sau sự cố (mặc định 2 phút, tối đa 5 phút).
    Đầu ra: Chuỗi JSON chứa toàn bộ cảnh báo host từ Wazuh và toàn bộ raw log từ Rsyslog trong khung thời gian.
    """
    try:
        tz_offset = get_local_tz_offset()
        safe_margin = min(max(1, int(margin_minutes)), 5)

        if start_time and end_time:
            clean_start = str(start_time).strip(" ,")
            clean_end = str(end_time).strip(" ,")
            dt_start = pd.to_datetime(clean_start).to_pydatetime() - timedelta(minutes=safe_margin)
            dt_end = pd.to_datetime(clean_end).to_pydatetime() + timedelta(minutes=safe_margin)
            time_range = {
                "gte": dt_start.strftime("%Y-%m-%dT%H:%M:%S") + tz_offset,
                "lte": dt_end.strftime("%Y-%m-%dT%H:%M:%S") + tz_offset
            }
        else:
            dt_end = datetime.now()
            dt_start = dt_end - timedelta(minutes=safe_margin * 6)
            time_range = {
                "gte": f"now-{safe_margin * 6}m",
                "lte": "now"
            }

        # 1. Đọc trực tiếp toàn bộ log khớp từ kho lưu trữ Rsyslog (/var/log/remote/)
        raw_syslog_lines, perm_errors = _read_remote_syslog_files(ip, service, dt_start, dt_end)

        # 2. Truy vấn bổ sung từ OpenSearch (các host event đã được Wazuh decode)
        query = {
            "query": {
                "bool": {
                    "must": [{"range": {"timestamp": time_range}}],
                    "should": [
                        {"match_phrase": {"agent.ip": ip}},
                        {"match_phrase": {"data.srcip": ip}},
                        {"match_phrase": {"data.dstip": ip}},
                        {"match_phrase": {"full_log": ip}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "size": 200,
            "sort": [{"timestamp": {"order": "asc"}}]
        }

        response = wazuh_client.client.search(body=query, index="wazuh-alerts-*")
        hits = response.get("hits", {}).get("hits", [])

        host_alerts = []
        for hit in hits:
            src = hit.get("_source", {})
            location = str(src.get("location", "")).lower()
            data = src.get("data", {})

            if "suricata" in location or "alert" in data:
                continue

            rule = src.get("rule", {})
            predecoder = src.get("predecoder", {})
            prog_name = predecoder.get("program_name", src.get("decoder", {}).get("name", "system"))
            desc = rule.get("description", "")
            full_log = src.get("full_log", "")

            if service:
                s_lower = service.lower()
                if s_lower not in str(prog_name).lower() and s_lower not in desc.lower() and s_lower not in full_log.lower():
                    continue

            host_alerts.append({
                "timestamp": src.get("timestamp"),
                "host_ip": src.get("agent", {}).get("ip"),
                "host_name": src.get("agent", {}).get("name"),
                "service": prog_name,
                "src_ip": data.get("srcip", data.get("src_ip")),
                "dst_user": data.get("dstuser", data.get("user")),
                "rule_id": rule.get("id"),
                "severity": rule.get("level"),
                "description": desc,
                "raw_log": sanitize_log_text(full_log)
            })

        # Lấy toàn bộ bằng chứng (trần bảo vệ 100 dòng raw syslog và 50 host alerts để chống tràn bộ nhớ)
        output = {
            "query_ip": ip,
            "service_filter": service,
            "time_window": time_range,
            "total_wazuh_host_alerts": len(host_alerts),
            "total_raw_syslog_lines": len(raw_syslog_lines),
            "wazuh_host_alerts": host_alerts[:50],
            "raw_syslog_samples": raw_syslog_lines[:100],
            "permission_warnings": perm_errors
        }
        return json.dumps(output, ensure_ascii=False, indent=2)

    except Exception as e:
        return json.dumps({"error": f"Lỗi khi truy vấn rsyslog: {str(e)}"}, ensure_ascii=False)


# ==============================================================================
# TASK G4-04: AGENT TOOL (Truy vấn network evidence từ Suricata)
# ==============================================================================
@tool
def query_suricata(
    ip: str,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    margin_minutes: int = 2
) -> str:
    """
    Truy vấn bằng chứng mạng (network evidence: flow, alert, event) từ Suricata quanh thời điểm sự cố.
    Đầu vào:
      - ip: Địa chỉ IP cần kiểm tra (IP nguồn hoặc IP đích của kết nối mạng).
      - start_time: Thời điểm bắt đầu sự cố (YYYY-MM-DD HH:MM:SS).
      - end_time: Thời điểm kết thúc sự cố (YYYY-MM-DD HH:MM:SS).
      - margin_minutes: Độ mở rộng biên thời gian quanh sự cố (mặc định 2 phút, tối đa 5 phút).
    Đầu ra: Chuỗi JSON chứa danh sách các network event/alert có cấu trúc.
    """
    try:
        tz_offset = get_local_tz_offset()
        safe_margin = min(max(1, int(margin_minutes)), 5)

        if start_time and end_time:
            clean_start = str(start_time).strip(" ,")
            clean_end = str(end_time).strip(" ,")
            dt_start = pd.to_datetime(clean_start) - timedelta(minutes=safe_margin)
            dt_end = pd.to_datetime(clean_end) + timedelta(minutes=safe_margin)
            time_range = {
                "gte": dt_start.strftime("%Y-%m-%dT%H:%M:%S") + tz_offset,
                "lte": dt_end.strftime("%Y-%m-%dT%H:%M:%S") + tz_offset
            }
        else:
            time_range = {
                "gte": f"now-{safe_margin * 6}m",
                "lte": "now"
            }

        query = {
            "query": {
                "bool": {
                    "must": [{"range": {"timestamp": time_range}}],
                    "should": [
                        {"match_phrase": {"data.src_ip": ip}},
                        {"match_phrase": {"data.dest_ip": ip}},
                        {"match_phrase": {"data.srcip": ip}},
                        {"match_phrase": {"data.dstip": ip}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "size": 200,
            "sort": [{"timestamp": {"order": "asc"}}]
        }

        response = wazuh_client.client.search(body=query, index="wazuh-alerts-*")
        hits = response.get("hits", {}).get("hits", [])

        network_evidences = []
        for hit in hits:
            src = hit.get("_source", {})
            location = str(src.get("location", "")).lower()
            data = src.get("data", {})

            if "suricata" not in location and "alert" not in data:
                continue

            alert_info = data.get("alert", {})
            rule = src.get("rule", {})

            network_evidences.append({
                "timestamp": src.get("timestamp"),
                "event_type": data.get("event_type", "alert"),
                "src_ip": data.get("src_ip", data.get("srcip")),
                "src_port": int(data.get("src_port") or data.get("srcport") or 0),
                "dest_ip": data.get("dest_ip", data.get("dstip")),
                "dest_port": int(data.get("dest_port") or data.get("destport") or 0),
                "proto": data.get("proto", data.get("protocol")),
                "signature_id": alert_info.get("signature_id", rule.get("id")),
                "signature": sanitize_log_text(alert_info.get("signature", rule.get("description"))),
                "category": alert_info.get("category", "Network Event"),
                "severity": int(alert_info.get("severity") or rule.get("level") or 0)
            })

        output = {
            "query_ip": ip,
            "time_window": time_range,
            "total_matched": len(network_evidences),
            "network_evidences": network_evidences[:50]
        }
        return json.dumps(output, ensure_ascii=False, indent=2)

    except Exception as e:
        return json.dumps({"error": f"Lỗi khi truy vấn Suricata: {str(e)}"}, ensure_ascii=False)


# Danh sách đủ 4 công cụ xuất ra cho AI Agent sử dụng
AGENT_TOOLS = [check_abuseipdb, check_asset, query_rsyslog, query_suricata]


# ==============================================================================
# CHƯƠNG TRÌNH KIỂM THỬ ĐỘNG (ĐỌC TRỰC TIẾP TỪ INCIDENTS.JSON)
# ==============================================================================
if __name__ == "__main__":
    incidents_path = "incidents.json"
    if not os.path.exists(incidents_path):
        print(f"[-] Không tìm thấy file '{incidents_path}'. Hãy chạy 'python3 run_dbscan.py' trước.")
        sys.exit(1)

    with open(incidents_path, "r", encoding="utf-8") as f:
        incidents = json.load(f)

    if not incidents:
        print(f"[-] File '{incidents_path}' không có dữ liệu sự cố nào.")
        sys.exit(1)

    inc = incidents[0]
    inc_id = inc.get("incident_id")
    src_ip = inc.get("src_ip")
    dest_ips = inc.get("dest_ips", [])
    start_t = inc.get("start_time")
    end_t = inc.get("end_time")

    if not src_ip or not dest_ips:
        print("[-] Sự cố thiếu thông tin src_ip hoặc dest_ips.")
        sys.exit(1)

    dest_ip = dest_ips[0]

    print("=" * 75)
    print(f"KIỂM THỬ ĐỦ 4 TOOL TRÊN SỰ CỐ THỰC TẾ: {inc_id}")
    print(f" + Attacker IP : {src_ip}")
    print(f" + Target IP   : {dest_ip}")
    print(f" + Time Range  : {start_t} -> {end_t}")
    print("=" * 75)

    print(f"\n[1] KẾT QUẢ TOOL G4-05: check_abuseipdb(ip='{src_ip}')")
    print(check_abuseipdb.invoke({"ip": src_ip}))

    print(f"\n[2] KẾT QUẢ TOOL G4-06: check_asset(ip='{dest_ip}')")
    print(check_asset.invoke({"ip": dest_ip}))

    print(f"\n[3] KẾT QUẢ TOOL G4-04: query_suricata(ip='{src_ip}')")
    print(query_suricata.invoke({
        "ip": src_ip,
        "start_time": start_t,
        "end_time": end_t
    }))

    print(f"\n[4] KẾT QUẢ TOOL G4-03: query_rsyslog(ip='{dest_ip}')")
    print(query_rsyslog.invoke({
        "ip": dest_ip,
        "start_time": start_t,
        "end_time": end_t
    }))
