import sys
import json
from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo

from wazuh_indexer_client import WazuhIndexerClient

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def detect_source(source):
    groups = source.get('rule', {}).get('groups', []) or []
    return 'suricata' if 'suricata' in groups else 'wazuh'


def normalize_alert(raw_alert):
    source = raw_alert['_source']
    normalized = {
        "alert_id": raw_alert.get('_id', ''),                       # MỚI: truy vết ngược về Wazuh Indexer
        "timestamp": source.get('timestamp', ''),
        "src_ip": "Unknown",
        "dest_ip": source.get('agent', {}).get('ip', 'Unknown'),
        "dest_port": 0,
        "signature_id": source.get('rule', {}).get('id', 'Unknown'),
        "protocol": source.get('data', {}).get('protocol', 'TCP'),
        "severity": source.get('rule', {}).get('level', 0),
        "rule_desc": source.get('rule', {}).get('description', ''),
        "agent_name": source.get('agent', {}).get('name', 'Unknown'),  # MỚI
        "source_type": detect_source(source)                          # MỚI: suricata | wazuh
    }
    if 'data' in source:
        data = source['data']
        normalized["src_ip"] = data.get('srcip', data.get('src_ip', 'Unknown'))
        normalized["dest_ip"] = data.get('dstip', data.get('dest_ip', normalized["dest_ip"]))
        normalized["protocol"] = data.get('proto', data.get('protocol', normalized["protocol"]))
        normalized["dest_port"] = safe_int(data.get('destport', data.get('dest_port', data.get('port', 0))))
        if 'alert' in data and 'signature_id' in data['alert']:
            normalized["signature_id"] = str(data['alert']['signature_id'])
    return normalized


def main():
    # Cách dùng: python3 run_live_grouping.py [số_phút]   (mặc định 120 phút; 3 ngày = 4320)
    minutes = int(sys.argv[1]) if len(sys.argv) > 1 else 120

    client = WazuhIndexerClient()
    alerts = client.get_recent_alerts(minutes=minutes)
    if not alerts:
        print(f"[-] Không có alert nào trong {minutes} phút gần nhất.")
        return

    normalized_alerts, dropped = [], []
    for raw in alerts:
        norm_alert = normalize_alert(raw)
        if norm_alert["src_ip"] != 'Unknown':
            normalized_alerts.append(norm_alert)
        else:
            dropped.append(norm_alert)

    with open('normalized_alerts.jsonl', 'w', encoding='utf-8') as f:
        for alert in normalized_alerts:
            f.write(json.dumps(alert, ensure_ascii=False) + '\n')

    # MỚI: Thống kê pipeline phục vụ Dashboard (biểu đồ alert thô vs alert hợp lệ vs incident)
    stats = {
        "generated_at": datetime.now(VN_TZ).strftime('%Y-%m-%d %H:%M:%S'),
        "query_window_minutes": minutes,
        "total_hits_in_indexer": client.last_total_hits,
        "fetched": len(alerts),
        "truncated": client.last_total_hits > len(alerts),
        "valid_alerts": len(normalized_alerts),
        "dropped_no_src_ip": len(dropped),
        "valid_by_source": dict(Counter(a["source_type"] for a in normalized_alerts)),
        "dropped_top_rules": [
            {"rule_desc": desc, "count": cnt}
            for desc, cnt in Counter(a["rule_desc"] for a in dropped).most_common(10)
        ]
    }
    with open('pipeline_stats.json', 'w', encoding='utf-8') as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)

    print(f"[+] Indexer có {stats['total_hits_in_indexer']} alerts, đã kéo về {stats['fetched']}.")
    if stats["truncated"]:
        print("[!] CẢNH BÁO: Số alert vượt giới hạn truy vấn, dữ liệu bị cắt bớt.")
    print(f"[+] Data Pipeline: {len(normalized_alerts)} alerts hợp lệ, loại bỏ {len(dropped)} alerts nội bộ (không có src_ip).")
    print("[+] Đã xuất: normalized_alerts.jsonl, pipeline_stats.json")


if __name__ == "__main__":
    main()
