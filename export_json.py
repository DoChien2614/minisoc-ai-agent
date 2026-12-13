"""
export_json.py - Xuất dữ liệu từ soc.db ra các file JSON định dạng cũ (G5-06).

Dùng khi cần chạy lại các script đánh giá cũ (evaluate_agent.py, evaluate_baseline.py, ablation_study.py...)
trên dữ liệu do dịch vụ pipeline thu thập. Các file JSON hiện có được sao lưu vào backup_json/<thời điểm>/.

    python3 export_json.py                 # xuất toàn bộ sự cố đã đóng
    python3 export_json.py --hours 24      # chỉ sự cố bắt đầu trong 24 giờ gần nhất
"""
import argparse
import json
import shutil
import time
from datetime import datetime
from pathlib import Path

import soc_store as store

FILES = ["normalized_alerts.jsonl", "pipeline_stats.json", "incidents.json", "investigation_reports.json"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=0, help="chỉ xuất sự cố trong N giờ gần nhất (0 = tất cả)")
    ap.add_argument("--include-open", action="store_true", help="xuất cả sự cố đang mở")
    args = ap.parse_args()
    out = Path(__file__).resolve().parent
    since = int((time.time() - args.hours * 3600) * 1000) if args.hours else 0

    backup = out / "backup_json" / datetime.now().strftime("%Y%m%d-%H%M%S")
    for name in FILES:
        if (out / name).exists():
            backup.mkdir(parents=True, exist_ok=True)
            shutil.copy2(out / name, backup / name)

    conn = store.connect()
    where = "start_ms >= ?" + ("" if args.include_open else " AND status='closed'")
    incidents = list(reversed(store.load_incidents(conn, where=where, params=(since,))))
    ids = [i["incident_id"] for i in incidents]
    reports = [r for r in store.load_reports(conn, ids)]
    alert_ids = {a for i in incidents for a in i.get("alert_ids", [])}
    alerts = [a for a in store.load_alerts(conn, since_ms=since - 3600_000) if a["alert_id"] in alert_ids]

    with open(out / "normalized_alerts.jsonl", "w", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
    (out / "pipeline_stats.json").write_text(json.dumps(store.compat_stats(conn), ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "incidents.json").write_text(json.dumps(incidents, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "investigation_reports.json").write_text(json.dumps(reports, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[+] Đã xuất {len(incidents)} sự cố, {len(alerts)} alert, {len(reports)} báo cáo vào {out}")
    if backup.exists():
        print(f"[+] File JSON cũ đã sao lưu tại {backup}")


if __name__ == "__main__":
    main()
