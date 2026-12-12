#!/usr/bin/env python3
"""
cic_relabel.py - (chạy trên SOC CORE) tạo bộ "NHÃN HIỆU CHỈNH" cho alert CIC-IDS2017 Thursday.

Lý do: file CSV nhãn của CIC chỉ gán "Infiltration" cho 36 luồng, trong khi lịch tấn công CIC công bố
(https://www.unb.ca/cic/datasets/ids-2017.html, Thursday afternoon, giờ địa phương UTC-3) có các giai đoạn:
  R1  Meta exploit Win Vista   14:19-14:21 và 14:33-14:35  Kali 205.174.165.73 <-> Vista 192.168.10.8
  R2  Cool disk - MAC          14:53-15:00                 Kali 205.174.165.73 <-> MAC   192.168.10.25
  R3  Dropbox download, bước 1 15:04-15:45                 Kali 205.174.165.73 <-> Vista 192.168.10.8
  R4  Dropbox download, bước 2 (Portscan + Nmap) 15:04-15:45  Vista 192.168.10.8 -> mọi máy nội bộ khác
Alert đang mang nhãn KHÔNG phải tấn công (BENIGN/UNKNOWN) mà khớp một quy tắc trên được gán lại:
  R1-R3 -> "Infiltration" (giống nhãn CIC), R4 -> "Infiltration - Portscan" (đợt tấn công riêng).
Alert đã có nhãn tấn công từ CSV được giữ nguyên. Mỗi alert bị đổi ghi lại "label_original" và "relabel_rule".
Khung giờ tính trọn phút cuối (vd 15:45 -> hết 15:45:59). Đầu vào/đầu ra đều đã sắp theo thời gian.

Dùng (thư mục /opt/mini-soc/alert_grouping_stage2, đã kích hoạt .venv):
    python cic/cic_relabel.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl \
        --output /opt/mini-soc/cic/data/cic_alerts_labeled_corrected.jsonl
"""
import argparse
import ipaddress
import json
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

CIC_TZ = timezone(timedelta(hours=-3))      # giờ địa phương của CIC (ADT), đã kiểm chứng bằng cic_label.py
DAY = (2017, 7, 6)
KALI, VISTA, MAC = "205.174.165.73", "192.168.10.8", "192.168.10.25"
INTERNAL = ipaddress.ip_network("192.168.10.0/24")


def window(h1, m1, h2, m2):
    start = datetime(*DAY, h1, m1, 0, tzinfo=CIC_TZ)
    end = datetime(*DAY, h2, m2, 59, 999000, tzinfo=CIC_TZ)
    return int(start.timestamp() * 1000), int(end.timestamp() * 1000)


def pair(a, b):
    return lambda s, d: {s, d} == {a, b}


def vista_to_internal(s, d):
    other = d if s == VISTA else s if d == VISTA else None
    return other is not None and other != VISTA and _internal(other)


def _internal(ip):
    try:
        return ipaddress.ip_address(ip) in INTERNAL
    except ValueError:
        return False


RULES = [
    ("R1", "Infiltration", [window(14, 19, 14, 21), window(14, 33, 14, 35)], pair(KALI, VISTA),
     "Meta exploit Win Vista: Kali <-> 192.168.10.8"),
    ("R2", "Infiltration", [window(14, 53, 15, 0)], pair(KALI, MAC), "Cool disk MAC: Kali <-> 192.168.10.25"),
    ("R3", "Infiltration", [window(15, 4, 15, 45)], pair(KALI, VISTA), "Dropbox download bước 1: Kali <-> 192.168.10.8"),
    ("R4", "Infiltration - Portscan", [window(15, 4, 15, 45)], vista_to_internal,
     "Dropbox download bước 2 (Portscan + Nmap): 192.168.10.8 -> máy nội bộ khác"),
]


def is_attack(label):
    return label not in ("BENIGN", "UNKNOWN")


def main():
    ap = argparse.ArgumentParser(description="Tạo bộ nhãn hiệu chỉnh CIC-IDS2017 theo lịch tấn công công bố")
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    t0 = time.time()
    changed, kept_attack, total = Counter(), Counter(), 0
    sig_by_rule = {r[0]: Counter() for r in RULES}
    label_after = Counter()
    with open(args.input, encoding="utf-8") as fin, open(args.output, "w", encoding="utf-8") as fout:
        for line in fin:
            if not line.strip():
                continue
            total += 1
            h = json.loads(line)
            cic = h["cic"]
            data = h["_source"].get("data") or {}
            s, d, ts = data.get("src_ip"), data.get("dest_ip"), h["ts_ms"]
            for rid, new_label, wins, match, _ in RULES:
                if any(a <= ts <= b for a, b in wins) and match(s, d):
                    if is_attack(cic["label"]):
                        kept_attack[rid] += 1
                    else:
                        cic["label_original"] = cic["label"]
                        cic["relabel_rule"] = rid
                        cic["label"], cic["attack"] = new_label, True
                        changed[rid] += 1
                        sig_by_rule[rid][(data.get("alert") or {}).get("signature", "")] += 1
                    break
            label_after[cic["label"]] += 1
            fout.write(json.dumps(h, ensure_ascii=False) + "\n")
            if total % 200000 == 0:
                print(f"  ... {total} alert")

    summary = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "input": str(args.input), "output": str(args.output), "alerts": total,
        "rules": {rid: {"new_label": lab, "description": desc,
                        "windows_utc": [[datetime.fromtimestamp(a / 1000, timezone.utc).isoformat(),
                                         datetime.fromtimestamp(b / 1000, timezone.utc).isoformat()] for a, b in wins],
                        "relabeled": changed[rid], "already_attack": kept_attack[rid],
                        "top_signatures": sig_by_rule[rid].most_common(10)}
                  for rid, lab, wins, _, desc in RULES},
        "relabeled_total": sum(changed.values()),
        "labels_after": dict(label_after.most_common()),
        "elapsed_sec": round(time.time() - t0, 1),
    }
    out = args.output.with_name("relabel_summary.json")
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    for rid, r in summary["rules"].items():
        print(f"  {rid} ({r['description']}): đổi nhãn {r['relabeled']}, đã là tấn công {r['already_attack']}")
        for sig, c in r["top_signatures"][:5]:
            print(f"      {c:7}  {sig}")
    print(f"Tổng đổi nhãn: {summary['relabeled_total']} / {total}. Nhãn sau hiệu chỉnh: {summary['labels_after']}")
    print(f"Đã ghi {args.output} và {out} ({summary['elapsed_sec']}s)")


if __name__ == "__main__":
    main()
