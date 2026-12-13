#!/usr/bin/env python3
"""
make_fake_cic.py - sinh bộ dữ liệu GIẢ LẬP nhỏ có cùng định dạng CIC-IDS2017 để chạy thử (smoke test) toàn bộ
chuỗi công cụ cic/ trước khi có dữ liệu thật. KHÔNG dùng cho số liệu báo cáo.

Sinh ra trong --out:
  fake_labels.csv : CSV nhãn luồng (cột có dấu cách đầu như bản gốc, ký tự gạch lỗi mã hóa cp1252, dòng rỗng,
                    giờ buổi chiều kiểu 12h không AM/PM, giờ địa phương UTC-3)
  eve-alert.json  : alert Suricata (giờ ghi theo +0700 như Gateway)

Dùng:  python tests/make_fake_cic.py --out /tmp/fakecic
"""
import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ADT = timezone(timedelta(hours=-3))
VN = timezone(timedelta(hours=7))
ATT, WEB, INF = "172.16.0.1", "192.168.10.50", "192.168.10.8"


def csv_time(dt):
    local = dt.astimezone(ADT)
    h = local.hour - 12 if local.hour > 12 else local.hour   # buổi chiều ghi kiểu 12h, không AM/PM
    return f"{local.day}/{local.month}/{local.year} {h}:{local.minute:02d}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    rnd = random.Random(args.seed)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    base = datetime(2017, 7, 6, 12, 0, tzinfo=timezone.utc)      # 09:00 ADT
    flows, alerts = [], []
    port = 40000

    def flow(src, sp, dst, dp, proto, t, dur, label):
        flows.append((src, sp, dst, dp, proto, t, dur, label))

    def alert(t, src, sp, dst, dp, proto, sid, sig, sev, direction="to_server"):
        alerts.append({"timestamp": t.astimezone(VN).strftime("%Y-%m-%dT%H:%M:%S.%f%z"), "flow_id": rnd.randrange(1 << 40),
                       "event_type": "alert", "src_ip": src, "src_port": sp, "dest_ip": dst, "dest_port": dp,
                       "proto": proto, "direction": direction,
                       "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": sig,
                                 "category": "Web Application Attack" if sev == 1 else "Misc activity",
                                 "severity": sev}})

    # Web brute force 09:20-09:40 ADT: nhiều luồng, mỗi luồng 1 alert
    for i in range(300):
        t = base + timedelta(minutes=20, seconds=i * 4)
        port += 1
        flow(ATT, port, WEB, 80, 6, t, 2.0, "Web Attack \u2013 Brute Force")
        if i % 3 == 0:
            alert(t + timedelta(seconds=1), ATT, port, WEB, 80, "TCP", 2012887, "ET POLICY Http Client Body contains pass= in cleartext", 1)
    # XSS 10:15-10:20
    for i in range(40):
        t = base + timedelta(minutes=75, seconds=i * 7)
        port += 1
        flow(ATT, port, WEB, 80, 6, t, 1.5, "Web Attack \u2013 XSS")
        alert(t + timedelta(seconds=0.5), ATT, port, WEB, 80, "TCP", 2022050, "ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt", 1)
    # SQLi 10:40: chỉ 2 alert lẻ (để thử Anti-Drop)
    for i in range(2):
        t = base + timedelta(minutes=100, seconds=i * 200)
        port += 1
        flow(ATT, port, WEB, 80, 6, t, 0.8, "Web Attack \u2013 Sql Injection")
        alert(t + timedelta(seconds=0.2), ATT, port, WEB, 80, "TCP", 2006445, "ET WEB_SERVER Possible SQL Injection Attempt SELECT FROM", 1)
    # Infiltration chiều 14:19-14:35 ADT (17:19 UTC): nạn nhân quét nội bộ
    t_inf = datetime(2017, 7, 6, 17, 19, tzinfo=timezone.utc)
    for i in range(120):
        t = t_inf + timedelta(seconds=i * 3)
        dst = f"192.168.10.{rnd.choice([3, 5, 9, 12, 14, 15, 16, 17, 19, 25, 50, 51])}"
        dp = rnd.choice([22, 80, 135, 139, 443, 445, 3389])
        flow(INF, 50000 + i, dst, dp, 6, t, 0.01, "Infiltration")
        alert(t, INF, 50000 + i, dst, dp, "TCP", 2002910, "ET SCAN Potential VNC Scan 5800-5820", 2)
    # Lưu lượng bình thường cả ngày + alert "nhiễu" (APT User-Agent, DNS)
    for i in range(400):
        t = base + timedelta(minutes=rnd.uniform(0, 420))
        src = f"192.168.10.{rnd.choice([5, 9, 12, 14, 15, 16])}"
        sp = 30000 + i
        flow(src, sp, "91.189.88.149", 80, 6, t, rnd.uniform(0.1, 5), "BENIGN")
        if i % 4 == 0:
            alert(t + timedelta(seconds=0.05), src, sp, "91.189.88.149", 80, "TCP", 2013504, "ET INFO GNU/Linux APT User-Agent Outbound likely related to package management", 3)
    # ICMP không có luồng 5-tuple khớp (thử mức ip_pair) + 1 alert không có luồng (UNKNOWN)
    flow(ATT, 0, WEB, 0, 0, base + timedelta(minutes=19), 30, "BENIGN")
    alert(base + timedelta(minutes=19, seconds=5), ATT, 0, WEB, 0, "ICMP", 2100366, "GPL ICMP PING *NIX", 3)
    alert(base + timedelta(minutes=300), "10.9.9.9", 1234, "192.168.10.3", 53, "UDP", 2027863, "ET INFO Observed DNS Query to .cloud TLD", 3)

    with open(out / "fake_labels.csv", "w", encoding="cp1252", newline="") as f:
        f.write("Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Total Fwd Packets, Label\r\n")
        for src, sp, dst, dp, proto, t, dur, label in flows:
            f.write(f"{src}-{dst}-{sp}-{dp}-{proto}, {src}, {sp}, {dst}, {dp}, {proto}, {csv_time(t)}, {int(dur * 1e6)}, 3, {label}\r\n")
        f.write(",,,,,,,,,\r\n" * 5)
    rnd.shuffle(alerts)
    with open(out / "eve-alert.json", "w", encoding="utf-8") as f:
        for a in sorted(alerts, key=lambda a: a["timestamp"]):
            f.write(json.dumps(a) + "\n")
    print(f"Đã sinh {len(flows)} luồng, {len(alerts)} alert vào {out}")


if __name__ == "__main__":
    main()
