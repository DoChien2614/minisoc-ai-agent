#!/usr/bin/env python3
"""
cic_store.py - (chạy trên SOC CORE) dựng KHO DỮ LIỆU ĐIỀU TRA CIC-IDS2017 cho AI Agent (chế độ CIC) và các hàm truy vấn.

Trong lab, Agent điều tra bằng log thật (Wazuh Indexer, /var/log/remote). Với CIC-IDS2017 không có log máy chủ, nên
Agent được cấp 2 nguồn bằng chứng có thật của bộ dữ liệu, đặt trong 1 file SQLite (chỉ đọc khi điều tra):
  - alerts : toàn bộ alert Suricata offline (KHÔNG kèm nhãn), mặc định bỏ nhiễu checksum như khi đánh giá
  - flows  : bản ghi LUỒNG mạng của CIC (CICFlowMeter: thời lượng, số gói/byte 2 chiều, cờ TCP) - KHÔNG kèm cột Label
Nhãn KHÔNG bao giờ được đưa vào kho này (tránh rò rỉ đáp án cho Agent).

Dựng kho (1 lần, ~2-4 phút):
    python cic/cic_store.py build --alerts /opt/mini-soc/cic/data/cic_alerts_labeled_corrected.jsonl \\
        --csv /opt/mini-soc/cic/data/csv/*.csv --out /opt/mini-soc/cic/data/cic_store.db \\
        --exclude-sig "TCPv4 invalid checksum"
Thử truy vấn:
    python cic/cic_store.py query --db /opt/mini-soc/cic/data/cic_store.db --ip 192.168.10.8 \\
        --start "2017-07-07 00:16:00" --end "2017-07-07 00:20:00"
"""
import argparse
import csv
import json
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cic_label import PROTO_NUM, clean_label, open_text, parse_csv_time  # noqa: E402,F401

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")
PROTO_NAME = {v: k for k, v in PROTO_NUM.items()}
FLOW_COLS = {  # tên cột CIC (đã strip) -> tên trong kho
    "Source IP": "src", "Source Port": "sport", "Destination IP": "dst", "Destination Port": "dport",
    "Protocol": "proto", "Timestamp": "ts", "Flow Duration": "dur_us",
    "Total Fwd Packets": "fwd_pkts", "Total Backward Packets": "bwd_pkts",
    "Total Length of Fwd Packets": "fwd_bytes", "Total Length of Bwd Packets": "bwd_bytes",
    "SYN Flag Count": "syn", "RST Flag Count": "rst", "FIN Flag Count": "fin", "PSH Flag Count": "psh",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (ts_ms INTEGER, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, proto TEXT,
    sid TEXT, signature TEXT, category TEXT, severity INTEGER, app_proto TEXT,
    http_host TEXT, http_url TEXT, http_method TEXT, http_status INTEGER, http_ua TEXT);
CREATE TABLE IF NOT EXISTS flows (ts_ms INTEGER, dur_ms REAL, src TEXT, sport INTEGER, dst TEXT, dport INTEGER,
    proto TEXT, fwd_pkts INTEGER, bwd_pkts INTEGER, fwd_bytes INTEGER, bwd_bytes INTEGER,
    syn INTEGER, rst INTEGER, fin INTEGER, psh INTEGER);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""
INDEXES = """
CREATE INDEX IF NOT EXISTS ix_alerts_src ON alerts(src, ts_ms);
CREATE INDEX IF NOT EXISTS ix_alerts_dst ON alerts(dst, ts_ms);
CREATE INDEX IF NOT EXISTS ix_flows_src ON flows(src, ts_ms);
CREATE INDEX IF NOT EXISTS ix_flows_dst ON flows(dst, ts_ms);
"""


def _int(x, default=0):
    try:
        return int(float(x))
    except (TypeError, ValueError):
        return default


def build(args):
    out = Path(args.out)
    if out.exists():
        out.rename(out.with_suffix(out.suffix + f".bak{int(time.time())}"))
    conn = sqlite3.connect(str(out))
    conn.executescript(SCHEMA)
    t0 = time.time()
    exclude = re.compile(args.exclude_sig, re.I) if args.exclude_sig else None
    n, skipped, batch = 0, 0, []
    with open(args.alerts, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            h = json.loads(line)
            d = h["_source"].get("data") or {}
            al = d.get("alert") or {}
            sig = str(al.get("signature", ""))
            if exclude is not None and exclude.search(sig):
                skipped += 1
                continue
            http = d.get("http") or {}
            batch.append((h["ts_ms"], d.get("src_ip"), _int(d.get("src_port")), d.get("dest_ip"), _int(d.get("dest_port")),
                          d.get("proto"), str(al.get("signature_id", "")), sig, al.get("category"), _int(al.get("severity")),
                          d.get("app_proto"), http.get("hostname"), http.get("url"), http.get("http_method"),
                          _int(http.get("status"), None), http.get("http_user_agent")))
            n += 1
            if len(batch) >= 50000:
                conn.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                batch = []
                print(f"  ... {n} alert")
    if batch:
        conn.executemany("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
    print(f"Alert: nạp {n}, bỏ {skipped} (khớp /{args.exclude_sig}/) ({time.time() - t0:.1f}s)")

    off_ms = int(-args.tz_offset * 3600 * 1000)   # giờ CSV (coi như UTC) -> UTC thật
    nf, empty, bad = 0, 0, 0
    for p in args.csv or []:
        fh = open_text(p)
        reader = csv.reader(fh)
        header = [h.strip() for h in next(reader)]
        ix = {FLOW_COLS[c]: header.index(c) for c in FLOW_COLS if c in header}
        missing = [c for c in ("src", "dst", "ts") if c not in ix]
        if missing:
            sys.exit(f"[LỖI] {p} thiếu cột {missing} (cần bản TrafficLabelling có IP/thời gian).")
        batch = []
        for row in reader:
            if not row or not row[ix["src"]].strip():
                empty += 1
                continue
            try:
                g = {k: row[i].strip() for k, i in ix.items()}
                ts = int(parse_csv_time(g["ts"]) * 1000) + off_ms
            except (ValueError, IndexError):
                bad += 1
                continue
            proto = _int(g.get("proto"), -1)
            batch.append((ts, _int(g.get("dur_us")) / 1000.0, g["src"], _int(g.get("sport")), g["dst"], _int(g.get("dport")),
                          PROTO_NAME.get(proto, str(proto)), _int(g.get("fwd_pkts")), _int(g.get("bwd_pkts")),
                          _int(g.get("fwd_bytes")), _int(g.get("bwd_bytes")), _int(g.get("syn")), _int(g.get("rst")),
                          _int(g.get("fin")), _int(g.get("psh"))))
            nf += 1
            if len(batch) >= 50000:
                conn.executemany("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                batch = []
        if batch:
            conn.executemany("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
        fh.close()
        print(f"Luồng: {p} -> tổng {nf} luồng (bỏ {empty} dòng rỗng, {bad} dòng lỗi)")
    conn.commit()
    print("Tạo chỉ mục...")
    conn.executescript(INDEXES)
    meta = {"built_at": datetime.now().isoformat(timespec="seconds"), "alerts": n, "flows": nf,
            "exclude_sig": args.exclude_sig, "tz_offset_hours": args.tz_offset, "labels_included": False,
            "source_alerts": str(args.alerts), "source_csv": [str(p) for p in args.csv or []]}
    conn.executemany("INSERT OR REPLACE INTO meta VALUES (?,?)", [(k, json.dumps(v)) for k, v in meta.items()])
    conn.commit()
    conn.close()
    print(f"Đã ghi {out} ({out.stat().st_size / 1e6:.1f} MB, {time.time() - t0:.1f}s)")


# ------------------------------------------------------------------ truy vấn (dùng cho tool của Agent)
def connect(db):
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def parse_vn(text):
    dt = datetime.fromisoformat(str(text).strip(" ,").replace("T", " ")[:19])
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=VN_TZ)
    return int(dt.timestamp() * 1000)


def fmt(ms):
    return datetime.fromtimestamp(ms / 1000, VN_TZ).strftime("%Y-%m-%d %H:%M:%S")


def window(start_time, end_time, margin_minutes, default_span_min=10):
    m = min(max(int(margin_minutes or 2), 0), 10)
    if start_time and end_time:
        a, b = parse_vn(start_time), parse_vn(end_time)
    else:
        raise ValueError("Cần start_time và end_time (YYYY-MM-DD HH:MM:SS, giờ Việt Nam) của sự cố")
    if b < a:
        a, b = b, a
    return a - m * 60000, b + m * 60000


def _rows(conn, table, ip, t0, t1, peer=None, limit=200000):
    q = (f"SELECT * FROM {table} WHERE src=? AND ts_ms BETWEEN ? AND ? "
         f"UNION ALL SELECT * FROM {table} WHERE dst=? AND src<>? AND ts_ms BETWEEN ? AND ? ORDER BY ts_ms LIMIT ?")
    rows = conn.execute(q, (ip, t0, t1, ip, ip, t0, t1, limit)).fetchall()
    if peer:
        rows = [r for r in rows if peer in (r["src"], r["dst"])]
    return rows


def query_alerts(conn, ip, start_time, end_time, margin_minutes=2, peer_ip=None, max_events=25):
    t0, t1 = window(start_time, end_time, margin_minutes)
    rows = _rows(conn, "alerts", ip, t0, t1, peer_ip)
    by_sig = {}
    peers, ports, http = Counter(), Counter(), Counter()
    for r in rows:
        k = (r["sid"], r["signature"])
        s = by_sig.setdefault(k, {"signature_id": r["sid"], "signature": r["signature"], "category": r["category"],
                                  "ids_priority": r["severity"], "count": 0, "first_seen": r["ts_ms"], "last_seen": r["ts_ms"]})
        s["count"] += 1
        s["last_seen"] = r["ts_ms"]
        other = r["dst"] if r["src"] == ip else r["src"]
        peers[other] += 1
        ports[f"{r['dport']}/{r['proto']}"] += 1
        if r["http_url"] or r["http_host"]:
            http[(r["http_method"], r["http_host"], (r["http_url"] or "")[:160], r["http_status"], (r["http_ua"] or "")[:80])] += 1
    sigs = sorted(by_sig.values(), key=lambda s: -s["count"])[:15]
    for s in sigs:
        s["first_seen"], s["last_seen"] = fmt(s["first_seen"]), fmt(s["last_seen"])
    sample = rows[:max_events // 2 + 1] + (rows[-(max_events // 2):] if len(rows) > max_events else [])
    return {
        "query_ip": ip, "peer_filter": peer_ip, "time_window_vn": [fmt(t0), fmt(t1)],
        "total_alerts": len(rows), "distinct_signatures": len(by_sig),
        "signatures": sigs,
        "top_peers": [{"ip": k, "alerts": v} for k, v in peers.most_common(10)],
        "top_dest_ports": [{"port": k, "alerts": v} for k, v in ports.most_common(10)],
        "http_requests": [{"method": m, "host": h, "url": u, "status": st, "user_agent": ua, "count": c}
                          for (m, h, u, st, ua), c in http.most_common(12)],
        "sample_events": [{"time": fmt(r["ts_ms"]), "src": f"{r['src']}:{r['sport']}", "dst": f"{r['dst']}:{r['dport']}",
                           "proto": r["proto"], "signature": r["signature"]} for r in sample[:max_events]],
        "note": "Alert IDS (Suricata) ghi lại từ bản ghi lưu lượng; hệ thống KHÔNG có log máy chủ cho mạng này.",
    }


def query_flows(conn, ip, start_time, end_time, margin_minutes=2, peer_ip=None):
    t0, t1 = window(start_time, end_time, margin_minutes)
    t0 -= 60000            # thời điểm luồng của CIC chỉ chính xác tới phút
    rows = _rows(conn, "flows", ip, t0, t1, peer_ip)
    out_peers, in_peers = defaultdict(lambda: [0, 0, 0]), defaultdict(lambda: [0, 0, 0])
    dports, svc_in = Counter(), Counter()
    no_reply = rst = short = 0
    fwd_b = bwd_b = 0
    longest = []
    for r in rows:
        outbound = r["src"] == ip
        other = r["dst"] if outbound else r["src"]
        tgt = out_peers if outbound else in_peers
        tgt[other][0] += 1
        tgt[other][1] += r["fwd_bytes"] if outbound else r["bwd_bytes"]
        tgt[other][2] += r["bwd_bytes"] if outbound else r["fwd_bytes"]
        if outbound:
            dports[f"{r['dport']}/{r['proto']}"] += 1
        else:
            svc_in[f"{r['dport']}/{r['proto']}"] += 1
        no_reply += r["bwd_pkts"] == 0
        rst += (r["rst"] or 0) > 0
        short += r["dur_ms"] < 1000
        fwd_b += r["fwd_bytes"]
        bwd_b += r["bwd_bytes"]
        longest.append((r["dur_ms"], r))
    longest = sorted(longest, key=lambda x: -x[0])[:5]
    n = len(rows)

    def peers(d):
        return [{"ip": k, "flows": v[0], "bytes_sent_by_query_ip": v[1], "bytes_received_by_query_ip": v[2]}
                for k, v in sorted(d.items(), key=lambda kv: -kv[1][0])[:10]]
    return {
        "query_ip": ip, "peer_filter": peer_ip, "time_window_vn": [fmt(t0), fmt(t1)],
        "total_flows": n,
        "outbound": {"flows": sum(v[0] for v in out_peers.values()), "distinct_destinations": len(out_peers),
                     "distinct_dest_ports": len(dports), "top_dest_ports": [{"port": k, "flows": v} for k, v in dports.most_common(10)],
                     "top_destinations": peers(out_peers)},
        "inbound": {"flows": sum(v[0] for v in in_peers.values()), "distinct_sources": len(in_peers),
                    "top_services_hit": [{"port": k, "flows": v} for k, v in svc_in.most_common(10)],
                    "top_sources": peers(in_peers)},
        "flows_without_reply_pct": round(100 * no_reply / n, 1) if n else None,
        "flows_with_rst_pct": round(100 * rst / n, 1) if n else None,
        "flows_shorter_than_1s_pct": round(100 * short / n, 1) if n else None,
        "total_bytes_fwd": fwd_b, "total_bytes_bwd": bwd_b,
        "longest_flows": [{"start_vn": fmt(r["ts_ms"]), "duration_sec": round(d / 1000, 1), "src": f"{r['src']}:{r['sport']}",
                           "dst": f"{r['dst']}:{r['dport']}", "proto": r["proto"], "pkts_fwd": r["fwd_pkts"],
                           "pkts_bwd": r["bwd_pkts"], "bytes_fwd": r["fwd_bytes"], "bytes_bwd": r["bwd_bytes"]}
                          for d, r in longest],
        "note": "Bản ghi luồng (flow) của lưu lượng mạng, thời điểm bắt đầu luồng chính xác tới phút.",
    }


def main():
    ap = argparse.ArgumentParser(description="Kho dữ liệu điều tra CIC-IDS2017 cho AI Agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--alerts", required=True, type=Path)
    b.add_argument("--csv", nargs="*", default=[])
    b.add_argument("--out", required=True, type=Path)
    b.add_argument("--exclude-sig", default=None)
    b.add_argument("--tz-offset", type=float, default=-3.0, help="giờ CSV của CIC so với UTC (đã dò được: -3)")
    q = sub.add_parser("query")
    q.add_argument("--db", required=True)
    q.add_argument("--ip", required=True)
    q.add_argument("--start", required=True)
    q.add_argument("--end", required=True)
    q.add_argument("--peer", default=None)
    args = ap.parse_args()
    if args.cmd == "build":
        build(args)
    else:
        conn = connect(args.db)
        print(json.dumps(query_alerts(conn, args.ip, args.start, args.end, peer_ip=args.peer), ensure_ascii=False, indent=1))
        print(json.dumps(query_flows(conn, args.ip, args.start, args.end, peer_ip=args.peer), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
