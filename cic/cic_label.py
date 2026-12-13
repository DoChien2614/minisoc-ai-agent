#!/usr/bin/env python3
"""
cic_label.py - (chạy trên SOC CORE) gán nhãn GROUND TRUTH cho alert Suricata offline của CIC-IDS2017.

Đầu vào:
  - eve-alert.json (hoặc .gz): alert Suricata chạy offline trên pcap Thursday (cic/gateway/run_suricata_offline.sh)
  - các file CSV nhãn luồng của CIC-IDS2017 (bản "GeneratedLabelledFlows"/"TrafficLabelling" - PHẢI có các cột
    Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Label)

Cách gán nhãn (3 mức, ghi rõ mức khớp cho từng alert để báo cáo trung thực):
  1. "flow"   : khớp 5-tuple không phân biệt chiều (proto, {ip:port, ip:port}) và thời điểm alert nằm trong
                [bắt đầu luồng - tol, kết thúc luồng + tol]  -> nhãn của luồng gần nhất.
  2. "ip_pair": không khớp được luồng (vd ICMP, luồng bị CICFlowMeter tách khác) -> xét mọi luồng giữa cùng
                cặp IP trong cửa sổ ±tol: có luồng tấn công thì lấy nhãn tấn công phổ biến nhất, không thì BENIGN.
  3. "none"   : không có luồng nào giữa cặp IP quanh thời điểm đó -> nhãn UNKNOWN (không tính là tấn công).
Giờ trong CSV là giờ địa phương Canada (không có múi giờ, buổi chiều ghi kiểu 12h không có AM/PM): công cụ tự
đổi giờ chiều (giờ < 8 -> +12) và TỰ DÒ độ lệch múi giờ (thường là -3h, ADT).

BỘ NHỚ: xử lý THEO LUỒNG (đọc eve 2 lượt, không giữ alert trong RAM), chỉ mục luồng CIC lưu gọn bằng numpy
-> dùng được với hàng triệu alert trên SOC Core ít RAM.

Đầu ra (thư mục --out):
  cic_alerts_labeled.jsonl : SẮP THEO THỜI GIAN; mỗi dòng = 1 bản ghi CÙNG ĐỊNH DẠNG hit của Wazuh Indexer
                             (rule 86601 level 3, data = eve rút gọn: 5-tuple, direction, alert, http) + "ts_ms" +
                             "cic"{label, match, attack}
  label_summary.json       : thống kê (theo nhãn, mức khớp, họ chữ ký, top chữ ký, độ lệch giờ...)

Dùng (thư mục /opt/mini-soc/alert_grouping_stage2, đã kích hoạt .venv):
    python cic/cic_label.py --eve /opt/mini-soc/cic/eve-alert.json.gz \
        --csv /opt/mini-soc/cic/labels/*.csv --out /opt/mini-soc/cic/data
"""
import argparse
import bisect
import csv
import gzip
import json
import os
import re
import resource
import sys
import time
from array import array
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

PROTO_NUM = {"TCP": 6, "UDP": 17, "ICMP": 1, "IPV6-ICMP": 58, "SCTP": 132}
NEEDED = ["Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp",
          "Flow Duration", "Label"]
TS_FORMATS = ["%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %I:%M %p",
              "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"]
SAMPLE_MAX = 40000


def clean_label(s):
    """'Web Attack \x96 Brute Force' (ký tự lỗi mã hóa) -> 'Web Attack - Brute Force'."""
    s = "".join(ch if 32 <= ord(ch) < 127 else "-" for ch in str(s))
    s = re.sub(r"\s*-+\s*", " - ", s)
    return re.sub(r"\s+", " ", s).strip()


def is_attack(label):
    return label not in ("BENIGN", "UNKNOWN")


def parse_csv_time(text, _cache={}):
    """Epoch giây, coi giờ CSV như UTC (độ lệch múi giờ xử lý sau). Giờ < 8 (không AM/PM) -> buổi chiều."""
    text = text.strip()
    hit = _cache.get(text)
    if hit is not None:
        return hit
    for fmt in TS_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if "%p" not in fmt and dt.hour < 8:
            dt = dt.replace(hour=dt.hour + 12)
        val = dt.replace(tzinfo=timezone.utc).timestamp()
        if len(_cache) < 200000:
            _cache[text] = val
        return val
    raise ValueError(text)


def open_text(path):
    """Đọc theo luồng. latin-1 không bao giờ lỗi giải mã; ký tự ngoài ASCII (vd gạch ngang 0x96 trong nhãn
    'Web Attack – Brute Force') đều được clean_label đổi thành '-' nên không phụ thuộc bảng mã gốc."""
    return open(path, encoding="latin-1", newline="")


def key5(proto, a, pa, b, pb):
    x, y = (a, pa), (b, pb)
    if y < x:
        x, y = y, x
    return f"{proto}|{x[0]}:{x[1]}|{y[0]}:{y[1]}"


def keypair(a, b):
    return f"{a}|{b}" if a <= b else f"{b}|{a}"


class FlowIndex:
    """Chỉ mục luồng CIC, lưu gọn:
       - luồng TẤN CÔNG (vài nghìn): đầy đủ theo 5-tuple và theo cặp IP
       - luồng BENIGN (hàng trăm nghìn): mảng numpy (băm 64-bit của khóa, start, end) sắp theo khóa
         -> ~24 byte/luồng thay vì vài trăm byte nếu dùng dict Python
    Thời gian lưu dạng 'giờ CSV coi như UTC'."""

    def __init__(self):
        self.att5 = defaultdict(list)        # key5 -> [(start, end, label)]
        self.attpair = defaultdict(list)     # pair -> [(start, end, label)]
        self._b5 = (array("q"), array("d"), array("d"))      # hash(key5), start, end
        self._bp = (array("q"), array("d"), array("d"))      # hash(pair), start, end
        self.labels = Counter()
        self.rows = 0
        self.empty = 0
        self.bad = 0

    def add_csv(self, path):
        f = open_text(path)
        reader = csv.reader(f)
        header = [h.strip() for h in next(reader)]
        missing = [c for c in NEEDED if c not in header]
        if missing:
            sys.exit(f"[LỖI] {path} thiếu cột {missing}.\n"
                     "  File này là bản 'MachineLearningCSV' (không có IP/thời gian). Cần bản có IP: "
                     "GeneratedLabelledFlows.zip (thư mục TrafficLabelling) của CIC-IDS2017.")
        ix = [header.index(c) for c in NEEDED]
        n0, e0, b0 = self.rows, self.empty, self.bad
        for row in reader:
            try:
                src, sp, dst, dp, proto, ts, dur, label = (row[i] for i in ix)
            except IndexError:
                self.empty += 1
                continue
            src, dst = src.strip(), dst.strip()
            if not src or not dst:
                self.empty += 1
                continue
            try:
                sp, dp, proto = int(float(sp)), int(float(dp)), int(float(proto))
                start = parse_csv_time(ts)
                end = start + max(0.0, float(dur) / 1e6)
            except ValueError:
                self.bad += 1
                continue
            label = clean_label(label)
            k5, kp = key5(proto, src, sp, dst, dp), keypair(src, dst)
            if is_attack(label):
                self.att5[k5].append((start, end, label))
                self.attpair[kp].append((start, end, label))
            else:
                for store, k in ((self._b5, k5), (self._bp, kp)):
                    store[0].append(hash(k))
                    store[1].append(start)
                    store[2].append(end)
            self.labels[label] += 1
            self.rows += 1
        f.close()
        print(f"  {Path(path).name}: {self.rows - n0} luồng hợp lệ, {self.empty - e0} dòng rỗng, {self.bad - b0} dòng lỗi")

    def finalize(self):
        for k in self.att5:
            self.att5[k].sort()
        ap = {}
        for k, recs in self.attpair.items():
            recs.sort()
            ap[k] = (np.array([r[0] for r in recs]), np.array([r[1] for r in recs]), [r[2] for r in recs],
                     max(r[1] - r[0] for r in recs))
        self.attpair = ap
        self.b5 = self._pack(self._b5, by_start=False)
        self.bp = self._pack(self._bp, by_start=True)
        self._b5 = self._bp = None

    @staticmethod
    def _pack(store, by_start):
        h = np.frombuffer(store[0], dtype=np.int64)
        st = np.frombuffer(store[1], dtype=np.float64)
        en = np.frombuffer(store[2], dtype=np.float64)
        order = np.lexsort((st, h)) if by_start else np.argsort(h, kind="stable")
        h, st, en = h[order].copy(), st[order].copy(), en[order].copy()
        maxdur = float((en - st).max()) if len(st) else 0.0
        return h, st, en, maxdur

    @staticmethod
    def _range(packed, key):
        h = packed[0]
        k = hash(key)
        return int(np.searchsorted(h, k, "left")), int(np.searchsorted(h, k, "right"))

    def match_flow(self, k5, t, tol):
        best = None
        for start, end, label in self.att5.get(k5, ()):
            if start - tol <= t <= end + tol:
                d = abs(t - start)
                if best is None or d < best[0]:
                    best = (d, label)
        lo, hi = self._range(self.b5, k5)
        _, st, en, _ = self.b5
        for j in range(lo, hi):
            start, end = st[j], en[j]
            if start - tol <= t <= end + tol:
                d = abs(t - start)
                if best is None or d < best[0]:
                    best = (d, "BENIGN")
        return best[1] if best else None

    def match_pair(self, kp, t, tol):
        a = self.attpair.get(kp)
        if a is not None:
            starts, ends, labels, maxdur = a
            lo = int(np.searchsorted(starts, t - tol - maxdur, "left"))
            hi = int(np.searchsorted(starts, t + tol, "right"))
            labs = Counter(labels[j] for j in range(lo, hi) if ends[j] >= t - tol)
            if labs:
                return labs.most_common(1)[0][0]
        lo, hi = self._range(self.bp, kp)
        if hi > lo:
            _, st, en, maxdur = self.bp
            starts = st[lo:hi]   # các luồng của cặp IP này, đã sắp theo start
            a = lo + int(np.searchsorted(starts, t - tol - maxdur, "left"))
            b = lo + int(np.searchsorted(starts, t + tol, "right"))
            if b > a and bool(np.any(en[a:b] >= t - tol)):
                return "BENIGN"
        return None


def eve_ts(ts):
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", ts.strip()).replace("Z", "+00:00")
    return datetime.fromisoformat(text).timestamp()


def read_eve(path):
    op = gzip.open if str(path).endswith(".gz") else open
    with op(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if '"alert"' not in line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event_type") == "alert" and ev.get("src_ip") and ev.get("dest_ip"):
                try:
                    t = eve_ts(ev["timestamp"])
                except (KeyError, ValueError):
                    continue
                yield t, ev


def keys_of(ev):
    proto = PROTO_NUM.get(str(ev.get("proto", "")).upper(), 0)
    src, dst = ev["src_ip"], ev["dest_ip"]
    sp, dp = int(ev.get("src_port") or 0), int(ev.get("dest_port") or 0)
    return key5(proto, src, sp, dst, dp), keypair(src, dst)


def compact_eve(ev):
    """Chỉ giữ trường pipeline/agent cần (eve gốc có metadata dài) -> file nhỏ, đọc nhanh."""
    al = ev.get("alert", {}) or {}
    out = {k: ev[k] for k in ("timestamp", "flow_id", "src_ip", "src_port", "dest_ip", "dest_port", "proto",
                              "direction", "app_proto") if k in ev}
    out["alert"] = {k: al[k] for k in ("signature_id", "signature", "category", "severity") if k in al}
    http = ev.get("http")
    if isinstance(http, dict):
        out["http"] = {k: str(http[k])[:300] for k in ("hostname", "url", "http_method", "status",
                                                        "http_user_agent") if k in http}
    return out


def to_hit(ev, n, ts_ms):
    """Bản ghi giống hit của Wazuh Indexer cho 1 alert Suricata (decoder JSON của Wazuh giữ nguyên eve trong data)."""
    al = ev.get("alert", {}) or {}
    return {
        "_id": f"cic{n:08d}",
        "_source": {
            "timestamp": datetime.fromtimestamp(ts_ms / 1000, timezone.utc).isoformat(timespec="milliseconds"),
            "rule": {"id": "86601", "level": 3, "description": f"Suricata: Alert - {al.get('signature', '')}",
                     "groups": ["ids", "suricata"]},
            "agent": {"id": "cic", "name": "Gateway-Suricata (CIC offline)", "ip": "10.0.0.1"},
            "data": compact_eve(ev),
        },
    }


def family(sig):
    """Họ chữ ký: 2 từ đầu, vd 'ET SCAN', 'SURICATA STREAM', 'GPL ICMP'."""
    parts = str(sig).split()
    return " ".join(parts[:2]) if parts else "(trống)"


def peak_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def main():
    ap = argparse.ArgumentParser(description="Gán nhãn alert Suricata offline CIC-IDS2017 theo CSV nhãn luồng")
    ap.add_argument("--eve", required=True)
    ap.add_argument("--csv", required=True, nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tol", type=float, default=120.0, help="dung sai thời gian (giây), mặc định 120")
    ap.add_argument("--tz-offset", type=float, default=None,
                    help="độ lệch giờ CSV so với UTC (giờ), vd -3. Bỏ trống để tự dò")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    print("[1/5] Đọc CSV nhãn luồng CIC...")
    idx = FlowIndex()
    for p in args.csv:
        idx.add_csv(p)
    idx.finalize()
    print(f"  Tổng {idx.rows} luồng. Nhãn: {dict(idx.labels)} | RAM đỉnh {peak_mb()} MB")

    print("[2/5] Lượt 1 đọc eve: lấy mẫu để dò độ lệch múi giờ...")
    sample, step, total, t_min, t_max = [], 1, 0, None, None
    for i, (t, ev) in enumerate(read_eve(args.eve)):
        total += 1
        t_min = t if t_min is None or t < t_min else t_min
        t_max = t if t_max is None or t > t_max else t_max
        if i % step == 0:
            sample.append((t, keys_of(ev)[0]))
            if len(sample) >= SAMPLE_MAX:
                sample = sample[::2]
                step *= 2
        if total % 200000 == 0:
            print(f"  ... {total} alert")
    if not total:
        sys.exit("Không có alert nào trong eve.")
    print(f"  {total} alert, từ {datetime.fromtimestamp(t_min, timezone.utc)} đến "
          f"{datetime.fromtimestamp(t_max, timezone.utc)} (UTC); mẫu {len(sample)} alert")

    print("[3/5] Xác định độ lệch múi giờ của CSV...")
    offsets = [args.tz_offset] if args.tz_offset is not None else [h / 2 for h in range(-24, 29)]
    scores = {off: sum(1 for t, k5 in sample if idx.match_flow(k5, t + off * 3600, args.tol)) for off in offsets}
    off = max(scores, key=lambda o: (scores[o], -abs(o + 3)))
    print(f"  Độ lệch chọn: UTC{off:+g}h ({scores[off]}/{len(sample)} alert mẫu khớp luồng). "
          f"Top: {sorted(scores.items(), key=lambda kv: -kv[1])[:4]}")
    del sample

    print("[4/5] Lượt 2 đọc eve: gán nhãn, ghi file tạm...")
    tmp = out / "cic_alerts_labeled.unsorted.jsonl"
    ts_arr, off_arr = array("q"), array("q")
    by_label, by_match, by_family = Counter(), Counter(), Counter()
    fam_by_label = defaultdict(Counter)
    sig_by_label = defaultdict(Counter)
    attackers = defaultdict(Counter)
    with open(tmp, "wb") as f:
        for n, (t, ev) in enumerate(read_eve(args.eve), 1):
            k5, kp = keys_of(ev)
            tl = t + off * 3600
            label, match = idx.match_flow(k5, tl, args.tol), "flow"
            if label is None:
                label, match = idx.match_pair(kp, tl, args.tol), "ip_pair"
            if label is None:
                label, match = "UNKNOWN", "none"
            ts_ms = int(round(t * 1000))
            rec = to_hit(ev, n, ts_ms)
            rec["ts_ms"] = ts_ms
            rec["cic"] = {"label": label, "match": match, "attack": is_attack(label)}
            ts_arr.append(ts_ms)
            off_arr.append(f.tell())
            f.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
            sig = (ev.get("alert", {}) or {}).get("signature", "")
            fam = family(sig)
            by_label[label] += 1
            by_match[match] += 1
            by_family[fam] += 1
            fam_by_label[label][fam] += 1
            sig_by_label[label][f"{(ev.get('alert', {}) or {}).get('signature_id')} {sig}"] += 1
            if is_attack(label):
                attackers[label][f"{ev['src_ip']} -> {ev['dest_ip']}"] += 1
            if n % 200000 == 0:
                print(f"  ... {n}/{total} alert | RAM đỉnh {peak_mb()} MB")

    print("[5/5] Sắp xếp theo thời gian, ghi file kết quả...")
    ts_np = np.frombuffer(ts_arr, dtype=np.int64)
    order = np.argsort(ts_np, kind="stable")
    final = out / "cic_alerts_labeled.jsonl"
    inversions = int(np.count_nonzero(order != np.arange(len(order))))
    if inversions == 0:
        os.replace(tmp, final)
    else:
        with open(tmp, "rb") as src, open(final, "wb") as dst:
            for i in order:
                src.seek(off_arr[i])
                dst.write(src.readline())
        tmp.unlink()
    print(f"  {inversions} alert đổi vị trí khi sắp xếp")

    summary = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "eve": str(args.eve), "csv": [str(p) for p in args.csv],
        "csv_flows": idx.rows, "csv_flow_labels": dict(idx.labels),
        "alerts": total,
        "attack_alerts": sum(v for k, v in by_label.items() if is_attack(k)),
        "first_alert_utc": datetime.fromtimestamp(t_min, timezone.utc).isoformat(),
        "last_alert_utc": datetime.fromtimestamp(t_max, timezone.utc).isoformat(),
        "tz_offset_hours": off, "tz_offset_sample_matches": scores[off], "tolerance_sec": args.tol,
        "alerts_by_label": dict(by_label.most_common()),
        "alerts_by_match": dict(by_match.most_common()),
        "alerts_by_family": dict(by_family.most_common(40)),
        "family_by_label": {k: dict(v.most_common(10)) for k, v in fam_by_label.items()},
        "top_signatures_by_label": {k: v.most_common(15) for k, v in sig_by_label.items()},
        "attack_endpoints": {k: v.most_common(5) for k, v in attackers.items()},
        "elapsed_sec": round(time.time() - t0, 1),
        "peak_rss_mb": peak_mb(),
    }
    (out / "label_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("alerts", "attack_alerts", "tz_offset_hours", "alerts_by_label",
                                              "alerts_by_match")}, ensure_ascii=False, indent=2))
    print("Top họ chữ ký:", json.dumps(dict(by_family.most_common(10)), ensure_ascii=False))
    print(f"Đã ghi {final} và label_summary.json ({summary['elapsed_sec']}s, RAM đỉnh {summary['peak_rss_mb']} MB)")


if __name__ == "__main__":
    main()
