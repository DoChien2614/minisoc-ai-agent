#!/usr/bin/env python3
"""
cic_eval_grouping.py - (chạy trên SOC CORE) đánh giá CHẤT LƯỢNG GOM NHÓM trên alert CIC-IDS2017 có nhãn.

Cùng thuật toán với dịch vụ (pipeline_service: normalize_alert, dbscan_1d, Anti-Drop, cắt sự cố > 900s / 5000 alert),
cài đặt lại bằng mảng numpy để chạy được trên HÀNG TRIỆU alert với ít RAM (kết quả trùng với cluster_alerts +
split_long - xem tests/test_eval_grouping_equiv.py). Các cấu hình so sánh:
  - DBSCAN eps = 30/60/120/300 giây, có / không Anti-Drop (min_samples = 3)
  - Đối chứng: cửa sổ thời gian CỐ ĐỊNH 60s và 300s theo từng src_ip (không có nhiễu)

"Đợt tấn công chuẩn" (episode) = (nhãn CIC, src_ip) với alert tấn công; alert không phải tấn công: (BENIGN/UNKNOWN, src_ip).
Chỉ số:
  incidents, compression_pct (= 1 - số sự cố / số alert), noise_alerts
  attack_coverage_pct   : % alert TẤN CÔNG nằm trong một sự cố (không bị bỏ làm nhiễu) - Anti-Drop tác động ở đây
  episodes_detected     : số đợt tấn công có ít nhất 1 sự cố mà nhãn đợt đó chiếm đa số / tổng số đợt
  attack_incidents      : số sự cố có đa số là alert tấn công; benign_incidents: còn lại
  fragmentation         : số sự cố tấn công / số đợt được phát hiện (1.0 = mỗi đợt đúng 1 sự cố)
  purity_pct            : % alert thuộc nhãn đa số của sự cố chứa nó (gộp nhầm làm giảm)
  mixed_incidents       : số sự cố trộn tấn công + không tấn công, hoặc 2 loại tấn công
  homogeneity, completeness, v_measure : chỉ số chuẩn (như sklearn), alert nhiễu tính là cụm 1 phần tử

Xuất thêm cic_incidents_gt.json: các sự cố của cấu hình MẶC ĐỊNH (eps 60, Anti-Drop) kèm Risk Score và nhãn chuẩn
(nhãn đa số, tỷ lệ, phân bố nhãn) - dùng cho bước sau (đánh giá xếp hạng rủi ro, đánh giá AI Agent).

Dùng (thư mục /opt/mini-soc/alert_grouping_stage2, đã kích hoạt .venv):
    python cic/cic_eval_grouping.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl --out /opt/mini-soc/cic/results
"""
import argparse
import json
import re
import resource
import sys
import time
from array import array
from collections import Counter
from datetime import datetime
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pipeline_service as ps  # noqa: E402
from risk_scorer import RiskScorer  # noqa: E402


def peak_mb():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def signature_of(hit):
    return str(((hit.get("_source", {}).get("data", {}) or {}).get("alert", {}) or {}).get("signature", ""))


class Interner:
    def __init__(self):
        self.ids, self.items = {}, []

    def __call__(self, x):
        i = self.ids.get(x)
        if i is None:
            i = self.ids[x] = len(self.items)
            self.items.append(x)
        return i


class Data:
    """Alert hợp lệ dạng cột (mảng numpy), đã sắp theo thời gian."""

    def __init__(self, path, exclude=None):
        self.excluded = 0
        self.src_names, self.dst_names, self.sig_names, self.label_names = Interner(), Interner(), Interner(), Interner()
        # int64 cho thời gian, int32 cho mã định danh, int8 cho cờ -> ~30 byte/alert
        cols = {"ts": array("q"), **{k: array("i") for k in ("src", "dst", "port", "sig", "sev", "label")},
                "attack": array("b"), "rescue": array("b")}
        rescue_cache = {}
        n_total = 0
        with open(path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                n_total += 1
                h = json.loads(line)
                if exclude is not None and exclude.search(signature_of(h)):
                    self.excluded += 1
                    continue
                n = ps.normalize_alert(h)
                if n["src_ip"] in ("Unknown", "", None):
                    continue
                sev = ps.safe_int(n.get("severity"))
                desc = n.get("rule_desc") or ""
                sig = self.sig_names((str(n.get("signature_id")), desc, n.get("category", "")))
                rc = rescue_cache.get(desc)
                if rc is None:
                    rc = rescue_cache[desc] = bool(ps.ANTI_DROP_RE.search(desc))
                cols["ts"].append(h["ts_ms"])
                cols["src"].append(self.src_names(n["src_ip"]))
                cols["dst"].append(self.dst_names(n.get("dest_ip", "Unknown")))
                cols["port"].append(ps.safe_int(n.get("dest_port")))
                cols["sig"].append(sig)
                cols["sev"].append(sev)
                cols["label"].append(self.label_names(h["cic"]["label"]))
                cols["attack"].append(1 if h["cic"]["attack"] else 0)
                cols["rescue"].append(1 if (sev >= ps.ANTI_DROP_SEVERITY or rc) else 0)
                if n_total % 200000 == 0:
                    print(f"  ... đọc {n_total} alert | RAM đỉnh {peak_mb()} MB")
        dt = {"q": np.int64, "i": np.int32, "b": np.int8}
        order = np.argsort(np.frombuffer(cols["ts"], dtype=np.int64), kind="stable")
        for k in list(cols):
            setattr(self, k, np.frombuffer(cols[k], dtype=dt[cols[k].typecode])[order].astype(np.int64)
                    if k in ("ts", "src", "label") else np.frombuffer(cols[k], dtype=dt[cols[k].typecode])[order])
            del cols[k]
        self.attack = self.attack.astype(bool)
        self.rescue = self.rescue.astype(bool)
        self.n = len(self.ts)
        self.n_total = n_total
        # chỉ số alert của từng src_ip, theo thời gian
        by_src = np.argsort(self.src, kind="stable")
        bounds = np.flatnonzero(np.diff(self.src[by_src])) + 1
        self.groups = np.split(by_src, bounds) if len(by_src) else []


def split_parts(t, max_dur_ms, max_alerts):
    """Giống pipeline_service.split_long trên 1 cụm (t đã sắp): trả danh sách (đầu, cuối) theo vị trí."""
    parts, start, n = [], 0, len(t)
    while start < n:
        end = min(start + max_alerts, int(np.searchsorted(t, t[start] + max_dur_ms, "right")))
        parts.append((start, end))
        start = end
    return parts


def group_dbscan(d, eps_sec, anti_drop):
    """Mã sự cố cho từng alert (-1 = nhiễu). Giống cluster_alerts + split_long của dịch vụ."""
    inc = np.full(d.n, -1, dtype=np.int64)
    eps_ms = int(round(eps_sec * 1000))
    max_ms = ps.MAX_DURATION_SEC * 1000
    nxt = 0
    for ii in d.groups:
        t = d.ts[ii]
        lab = ps.dbscan_1d(t, eps_ms, ps.MIN_SAMPLES).astype(np.int64)
        if anti_drop:
            r = np.flatnonzero((lab == -1) & d.rescue[ii])
            if len(r):
                base = (lab.max() + 1) if (lab >= 0).any() else 0
                lab[r] = base + ps.dbscan_1d(t[r], eps_ms, 1)
        pos = np.flatnonzero(lab >= 0)
        if not len(pos):
            continue
        o = pos[np.argsort(lab[pos], kind="stable")]           # theo cụm, trong cụm theo thời gian
        cuts = np.flatnonzero(np.diff(lab[o])) + 1
        for members in np.split(o, cuts):
            tc = t[members]
            for a, b in split_parts(tc, max_ms, ps.MAX_ALERTS):
                inc[ii[members[a:b]]] = nxt
                nxt += 1
    return inc


def group_fixed(d, window_sec):
    key = d.src * (2 ** 40) + d.ts // (window_sec * 1000)
    _, inc = np.unique(key, return_inverse=True)
    return inc.astype(np.int64)


def _entropy(counts, total):
    p = counts[counts > 0] / total
    return float(-(p * np.log(p)).sum())


def v_measure(classes, clusters):
    """homogeneity, completeness, V-measure (công thức của Rosenberg & Hirschberg 2007, như sklearn)."""
    n = len(classes)
    if n == 0:
        return 0.0, 0.0, 0.0
    _, c = np.unique(classes, return_inverse=True)
    _, k = np.unique(clusters, return_inverse=True)
    nc, nk = np.bincount(c), np.bincount(k)
    pair = c.astype(np.int64) * (k.max() + 1) + k
    up, ncount = np.unique(pair, return_counts=True)
    pc, pk = up // (k.max() + 1), up % (k.max() + 1)
    h_c, h_k = _entropy(nc, n), _entropy(nk, n)
    h_c_k = float(-(ncount / n * np.log(ncount / nk[pk])).sum())
    h_k_c = float(-(ncount / n * np.log(ncount / nc[pc])).sum())
    hom = 1.0 if h_c == 0 else 1 - h_c_k / h_c
    com = 1.0 if h_k == 0 else 1 - h_k_c / h_k
    v = 0.0 if hom + com == 0 else 2 * hom * com / (hom + com)
    return hom, com, v


def metrics(d, inc):
    noise = inc < 0
    n_inc = int(inc.max()) + 1 if (~noise).any() else 0
    n_lab = len(d.label_names.items)
    ep = d.label * (len(d.src_names.items) + 1) + d.src
    attack_total = int(d.attack.sum())
    attack_noise = int((d.attack & noise).sum())
    episodes = set(np.unique(ep[d.attack]).tolist())

    m = ~noise
    key = inc[m] * n_lab + d.label[m]
    uk, cnt = np.unique(key, return_counts=True)
    ui, ul = uk // n_lab, uk % n_lab
    size = np.bincount(inc[m], minlength=n_inc)
    order = np.lexsort((-cnt, ui))                           # mỗi sự cố: nhãn nhiều nhất đứng đầu
    first = np.ones(len(order), dtype=bool)
    first[1:] = ui[order][1:] != ui[order][:-1]
    top_i, top_l, top_c = ui[order][first], ul[order][first], cnt[order][first]
    att_label = np.array([is_attack_name(x) for x in d.label_names.items], dtype=bool)
    n_att_labels = np.bincount(ui[att_label[ul]], minlength=n_inc)
    has_benign = np.bincount(ui[~att_label[ul]], minlength=n_inc) > 0
    mixed = int(((n_att_labels > 1) | ((n_att_labels > 0) & has_benign)).sum())
    is_att_inc = att_label[top_l] & (top_c * 2 > size[top_i])
    # src của sự cố: lấy từ alert đầu tiên của sự cố
    first_alert = np.full(n_inc, -1, dtype=np.int64)
    idx = np.flatnonzero(m)
    first_alert[inc[idx][::-1]] = idx[::-1]
    inc_src = d.src[first_alert[top_i]]
    detected = {int(l) * (len(d.src_names.items) + 1) + int(s) for l, s in zip(top_l[is_att_inc], inc_src[is_att_inc])}
    detected &= episodes
    attack_inc = int(is_att_inc.sum())

    pred = inc.copy()
    pred[noise] = n_inc + np.arange(int(noise.sum()))
    hom, com, v = v_measure(ep, pred)
    n_in = int(m.sum())
    return {
        "incidents": n_inc,
        "compression_pct": round(100 * (1 - n_inc / d.n), 2) if d.n else None,
        "noise_alerts": int(noise.sum()),
        "attack_alerts": attack_total,
        "attack_coverage_pct": round(100 * (1 - attack_noise / attack_total), 2) if attack_total else None,
        "attack_episodes": len(episodes),
        "episodes_detected": len(detected),
        "attack_incidents": attack_inc,
        "benign_incidents": n_inc - attack_inc,
        "fragmentation": round(attack_inc / len(detected), 2) if detected else None,
        "purity_pct": round(100 * float(top_c.sum()) / n_in, 2) if n_in else None,
        "mixed_incidents": mixed,
        "homogeneity": round(hom, 4), "completeness": round(com, 4), "v_measure": round(v, 4),
    }


def is_attack_name(label):
    return label not in ("BENIGN", "UNKNOWN")


def incident_alerts(d, members):
    """Bản ghi rút gọn (đủ cho RiskScorer.score_incident) của các alert trong 1 sự cố."""
    out = []
    for ts, dst, sig, sev, port in zip(d.ts[members].tolist(), d.dst[members].tolist(), d.sig[members].tolist(),
                                       d.sev[members].tolist(), d.port[members].tolist()):
        sid, desc, cat = d.sig_names.items[sig]
        out.append({"ts_ms": ts, "dest_ip": d.dst_names.items[dst], "dest_port": port, "signature_id": sid,
                    "rule_desc": desc, "category": cat, "severity": sev, "source_type": "suricata"})
    return out


def export_gt(d, inc, scorer, path):
    m = inc >= 0
    idx = np.flatnonzero(m)
    o = idx[np.argsort(inc[idx], kind="stable")]
    cuts = np.flatnonzero(np.diff(inc[o])) + 1
    out = []
    for members in (np.split(o, cuts) if len(o) else []):
        members = members[np.argsort(d.ts[members], kind="stable")]
        src = d.src_names.items[int(d.src[members[0]])]
        dest_ips = [d.dst_names.items[int(i)] for i in dict.fromkeys(d.dst[members].tolist())]
        ports = list(dict.fromkeys(d.port[members].tolist()))
        sig_c = Counter(d.sig[members].tolist())
        lab_c = Counter(d.label_names.items[int(i)] for i in d.label[members].tolist())
        att_c = Counter({k: v for k, v in lab_c.items() if is_attack_name(k)})
        max_sev = int(d.sev[members].max())
        start_ms, end_ms = int(d.ts[members[0]]), int(d.ts[members[-1]])
        score = scorer.score_incident(src, incident_alerts(d, members), dest_ips)   # Risk v2 (+ điểm v1 kèm theo)
        major, cnt = lab_c.most_common(1)[0]
        out.append({
            "incident_id": f"INC-{datetime.fromtimestamp(start_ms / 1000, ps.VN_TZ):%Y%m%d-%H%M%S}-"
                           f"{src.replace('.', '_').replace(':', '_')}",
            "src_ip": src, "dest_ips": dest_ips[:50], "dest_ip_count": len(dest_ips),
            "ports": ports[:50], "port_count": len(ports),
            "start_time": ps.fmt_vn(start_ms), "end_time": ps.fmt_vn(end_ms), "start_ms": start_ms, "end_ms": end_ms,
            "alert_count": len(members), "max_severity": max_sev,
            "risk_score": score["risk_score"], "risk_label": score["risk_label"],
            "risk_breakdown": {k: score[k] for k in ("model", "components", "weights", "contributions", "base_score",
                                                      "correlation", "evidence", "v1")},
            "signatures": [d.sig_names.items[s][0] for s, _ in sig_c.most_common(20)],
            "descriptions": [d.sig_names.items[s][1] for s, _ in sig_c.most_common(10)],
            "signature_counts": {d.sig_names.items[s][1]: c for s, c in sig_c.most_common(10)},
            "source_breakdown": {"suricata": len(members)},
            "ground_truth": {
                "majority_label": major, "majority_share": round(cnt / len(members), 3),
                "is_attack": bool(att_c) and sum(att_c.values()) * 2 > len(members),
                "contains_attack": bool(att_c), "attack_label": att_c.most_common(1)[0][0] if att_c else None,
                "label_counts": dict(lab_c.most_common()),
            },
        })
    out.sort(key=lambda i: i["start_ms"])
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def main():
    ap = argparse.ArgumentParser(description="Đánh giá chất lượng gom nhóm trên CIC-IDS2017")
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=Path("cic_results"))
    ap.add_argument("--eps", type=int, nargs="+", default=[30, 60, 120, 300])
    ap.add_argument("--windows", type=int, nargs="+", default=[60, 300])
    ap.add_argument("--exclude-sig", default=None,
                    help="bỏ các alert có tên chữ ký khớp biểu thức chính quy này (vd lọc nhiễu checksum)")
    ap.add_argument("--assets", type=Path, default=Path(__file__).resolve().parent / "assets_cic.json")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    t0 = time.time()
    print("Đọc dữ liệu...")
    exclude = re.compile(args.exclude_sig, re.I) if args.exclude_sig else None
    d = Data(args.input, exclude)
    if exclude is not None:
        print(f"Đã loại {d.excluded} alert có chữ ký khớp /{args.exclude_sig}/")
    print(f"{d.n} alert hợp lệ / {d.n_total}, {len(d.src_names.items)} IP nguồn, {int(d.attack.sum())} alert tấn công "
          f"({time.time() - t0:.1f}s đọc, RAM đỉnh {peak_mb()} MB)")

    configs = [("DBSCAN", e, ad) for e in args.eps for ad in (True, False)] + [("FixedWindow", w, None) for w in args.windows]
    results, default_inc = [], None
    for method, param, ad in configs:
        t = time.time()
        inc = group_dbscan(d, param, ad) if method == "DBSCAN" else group_fixed(d, param)
        m = metrics(d, inc)
        name = (f"DBSCAN eps={param}s" + (" + Anti-Drop" if ad else " (không Anti-Drop)")) if method == "DBSCAN" \
            else f"Cửa sổ cố định {param}s"
        m = {"config": name, "method": method, "param_sec": param, "anti_drop": ad, **m,
             "elapsed_sec": round(time.time() - t, 3)}
        results.append(m)
        if method == "DBSCAN" and param == ps.EPS_SEC and ad:
            default_inc = inc
        print(f"  {name:38} | {m['incidents']:6} sự cố | nén {m['compression_pct']}% | phủ tấn công "
              f"{m['attack_coverage_pct']}% | đợt {m['episodes_detected']}/{m['attack_episodes']} | phân mảnh "
              f"{m['fragmentation']} | purity {m['purity_pct']}% | trộn {m['mixed_incidents']} | V {m['v_measure']}"
              f" | {m['elapsed_sec']}s")

    meta = {"generated_at": datetime.now().isoformat(timespec="seconds"), "input": str(args.input),
            "exclude_sig": args.exclude_sig, "excluded_alerts": d.excluded,
            "alerts": d.n, "attack_alerts": int(d.attack.sum()), "sources": len(d.src_names.items),
            "min_samples": ps.MIN_SAMPLES, "max_duration_sec": ps.MAX_DURATION_SEC, "max_alerts": ps.MAX_ALERTS,
            "labels": dict(Counter(d.label_names.items[i] for i in d.label.tolist()).most_common()),
            "peak_rss_mb": peak_mb()}
    (args.out / "grouping_eval.json").write_text(json.dumps({"meta": meta, "results": results}, ensure_ascii=False, indent=2),
                                                 encoding="utf-8")
    cols = list(results[0].keys())
    with open(args.out / "grouping_eval.csv", "w", encoding="utf-8-sig") as f:
        f.write(",".join(cols) + "\n")
        for r in results:
            f.write(",".join(f'"{r[c]}"' if isinstance(r[c], str) else str(r[c]) for c in cols) + "\n")
    if default_inc is not None:
        scorer = RiskScorer(asset_file=str(args.assets)) if args.assets.exists() else RiskScorer()
        gt = export_gt(d, default_inc, scorer, args.out / "cic_incidents_gt.json")
        dist = Counter((i["ground_truth"]["majority_label"], i["risk_breakdown"]["v1"]["risk_label"], i["risk_label"])
                       for i in gt)
        print(f"Đã ghi cic_incidents_gt.json: {len(gt)} sự cố (eps={ps.EPS_SEC}s + Anti-Drop). Nhãn x mức rủi ro (v1 -> v2):")
        for (lab, r1, r2), c in sorted(dist.items()):
            print(f"    {lab:32} {r1:9} -> {r2:9} {c}")
    print(f"Đã ghi {args.out}/grouping_eval.json, grouping_eval.csv ({time.time() - t0:.1f}s, RAM đỉnh {peak_mb()} MB)")


if __name__ == "__main__":
    main()
