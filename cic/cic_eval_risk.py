#!/usr/bin/env python3
"""
cic_eval_risk.py - (chạy trên SOC CORE) đánh giá CHẤM ĐIỂM & XẾP HẠNG ƯU TIÊN sự cố trên CIC-IDS2017 (vấn đề B).

Gom nhóm đúng như dịch vụ (DBSCAN eps 60s + Anti-Drop + cắt 900s/5000 alert, giống cic_eval_grouping.py), rồi xếp hạng
các sự cố theo từng "bộ xếp hạng" và chấm bằng nhãn CIC (khách quan, không gõ tay như evaluate_prioritization.py cũ):
  - Max severity       : severity cao nhất của sự cố (cách làm "mặc định" của SIEM)
  - Số alert           : sự cố càng nhiều alert càng ưu tiên
  - Risk v1            : công thức cũ 0.35 S + 0.25 A + 0.25 I + 0.15 F (S = severity cao nhất)
  - Risk v2            : S theo bằng chứng/giai đoạn + A theo nạn nhân + điểm thưởng tương quan (evidence.py)
  - Ablation của v2    : bỏ từng thành phần mới để thấy đóng góp của nó

Mức liên quan (ground truth) của một sự cố = theo nhãn tấn công chiếm đa số trong sự cố (BENIGN/UNKNOWN = 0);
với --relevance contains: sự cố chứa >= 1 alert tấn công được tính là tấn công (lấy loại nặng nhất):
  3 = Infiltration (máy bị chiếm, reverse shell)       2 = tấn công web (Brute Force, XSS, SQLi) vào máy chủ
  1 = Infiltration - Portscan (quét nội bộ)            nhãn tấn công khác = 2
P@k, R@k, AP dùng nhãn nhị phân (tấn công / không); NDCG@k dùng mức liên quan 0-3.
Điểm bằng nhau: lấy KỲ VỌNG trên 200 lần xáo ngẫu nhiên thứ tự các sự cố cùng điểm (công bằng giữa các bộ xếp hạng).

Dùng (thư mục /opt/mini-soc/alert_grouping_stage2, .venv):
    python cic/cic_eval_risk.py --input /opt/mini-soc/cic/data/cic_alerts_labeled_corrected.jsonl \\
        --out /opt/mini-soc/cic/results_risk_corrected --exclude-sig "TCPv4 invalid checksum"
"""
import argparse
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pipeline_service as ps  # noqa: E402
from cic_eval_grouping import Data, group_dbscan, incident_alerts, is_attack_name, peak_mb  # noqa: E402
from risk_scorer import RiskScorer  # noqa: E402

GRADE = {"Infiltration": 3, "Web Attack - Sql Injection": 2, "Web Attack - XSS": 2, "Web Attack - Brute Force": 2,
         "Infiltration - Portscan": 1}
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
KS = [5, 10, 15, 20, 50]


def grade_of(label):
    return 0 if not is_attack_name(label) else GRADE.get(label, 2)


def build_incidents(d, inc, scorer, relevance="majority"):
    m = inc >= 0
    idx = np.flatnonzero(m)
    o = idx[np.argsort(inc[idx], kind="stable")]
    cuts = np.flatnonzero(np.diff(inc[o])) + 1
    out = []
    for members in (np.split(o, cuts) if len(o) else []):
        members = members[np.argsort(d.ts[members], kind="stable")]
        src = d.src_names.items[int(d.src[members[0]])]
        alerts = incident_alerts(d, members)
        sc = scorer.score_incident(src, alerts)
        lab_c = Counter(d.label_names.items[int(i)] for i in d.label[members].tolist())
        att_c = Counter({k: v for k, v in lab_c.items() if is_attack_name(k)})
        is_att = bool(att_c) and (relevance == "contains" or sum(att_c.values()) * 2 > len(members))
        label = att_c.most_common(1)[0][0] if is_att else lab_c.most_common(1)[0][0]
        if is_att and relevance == "contains":   # sự cố CHỨA tấn công: lấy nhãn tấn công nặng nhất
            label = max(att_c, key=lambda k: (grade_of(k), att_c[k]))
        start_ms = int(d.ts[members[0]])
        out.append({
            "incident_id": f"INC-{datetime.fromtimestamp(start_ms / 1000, ps.VN_TZ):%Y%m%d-%H%M%S}-{src.replace('.', '_')}",
            "src_ip": src, "start_time": ps.fmt_vn(start_ms), "alert_count": len(members),
            "max_severity": int(d.sev[members].max()), "label": label, "is_attack": is_att, "grade": grade_of(label) if is_att else 0,
            "v1": sc["v1"]["risk_score"], "v1_label": sc["v1"]["risk_label"],
            "v2": sc["risk_score"], "v2_label": sc["risk_label"],
            "comp": sc["components"], "v1_S": sc["v1"]["S_rule"], "base": sc["base_score"],
            "rules": [r["id"] for r in sc["correlation"]["rules"]], "bonus": sc["correlation"]["bonus"],
            "max_stage": sc["evidence"]["max_stage_name"], "key_evidence": sc["evidence"]["key_evidence"],
            "v1_A": None,
        })
        out[-1]["v1_A"] = scorer.calculate_cluster_score_detailed(src, list(dict.fromkeys(a["dest_ip"] for a in alerts)),
                                                                  0, 1)["components"]["A_criticality"]
    return out


def ablations(incs, w):
    """Điểm của các biến thể v2 khi bỏ từng thành phần mới (tính lại từ thành phần đã lưu)."""
    def score(i, s=None, a=None, drop=()):
        from evidence import BONUS, BONUS_CAP
        s = i["comp"]["S_rule"] if s is None else s
        a = i["comp"]["A_criticality"] if a is None else a
        b = min(BONUS_CAP, sum(BONUS.get(r, 0.0) for r in i["rules"] if r not in drop))
        return min(10.0, w["w1"] * s + w["w2"] * a + w["w3"] * i["comp"]["I_reputation"] + w["w4"] * i["comp"]["F_frequency"] + b)
    return {
        "v2 - bỏ S theo bằng chứng (S = max severity)": [score(i, s=max(i["v1_S"], 10.0 if "COMPROMISE" in i["rules"] else 0))
                                                          for i in incs],
        "v2 - bỏ điểm thưởng tương quan (B = 0)": [score(i, drop=("COMPROMISE", "MULTI_STAGE", "INTERNAL_SRC")) for i in incs],
        "v2 - bỏ C2 COMPROMISE": [score(i, drop=("COMPROMISE",)) for i in incs],
        "v2 - bỏ C3 MULTI_STAGE": [score(i, drop=("MULTI_STAGE",)) for i in incs],
        "v2 - bỏ C4 INTERNAL_SRC (+ A theo nạn nhân)": [score(i, a=i["v1_A"], drop=("INTERNAL_SRC",)) for i in incs],
    }


def dcg(g):
    return float(((2.0 ** g - 1) / np.log2(np.arange(2, len(g) + 2))).sum())


def rank_metrics(scores, grades, reps=200, seed=7):
    scores, grades = np.asarray(scores, float), np.asarray(grades, float)
    rel = grades > 0
    n_rel = int(rel.sum())
    ideal = np.sort(grades)[::-1]
    rng = np.random.default_rng(seed)
    acc = defaultdict(float)
    for _ in range(reps):
        order = np.lexsort((rng.permutation(len(scores)), -scores))
        g, r = grades[order], rel[order]
        for k in KS:
            acc[f"P@{k}"] += r[:k].sum() / k
            acc[f"R@{k}"] += r[:k].sum() / n_rel if n_rel else 0
            idcg = dcg(ideal[:k])
            acc[f"NDCG@{k}"] += dcg(g[:k]) / idcg if idcg else 0
        hits = np.flatnonzero(r)
        acc["AP"] += float(np.mean(np.arange(1, len(hits) + 1) / (hits + 1))) if len(hits) else 0
        acc["R-Prec"] += r[:n_rel].sum() / n_rel if n_rel else 0
        acc["Hạng sự cố tấn công cuối"] += (hits[-1] + 1) if len(hits) else 0
    return {k: round(100 * v / reps, 2) if k != "Hạng sự cố tấn công cuối" else round(v / reps, 1) for k, v in acc.items()}


def label_metrics(labels, is_att):
    labels, is_att = np.asarray(labels), np.asarray(is_att, bool)
    hi = np.isin(labels, ["HIGH", "CRITICAL"])
    cr = labels == "CRITICAL"
    return {
        "sự cố >= HIGH": int(hi.sum()), "tấn công >= HIGH": int((hi & is_att).sum()),
        "BENIGN >= HIGH (báo động giả)": int((hi & ~is_att).sum()),
        "recall tấn công >= HIGH %": round(100 * (hi & is_att).sum() / is_att.sum(), 2) if is_att.sum() else None,
        "precision >= HIGH %": round(100 * (hi & is_att).sum() / hi.sum(), 2) if hi.sum() else None,
        "sự cố CRITICAL": int(cr.sum()), "tấn công CRITICAL": int((cr & is_att).sum()),
    }


def main():
    ap = argparse.ArgumentParser(description="Đánh giá chấm điểm & xếp hạng sự cố trên CIC-IDS2017 (Risk v1 vs v2)")
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=Path("cic_results_risk"))
    ap.add_argument("--exclude-sig", default=None)
    ap.add_argument("--assets", type=Path, default=Path(__file__).resolve().parent / "assets_cic.json")
    ap.add_argument("--reps", type=int, default=200, help="số lần xáo thứ tự các sự cố bằng điểm")
    ap.add_argument("--relevance", choices=["majority", "contains"], default="majority",
                    help="majority: sự cố là tấn công nếu alert tấn công chiếm đa số (mặc định); "
                         "contains: sự cố CHỨA >= 1 alert tấn công (nhãn = loại tấn công nặng nhất trong sự cố)")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    exclude = re.compile(args.exclude_sig, re.I) if args.exclude_sig else None
    print("Đọc dữ liệu...")
    d = Data(args.input, exclude)
    print(f"{d.n} alert hợp lệ (đã loại {d.excluded}), {int(d.attack.sum())} alert tấn công, RAM đỉnh {peak_mb()} MB")
    inc = group_dbscan(d, ps.EPS_SEC, True)
    scorer = RiskScorer(asset_file=str(args.assets))
    incs = build_incidents(d, inc, scorer, args.relevance)
    grades = [i["grade"] for i in incs]
    is_att = [i["is_attack"] for i in incs]
    print(f"{len(incs)} sự cố, {sum(is_att)} sự cố tấn công: {dict(Counter(i['label'] for i in incs if i['is_attack']))}"
          f" ({time.time() - t0:.1f}s)")

    rankers = {
        "Max severity": [i["max_severity"] for i in incs],
        "Số alert": [i["alert_count"] for i in incs],
        "Risk v1": [i["v1"] for i in incs],
        "Risk v2": [i["v2"] for i in incs],
        **ablations(incs, scorer.weights),
    }
    rows = []
    print(f"\n{'Bộ xếp hạng':48} " + " ".join(f"{k:>8}" for k in ("P@10", "R@10", "NDCG@10", "NDCG@20", "AP", "Hạng cuối")))
    for name, sc in rankers.items():
        m = rank_metrics(sc, grades, args.reps)
        rows.append({"ranker": name, **m})
        print(f"{name:48} {m['P@10']:8} {m['R@10']:8} {m['NDCG@10']:8} {m['NDCG@20']:8} {m['AP']:8} "
              f"{m['Hạng sự cố tấn công cuối']:9}")

    lab_rows = {"Risk v1": label_metrics([i["v1_label"] for i in incs], is_att),
                "Risk v2": label_metrics([i["v2_label"] for i in incs], is_att)}
    print("\nMức rủi ro (ngưỡng HIGH = cần xử lý):")
    for name, m in lab_rows.items():
        print(f"  {name}: " + " | ".join(f"{k} {v}" for k, v in m.items()))
    matrix = Counter((i["label"], i["v1_label"], i["v2_label"]) for i in incs)
    print("\nNhãn x mức rủi ro (v1 -> v2):")
    for (lab, a, b), c in sorted(matrix.items(), key=lambda x: (x[0][0], LEVELS.index(x[0][1]), LEVELS.index(x[0][2]))):
        print(f"    {lab:28} {a:9} -> {b:9} {c}")
    rule_by_label = defaultdict(Counter)
    for i in incs:
        for r in i["rules"]:
            rule_by_label[r][i["label"]] += 1
    print("\nLuật tương quan kích hoạt (theo nhãn sự cố):")
    for r, c in rule_by_label.items():
        print(f"    {r:14} {dict(c)}")

    top = sorted(incs, key=lambda i: (-i["v2"], i["start_time"]))[:30]
    print("\nTop 15 sự cố theo Risk v2:")
    for k, i in enumerate(top[:15], 1):
        print(f"  {k:2}. {i['v2']:5} {i['v2_label']:8} (v1 {i['v1']:5}) {i['label']:26} {i['src_ip']:15} "
              f"n={i['alert_count']:5} {i['max_stage']:20} {','.join(i['rules'])}")
    benign_hi = [i for i in incs if not i["is_attack"] and i["v2_label"] in ("HIGH", "CRITICAL")]
    if benign_hi:
        print(f"\nBENIGN còn >= HIGH theo v2 ({len(benign_hi)}):")
        for i in sorted(benign_hi, key=lambda i: -i["v2"])[:10]:
            ev = "; ".join(f"{st}: {sig[0][:60]}" for st, sig in i["key_evidence"].items() if sig)
            print(f"    {i['v2']:5} {i['src_ip']:15} n={i['alert_count']:5} {','.join(i['rules'])} | {ev}")

    meta = {"generated_at": datetime.now().isoformat(timespec="seconds"), "input": str(args.input),
            "exclude_sig": args.exclude_sig, "relevance": args.relevance, "alerts": d.n, "incidents": len(incs), "attack_incidents": sum(is_att),
            "grade_map": GRADE, "ks": KS, "tie_shuffles": args.reps, "peak_rss_mb": peak_mb()}
    (args.out / "risk_eval.json").write_text(json.dumps(
        {"meta": meta, "ranking": rows, "labels": lab_rows,
         "label_matrix": [{"label": a, "v1": b, "v2": c, "count": n} for (a, b, c), n in matrix.items()],
         "rules_by_label": {r: dict(c) for r, c in rule_by_label.items()}, "incidents": incs},
        ensure_ascii=False, indent=2), encoding="utf-8")
    cols = list(rows[0].keys())
    with open(args.out / "risk_eval.csv", "w", encoding="utf-8-sig") as f:
        f.write(",".join(cols) + "\n")
        for r in rows:
            f.write(",".join(f'"{r[c]}"' if isinstance(r[c], str) else str(r[c]) for c in cols) + "\n")
    print(f"\nĐã ghi {args.out}/risk_eval.json, risk_eval.csv ({time.time() - t0:.1f}s, RAM đỉnh {peak_mb()} MB)")


if __name__ == "__main__":
    main()
