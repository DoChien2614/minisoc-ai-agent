"""
Kiểm chứng cic/cic_eval_grouping.py (bản mảng numpy, dùng cho hàng triệu alert) cho KẾT QUẢ GIỐNG HỆT cách gom nhóm
của dịch vụ (pipeline_service.cluster_alerts + split_long), và hàm v_measure giống sklearn.

Chạy (SOC CORE, /opt/mini-soc/alert_grouping_stage2, .venv):
    python tests/test_eval_grouping_equiv.py /tmp/fakecic/data/cic_alerts_labeled.jsonl
(file đầu vào: sinh bằng tests/make_fake_cic.py rồi cic/cic_label.py)
"""
import json
import os
import sys

import numpy as np
from sklearn.metrics import homogeneity_completeness_v_measure

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "cic"))
import pipeline_service as ps  # noqa: E402
import cic_eval_grouping as ev  # noqa: E402


def reference(d, eps, anti_drop):
    """Gom nhóm bằng đúng hàm của dịch vụ, trả về tập các sự cố (mỗi sự cố = frozenset chỉ số alert)."""
    out = set()
    for ii in d.groups:
        rows = [{"ts_ms": int(d.ts[i]), "severity": int(d.sev[i]),
                 "rule_desc": d.sig_names.items[int(d.sig[i])][1], "i": int(i)} for i in ii]
        clusters, _ = ps.cluster_alerts(rows, eps_sec=eps, anti_drop=anti_drop)
        for cl in clusters:
            for part in ps.split_long(cl, rows):
                out.add(frozenset(rows[k]["i"] for k in part))
    return out


def as_sets(inc):
    groups = {}
    for i, g in enumerate(inc.tolist()):
        if g >= 0:
            groups.setdefault(g, set()).add(i)
    return {frozenset(v) for v in groups.values()}


def main(path):
    d = ev.Data(path)
    ps.MAX_DURATION_SEC, ps.MAX_ALERTS = 600, 40      # ép cắt sự cố nhiều để kiểm tra split
    n = 0
    for eps in (30, 60, 120, 300):
        for ad in (True, False):
            assert as_sets(ev.group_dbscan(d, eps, ad)) == reference(d, eps, ad), (eps, ad)
            n += 1
    rng = np.random.default_rng(1)
    for _ in range(50):
        a, b = rng.integers(0, 6, 500), rng.integers(0, 40, 500)
        assert np.allclose(ev.v_measure(a, b), homogeneity_completeness_v_measure(a, b))
    print(f"OK: {n} cấu hình gom nhóm trùng khớp với cluster_alerts + split_long; v_measure trùng sklearn (50 ca).")


if __name__ == "__main__":
    main(sys.argv[1])
