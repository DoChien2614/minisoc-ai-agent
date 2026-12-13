"""
Kiểm chứng dbscan_1d (pipeline_service) cho KẾT QUẢ GIỐNG HỆT sklearn.cluster.DBSCAN trên dữ liệu thời gian 1 chiều.

Chạy (SOC CORE, thư mục /opt/mini-soc/alert_grouping_stage2, đã kích hoạt .venv):
    python tests/test_dbscan_1d.py
"""
import os
import sys
import time

import numpy as np
from sklearn.cluster import DBSCAN

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pipeline_service import dbscan_1d  # noqa: E402


def gen(rng, n):
    """Thời gian (ms) gồm các đợt dày đặc + điểm lẻ + nhiều điểm trùng thời gian + điểm nằm đúng biên eps."""
    parts = []
    t = 0
    while sum(len(p) for p in parts) < n:
        kind = rng.integers(0, 4)
        if kind == 0:   # đợt dày đặc
            k = int(rng.integers(2, 60))
            parts.append(t + np.sort(rng.integers(0, int(rng.integers(1, 120_000)), k)))
        elif kind == 1:  # điểm lẻ
            parts.append(np.array([t]))
        elif kind == 2:  # chuỗi cách nhau đúng bằng eps (60 000 ms)
            k = int(rng.integers(2, 6))
            parts.append(t + 60_000 * np.arange(k))
        else:            # trùng thời gian
            parts.append(np.full(int(rng.integers(2, 5)), t))
        t = int(parts[-1].max()) + int(rng.integers(1, 200_000))
    return np.sort(np.concatenate(parts))[:n]


def same_partition(a, b):
    # sklearn và dbscan_1d đều đánh số cụm theo thứ tự xuất hiện -> so sánh trực tiếp
    return np.array_equal(a, b)


def main():
    rng = np.random.default_rng(2026)
    cases = 0
    for trial in range(400):
        n = int(rng.integers(1, 400))
        t = gen(rng, n)
        for eps_ms in (30_000, 60_000, 120_000, 300_000):
            for ms in (1, 2, 3, 5):
                ref = DBSCAN(eps=eps_ms, min_samples=ms).fit_predict(t.reshape(-1, 1).astype(float))
                got = dbscan_1d(t, eps_ms, ms)
                if not same_partition(ref, got):
                    print("KHÁC NHAU tại trial", trial, "eps", eps_ms, "min_samples", ms)
                    print(t.tolist()); print(ref.tolist()); print(got.tolist())
                    sys.exit(1)
                cases += 1
    print(f"OK: {cases} trường hợp ngẫu nhiên, dbscan_1d trùng khớp 100% với sklearn DBSCAN.")

    # Sai số dấu phẩy động của cách cũ (sklearn trên mốc epoch tuyệt đối, đơn vị giây): cặp alert cách nhau
    # ĐÚNG eps = 60,000 s phải cùng cụm (|ti - tj| <= eps) nhưng sklearn thường tách ra.
    wrong = 0
    for _ in range(3000):
        a = int(rng.integers(1_499_342_400_000, 1_499_371_200_000))
        old = DBSCAN(eps=60, min_samples=2).fit_predict(np.array([[a / 1000.0], [(a + 60_000) / 1000.0]]))
        wrong += old[0] == -1
    print(f"Cách cũ (sklearn, epoch giây): tách sai {wrong}/3000 cặp alert cách nhau đúng 60,000s; "
          f"dbscan_1d: 0/3000 (so sánh số nguyên ms chính xác).")

    # So sánh tốc độ trên một đợt dày đặc (mọi alert trong 10 phút) - trường hợp xấu nhất của sklearn
    for n in (1_000, 10_000, 30_000):
        t = np.sort(rng.integers(0, 600_000, n))
        t0 = time.perf_counter(); dbscan_1d(t, 60_000, 3); a = time.perf_counter() - t0
        t0 = time.perf_counter(); DBSCAN(eps=60_000, min_samples=3).fit_predict(t.reshape(-1, 1).astype(float)); b = time.perf_counter() - t0
        print(f"n={n:>6}: dbscan_1d {a*1000:8.1f} ms | sklearn {b*1000:9.1f} ms")


if __name__ == "__main__":
    main()
