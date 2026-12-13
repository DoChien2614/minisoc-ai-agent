#!/usr/bin/env python3
"""
cic_benchmark.py - (chạy trên SOC CORE) đo HIỆU NĂNG / KHẢ NĂNG MỞ RỘNG của pipeline Mini-SOC trên alert CIC-IDS2017.

Alert đi THẲNG vào đúng mã của dịch vụ (pipeline_service.Pipeline: ingest -> DBSCAN + Anti-Drop -> đóng sự cố ->
Risk Score -> SQLite), bỏ qua Wazuh/Indexer: nguồn alert là file cic_alerts_labeled.jsonl (cùng định dạng hit Indexer).
Mỗi lần đo chạy trong MỘT TIẾN TRÌNH CON riêng với DB riêng (soc_cic_<...>.db) -> đo RAM đỉnh chính xác,
không đụng soc.db đang chạy live. Tiến trình con bị giới hạn bộ nhớ (--mem-limit-mb) để không làm OOM Wazuh.

Hai chế độ:
  batch  : nạp toàn bộ N alert 1 lần rồi gom nhóm 1 lần (đo thông lượng thuần: ingest / DBSCAN / tổng).
  replay : phát lại theo đúng thời gian gốc với đồng hồ giả lập, chu kỳ 30 giây như dịch vụ thật
           (đo độ trễ từng chu kỳ -> chứng minh xử lý kịp thời gian thực).

Cỡ dữ liệu: N alert ĐẦU TIÊN theo thời gian (chỉ đọc N dòng đầu file). Nếu N > số alert có thật thì NHÂN BẢN kho alert (dời thời gian mỗi bản
sau thêm 1 giờ sau bản trước) - chỉ dùng cho đo TỐC ĐỘ, không dùng cho đo độ chính xác (ghi rõ "replicated").

Chỉ số: thời gian tổng, thời gian ingest, thời gian DBSCAN, thời gian gom nhóm+chấm điểm, thông lượng (alert/s),
RAM đỉnh (và phần tăng thêm so với lúc bắt đầu), số sự cố, tỷ lệ nén, số alert nhiễu; replay: độ trễ chu kỳ p50/p95/max.

Dùng (thư mục /opt/mini-soc/alert_grouping_stage2, đã kích hoạt .venv):
    python cic/cic_benchmark.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl \
        --out /opt/mini-soc/cic/results --sizes 1000 10000 100000 --repeat 3
"""
import argparse
import bisect
import json
import os
import re
import resource
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GAP_MS = 3_600_000   # khoảng cách giữa các bản nhân bản


# ---------------------------------------------------------------------------
# Tiến trình con: 1 lần đo
# ---------------------------------------------------------------------------
def rss_mb():
    with open("/proc/self/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 2**20


class FileSource:
    """Nguồn alert giả lập Indexer: trả các hit có thời gian trong [gte, lt). Giữ dòng JSON dạng chuỗi (tiết kiệm RAM),
    chỉ parse khi được "kéo" về - tương tự chi phí giải mã kết quả từ Indexer."""

    def __init__(self, path, size, exclude=None):
        # File đầu vào đã SẮP THEO THỜI GIAN (cic_label.py) -> chỉ đọc N dòng đầu, không nạp cả triệu alert vào RAM
        base = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    h = json.loads(line)
                    if exclude is not None and exclude.search(str(((h["_source"].get("data") or {}).get("alert") or {})
                                                                  .get("signature", ""))):
                        continue
                    base.append((h["ts_ms"], line))
                    if len(base) >= size:
                        break
        base.sort(key=lambda x: x[0])
        if not base:
            sys.exit("File đầu vào rỗng")
        self.lines = [l for _, l in base]
        span = base[-1][0] - base[0][0]
        self.entries = []   # (ts_ms, base_index, copy_no)
        k = 0
        while len(self.entries) < size:
            shift = k * (span + GAP_MS)
            for i, (ts, _) in enumerate(base):
                if len(self.entries) >= size:
                    break
                self.entries.append((ts + shift, i, k))
            k += 1
        self.copies = k
        self.real = len(base)
        self.ts = [e[0] for e in self.entries]
        self.truncated = False
        self.fetch_calls = 0

    def hit(self, e):
        ts, i, k = e
        h = json.loads(self.lines[i])
        if k:
            h["_id"] = f"{h['_id']}-r{k}"
            h["_source"]["timestamp"] = datetime.fromtimestamp(ts / 1000, timezone.utc).isoformat(timespec="milliseconds")
        return h

    def fetch(self, gte_ms, lt_ms):
        self.fetch_calls += 1
        lo, hi = bisect.bisect_left(self.ts, gte_ms), bisect.bisect_left(self.ts, lt_ms)
        return [self.hit(e) for e in self.entries[lo:hi]]


def child(args):
    if args.mem_limit_mb:
        lim = args.mem_limit_mb * 2**20
        resource.setrlimit(resource.RLIMIT_AS, (lim, lim))
    sys.path.insert(0, str(ROOT))
    os.chdir(ROOT)
    import pipeline_service as ps
    import soc_store as store
    from risk_scorer import RiskScorer

    ps.DBSCAN_IMPL = args.impl
    t_load = time.perf_counter()
    src = FileSource(args.input, args.size, re.compile(args.exclude_sig, re.I) if args.exclude_sig else None)
    load_sec = time.perf_counter() - t_load

    # Đo thời gian riêng của DBSCAN (bọc hàm cluster_alerts mà Pipeline.group gọi)
    timers = {"dbscan": 0.0}
    orig = ps.cluster_alerts

    def timed(rows, *a, **kw):
        t = time.perf_counter()
        try:
            return orig(rows, *a, **kw)
        finally:
            timers["dbscan"] += time.perf_counter() - t
    ps.cluster_alerts = timed

    db = Path(args.db)
    for suffix in ("", "-wal", "-shm"):
        Path(str(db) + suffix).unlink(missing_ok=True)
    conn = store.connect(db)
    first, last = src.ts[0], src.ts[-1]
    clock = {"now": first / 1000}
    pipe = ps.Pipeline(src, conn=conn, clock=lambda: clock["now"])
    assets = Path(args.assets)
    pipe.scorer = RiskScorer(asset_file=str(assets)) if assets.exists() else RiskScorer()

    rss0 = rss_mb()
    t_ingest = t_group = 0.0
    cycles = []
    t0 = time.perf_counter()
    if args.mode == "batch":
        clock["now"] = (last + 86_400_000) / 1000      # mọi alert đã "tới" và mọi sự cố đã yên lặng đủ lâu
        ps.INITIAL_LOOKBACK_MIN = int((clock["now"] * 1000 - first) / 60_000) + 10
        a = time.perf_counter(); pipe.ingest(); t_ingest = time.perf_counter() - a
        a = time.perf_counter(); pipe.group(); t_group = time.perf_counter() - a
    else:
        step = ps.CYCLE_SEC
        ps.INITIAL_LOOKBACK_MIN = 1
        clock["now"] = first / 1000 + step
        end = (last + (ps.LAG_SEC + ps.EPS_SEC + 3 * step) * 1000) / 1000
        while clock["now"] <= end:
            a = time.perf_counter()
            fetched, new_valid, _ = pipe.ingest()
            b = time.perf_counter()
            if new_valid or pipe._has_open():
                pipe.group()
            c = time.perf_counter()
            t_ingest += b - a
            t_group += c - b
            cycles.append(c - a)
            nxt = clock["now"] + step
            if not pipe._has_open():     # rảnh: nhảy tới chu kỳ chứa alert kế tiếp (không mô phỏng giờ trống)
                j = bisect.bisect_right(src.ts, clock["now"] * 1000)
                if j < len(src.ts) and src.ts[j] / 1000 > nxt:
                    nxt = clock["now"] + step * int((src.ts[j] / 1000 - clock["now"]) // step)
                elif j >= len(src.ts):
                    nxt = max(nxt, end)
            clock["now"] = nxt
    total = time.perf_counter() - t0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024

    q = lambda sql: conn.execute(sql).fetchone()[0]
    valid = q("SELECT COUNT(*) FROM alerts WHERE valid=1")
    incidents = q("SELECT COUNT(*) FROM incidents")
    labels = dict(conn.execute("SELECT risk_label, COUNT(*) FROM incidents GROUP BY risk_label").fetchall())
    res = {
        "size": args.size, "mode": args.mode, "impl": args.impl, "rep": args.rep,
        "real_alerts": src.real, "copies": src.copies, "replicated": src.copies > 1,
        "alerts_ingested": q("SELECT COUNT(*) FROM alerts"), "valid_alerts": valid,
        "incidents": incidents, "open_incidents": q("SELECT COUNT(*) FROM incidents WHERE status='open'"),
        "noise_alerts": q("SELECT COUNT(*) FROM alerts WHERE noise=1"),
        "compression_pct": round(100 * (1 - incidents / valid), 2) if valid else None,
        "risk_labels": labels,
        "load_input_sec": round(load_sec, 3),
        "ingest_sec": round(t_ingest, 3), "group_sec": round(t_group, 3), "dbscan_sec": round(timers["dbscan"], 3),
        "total_sec": round(total, 3), "throughput_alerts_per_sec": round(args.size / total, 1) if total else None,
        "rss_start_mb": round(rss0, 1), "peak_rss_mb": round(peak, 1), "peak_extra_mb": round(peak - rss0, 1),
        "db_size_mb": round(sum(Path(str(db) + s).stat().st_size for s in ("", "-wal") if Path(str(db) + s).exists()) / 2**20, 2),
    }
    if cycles:
        cs = sorted(cycles)
        res.update({"cycles": len(cs), "cycle_p50_sec": round(cs[len(cs) // 2], 4),
                    "cycle_p95_sec": round(cs[int(len(cs) * 0.95) - (len(cs) >= 20)], 4) if len(cs) > 1 else round(cs[0], 4),
                    "cycle_max_sec": round(cs[-1], 4), "cycle_budget_sec": ps.CYCLE_SEC})
    conn.close()
    if not args.keep_db:
        for suffix in ("", "-wal", "-shm"):
            Path(str(db) + suffix).unlink(missing_ok=True)
    print("RESULT " + json.dumps(res, ensure_ascii=False))


# ---------------------------------------------------------------------------
# Tiến trình cha: điều phối các lần đo, tổng hợp
# ---------------------------------------------------------------------------
def run_one(args, size, mode, impl, rep, dbdir):
    db = dbdir / f"soc_cic_{mode}_{impl}_{size}_r{rep}.db"
    cmd = [sys.executable, str(Path(__file__).resolve()), "--child", "--input", str(args.input), "--size", str(size),
           "--mode", mode, "--impl", impl, "--rep", str(rep), "--db", str(db), "--assets", str(args.assets),
           "--mem-limit-mb", str(args.mem_limit_mb)] + (["--keep-db"] if args.keep_db and rep == 1 else []) \
        + (["--exclude-sig", args.exclude_sig] if args.exclude_sig else [])
    env = dict(os.environ, OMP_NUM_THREADS="1", OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1")
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=args.timeout)
    for line in p.stdout.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[7:])
    err = (p.stderr or p.stdout).strip().splitlines()[-3:]
    return {"size": size, "mode": mode, "impl": impl, "rep": rep, "error": " | ".join(err) or f"exit {p.returncode}"}


def summarize(results):
    groups = {}
    for r in results:
        groups.setdefault((r["mode"], r["impl"], r["size"]), []).append(r)
    rows = []
    for (mode, impl, size), rs in sorted(groups.items()):
        ok = [r for r in rs if "error" not in r]
        row = {"mode": mode, "impl": impl, "size": size, "runs": len(rs), "ok_runs": len(ok)}
        if not ok:
            row["error"] = rs[0].get("error")
            rows.append(row)
            continue
        for k in ("total_sec", "ingest_sec", "dbscan_sec", "group_sec", "throughput_alerts_per_sec", "peak_rss_mb",
                  "peak_extra_mb", "cycle_p95_sec", "cycle_max_sec"):
            vals = [r[k] for r in ok if r.get(k) is not None]
            if vals:
                row[k] = round(statistics.mean(vals), 3)
                if len(vals) > 1 and k in ("total_sec", "dbscan_sec", "peak_rss_mb"):
                    row[k + "_std"] = round(statistics.stdev(vals), 3)
        for k in ("incidents", "noise_alerts", "compression_pct", "replicated", "copies", "real_alerts", "cycles", "db_size_mb"):
            if k in ok[0]:
                row[k] = ok[0][k]
        rows.append(row)
    return rows


def main():
    ap = argparse.ArgumentParser(description="Đo hiệu năng pipeline Mini-SOC trên alert CIC-IDS2017")
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=Path("cic_results"))
    ap.add_argument("--sizes", type=int, nargs="+", default=[1000, 10000, 100000])
    ap.add_argument("--modes", nargs="+", default=["batch", "replay"], choices=["batch", "replay"])
    ap.add_argument("--impls", nargs="+", default=["fast", "sklearn"], choices=["fast", "sklearn"])
    ap.add_argument("--sklearn-max", type=int, default=10000,
                    help="chỉ chạy sklearn DBSCAN với cỡ <= giá trị này (sklearn có thể ngốn RAM O(n^2))")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--mem-limit-mb", type=int, default=1500, help="giới hạn bộ nhớ ảo mỗi tiến trình đo (0 = không)")
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--assets", type=Path, default=Path(__file__).resolve().parent / "assets_cic.json")
    ap.add_argument("--keep-db", action="store_true", help="giữ lại DB của lần đo đầu mỗi cấu hình (để xem/đánh giá)")
    ap.add_argument("--exclude-sig", default=None,
                    help="bỏ các alert có tên chữ ký khớp biểu thức chính quy này (vd lọc nhiễu checksum)")
    # tham số nội bộ cho tiến trình con
    ap.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--size", type=int, help=argparse.SUPPRESS)
    ap.add_argument("--mode", help=argparse.SUPPRESS)
    ap.add_argument("--impl", default="fast", help=argparse.SUPPRESS)
    ap.add_argument("--rep", type=int, default=1, help=argparse.SUPPRESS)
    ap.add_argument("--db", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.child:
        return child(args)

    args.input = args.input.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    dbdir = args.out / "db"
    dbdir.mkdir(exist_ok=True)
    plan = [(s, m, i) for m in args.modes for i in args.impls for s in args.sizes
            if not (i == "sklearn" and s > args.sklearn_max)]
    print(f"Kế hoạch: {len(plan)} cấu hình x {args.repeat} lần = {len(plan) * args.repeat} lần đo")
    results = []
    for rep in range(1, args.repeat + 1):
        for size, mode, impl in plan:
            t = time.time()
            r = run_one(args, size, mode, impl, rep, dbdir)
            results.append(r)
            if "error" in r:
                print(f"  [{rep}] {mode:6} {impl:7} N={size:>7}: LỖI {r['error'][:200]}")
            else:
                print(f"  [{rep}] {mode:6} {impl:7} N={size:>7}: tổng {r['total_sec']:8.2f}s | DBSCAN {r['dbscan_sec']:7.3f}s"
                      f" | RAM đỉnh {r['peak_rss_mb']:7.1f} MB | {r['incidents']} sự cố | nén {r['compression_pct']}%"
                      + (f" | chu kỳ max {r['cycle_max_sec']}s" if 'cycle_max_sec' in r else "")
                      + (f" | NHÂN BẢN x{r['copies']}" if r["replicated"] else "") + f" ({time.time() - t:.0f}s)")
            (args.out / "benchmark_raw.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    rows = summarize(results)
    meta = {"generated_at": datetime.now().isoformat(timespec="seconds"), "input": str(args.input), "exclude_sig": args.exclude_sig,
            "repeat": args.repeat, "mem_limit_mb": args.mem_limit_mb, "host_cpu_count": os.cpu_count()}
    (args.out / "benchmark_summary.json").write_text(json.dumps({"meta": meta, "rows": rows}, ensure_ascii=False, indent=2),
                                                     encoding="utf-8")
    cols = ["mode", "impl", "size", "ok_runs", "total_sec", "total_sec_std", "ingest_sec", "dbscan_sec", "group_sec",
            "throughput_alerts_per_sec", "peak_rss_mb", "peak_extra_mb", "incidents", "compression_pct", "noise_alerts",
            "cycle_p95_sec", "cycle_max_sec", "replicated", "copies", "error"]
    with open(args.out / "benchmark_summary.csv", "w", encoding="utf-8-sig") as f:
        f.write(",".join(cols) + "\n")
        for r in rows:
            f.write(",".join(str(r.get(c, "")) for c in cols) + "\n")
    print("\nTỔNG HỢP (trung bình các lần lặp):")
    for r in rows:
        if "error" in r:
            print(f"  {r['mode']:6} {r['impl']:7} N={r['size']:>7}: LỖI ({r['error'][:120]})")
        else:
            print(f"  {r['mode']:6} {r['impl']:7} N={r['size']:>7}: {r['total_sec']:8.2f}s ±{r.get('total_sec_std', 0)}"
                  f" | DBSCAN {r['dbscan_sec']:.3f}s | {r['throughput_alerts_per_sec']:>9} alert/s"
                  f" | RAM {r['peak_rss_mb']} MB (+{r['peak_extra_mb']}) | {r['incidents']} sự cố")
    print(f"Đã ghi {args.out}/benchmark_summary.json, benchmark_summary.csv, benchmark_raw.json")


if __name__ == "__main__":
    main()
