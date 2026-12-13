"""
pipeline_service.py - Dịch vụ pipeline chạy nền liên tục (G5-06), systemd unit: minisoc-pipeline.

Mỗi chu kỳ (mặc định 30 giây):
  1. INGEST  : kéo alert MỚI từ Wazuh Indexer theo checkpoint, lùi lại OVERLAP (2 phút) để không sót alert
               đến muộn; loại trùng theo alert_id (_id của Indexer). Tự chia nhỏ khoảng thời gian khi > 10.000 alert.
  2. GROUP   : chạy DBSCAN (eps=60s, min_samples=3) + Anti-Drop chỉ trên "alert đang hoạt động"
               (alert mới chưa thuộc sự cố nào + alert của các sự cố còn MỞ). Sự cố đã ĐÓNG được giữ nguyên.
  3. CLOSE   : watermark = now - LAG. Sự cố ĐÓNG khi không có alert mới trong EPS giây tính đến watermark,
               hoặc bị cắt khi dài quá MAX_DURATION / nhiều quá MAX_ALERTS (chống "density chaining"
               khi replay pcap liên tục hàng chục phút).
  4. SCORE   : chấm Risk Score (risk_scorer.RiskScorer, mặc định v2 = bằng chứng + tương quan) cho từng sự cố, ghi SQLite.

Chạy thử bằng tay (trong thư mục dự án, đã kích hoạt .venv):
    python3 pipeline_service.py            # chạy liên tục
    python3 pipeline_service.py --once     # chạy 1 chu kỳ rồi thoát
"""
import argparse
import json
import logging
import os
import re
import signal
import sys
import time
from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo

import numpy as np
from sklearn.cluster import DBSCAN

import soc_store as store
from risk_scorer import RiskScorer

VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")


def env_int(name, default):
    return int(os.getenv(name, str(default)))


CYCLE_SEC = env_int("MINISOC_CYCLE_SEC", 30)            # chu kỳ xử lý
OVERLAP_SEC = env_int("MINISOC_OVERLAP_SEC", 120)        # lùi checkpoint để bắt alert đến muộn
LAG_SEC = env_int("MINISOC_LAG_SEC", 120)                # độ trễ ghi nhận tối đa dự kiến (watermark)
EPS_SEC = env_int("MINISOC_EPS_SEC", 60)                 # eps của DBSCAN = khoảng yên lặng để đóng sự cố
MIN_SAMPLES = env_int("MINISOC_MIN_SAMPLES", 3)
MAX_DURATION_SEC = env_int("MINISOC_MAX_DURATION_SEC", 900)   # sự cố dài tối đa 15 phút
MAX_ALERTS = env_int("MINISOC_MAX_ALERTS", 5000)              # sự cố tối đa 5000 alert
INITIAL_LOOKBACK_MIN = env_int("MINISOC_INITIAL_LOOKBACK_MIN", 120)  # lần chạy đầu kéo bao nhiêu phút
PAGE_SIZE = 10000                                        # giới hạn mặc định index.max_result_window
ANTI_DROP_RE = re.compile(r"SQL Injection|Exploit|Brute", re.I)
ANTI_DROP_SEVERITY = 8
# Cài đặt DBSCAN: "fast" = DBSCAN 1 chiều chính xác O(n log n), bộ nhớ O(n) (dbscan_1d, cho kết quả giống hệt
# sklearn khi dữ liệu đã sắp theo thời gian); "sklearn" = sklearn.cluster.DBSCAN (bản cũ, bộ nhớ có thể O(n^2)
# khi hàng chục nghìn alert dồn trong vài phút).
DBSCAN_IMPL = os.getenv("MINISOC_DBSCAN_IMPL", "fast").lower()
# Wazuh gán MỌI cảnh báo Suricata level 3 (rule 86601) -> mất độ nghiêm trọng của chính Suricata.
# Ánh xạ alert.severity của Suricata (priority 1 = cao nhất) sang thang level: severity = max(level Wazuh, ánh xạ).
SURICATA_PRIORITY_LEVEL = {1: 9, 2: 6, 3: 3, 4: 2}
SURICATA_SEVERITY_MAP = os.getenv("MINISOC_SURICATA_SEVERITY_MAP", "1") == "1"
# Mô hình chấm điểm: "v2" = bằng chứng theo giai đoạn + tương quan (vấn đề B, mặc định); "v1" = công thức cũ.
# Với v2, sự cố vẫn lưu kèm điểm v1 (risk_breakdown.v1) để so sánh.
RISK_MODEL = os.getenv("MINISOC_RISK_MODEL", "v2").lower()

log = logging.getLogger("minisoc-pipeline")


# ---------------------------------------------------------------------------
# Chuẩn hóa alert (giống run_live_grouping.normalize_alert)
# ---------------------------------------------------------------------------
def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_ts_ms(ts) -> int:
    """'2026-11-22T08:22:52.641+0700' -> epoch ms."""
    text = str(ts).strip()
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text).replace("Z", "+00:00")
    return int(datetime.fromisoformat(text).timestamp() * 1000)


def normalize_alert(hit: dict) -> dict:
    source = hit["_source"]
    rule = source.get("rule", {}) or {}
    groups = rule.get("groups", []) or []
    n = {
        "alert_id": hit.get("_id", ""),
        "timestamp": source.get("timestamp", ""),
        "src_ip": "Unknown",
        "dest_ip": (source.get("agent", {}) or {}).get("ip", "Unknown"),
        "dest_port": 0,
        "signature_id": rule.get("id", "Unknown"),
        "protocol": (source.get("data", {}) or {}).get("protocol", "TCP"),
        "severity": safe_int(rule.get("level", 0)),
        "rule_desc": rule.get("description", ""),
        "agent_name": (source.get("agent", {}) or {}).get("name", "Unknown"),
        "source_type": "suricata" if "suricata" in groups else "wazuh",
    }
    if groups:
        n["groups"] = [str(g) for g in groups]
    data = source.get("data")
    if isinstance(data, dict):
        n["src_ip"] = data.get("srcip", data.get("src_ip", "Unknown"))
        n["dest_ip"] = data.get("dstip", data.get("dest_ip", n["dest_ip"]))
        n["protocol"] = data.get("proto", data.get("protocol", n["protocol"]))
        n["dest_port"] = safe_int(data.get("destport", data.get("dest_port", data.get("port", 0))))
        alert = data.get("alert")
        if isinstance(alert, dict) and "signature_id" in alert:
            n["signature_id"] = str(alert["signature_id"])
        if isinstance(alert, dict):  # dùng cho phân loại giai đoạn tấn công (evidence.py)
            if alert.get("signature"):
                n["signature"] = str(alert["signature"])
            if alert.get("category"):
                n["category"] = str(alert["category"])
        if n["source_type"] == "suricata" and isinstance(alert, dict) and SURICATA_SEVERITY_MAP:
            prio = safe_int(alert.get("severity"), 0)
            if prio in SURICATA_PRIORITY_LEVEL:
                n["ids_priority"] = prio
                n["severity"] = max(n["severity"], SURICATA_PRIORITY_LEVEL[prio])
        # Cảnh báo trên gói tin TRẢ LỜI (máy chủ -> client), vd "ET ATTACK_RESPONSE Output of id command":
        # Suricata ghi src_ip = máy chủ nạn nhân. Đảo lại để IP nguồn luôn là bên khởi tạo kết nối (kẻ tấn công),
        # tránh tách thành sự cố riêng mang IP của nạn nhân.
        sig = str((alert or {}).get("signature", "")) if isinstance(alert, dict) else ""
        if n["source_type"] == "suricata" and (data.get("direction") == "to_client" or "ATTACK_RESPONSE" in sig):
            n["src_ip"], n["dest_ip"] = n["dest_ip"], n["src_ip"]
            n["dest_port"] = safe_int(data.get("src_port", data.get("srcport", n["dest_port"])))
            n["swapped_direction"] = True
    return n


# ---------------------------------------------------------------------------
# Nguồn alert: Wazuh Indexer (có thể thay bằng nguồn giả lập khi kiểm thử)
# ---------------------------------------------------------------------------
class IndexerSource:
    def __init__(self):
        from wazuh_indexer_client import WazuhIndexerClient
        self.client = WazuhIndexerClient().client
        self.truncated = False

    def _search(self, gte_ms, lt_ms):
        body = {"query": {"range": {"timestamp": {"gte": gte_ms, "lt": lt_ms, "format": "epoch_millis"}}},
                "sort": [{"timestamp": {"order": "asc"}}], "size": PAGE_SIZE, "track_total_hits": True}
        res = self.client.search(body=body, index="wazuh-alerts-*")
        return res["hits"]["total"]["value"], res["hits"]["hits"]

    def fetch(self, gte_ms, lt_ms):
        """Lấy toàn bộ alert trong [gte, lt). Nếu > 10.000 alert thì chia đôi khoảng thời gian (đệ quy)."""
        total, hits = self._search(gte_ms, lt_ms)
        if total <= len(hits):
            return hits
        if lt_ms - gte_ms <= 1000:  # > 10.000 alert trong 1 giây: chấp nhận cắt, ghi cảnh báo
            self.truncated = True
            log.warning("Hơn %d alert trong 1 giây tại %d, dữ liệu bị cắt bớt", PAGE_SIZE, gte_ms)
            return hits
        mid = (gte_ms + lt_ms) // 2
        return self.fetch(gte_ms, mid) + self.fetch(mid, lt_ms)


# ---------------------------------------------------------------------------
# Gom nhóm một nguồn tấn công (src_ip)
# ---------------------------------------------------------------------------
def fmt_vn(ms):
    return datetime.fromtimestamp(ms / 1000, VN_TZ).strftime("%Y-%m-%d %H:%M:%S")


def dbscan_1d(times_ms, eps_ms, min_samples):
    """DBSCAN chính xác trên 1 chiều (thời gian, đơn vị ms nguyên), trả nhãn giống sklearn.cluster.DBSCAN
    (metric euclid, |ti - tj| <= eps): -1 là nhiễu, cụm đánh số tăng dần theo thời gian.
    Độ phức tạp O(n log n), bộ nhớ O(n) - không dựng ma trận lân cận như sklearn.
      - điểm lõi: có >= min_samples điểm (kể cả chính nó) trong [t - eps, t + eps]
      - hai điểm lõi liên tiếp (theo thời gian) cách nhau <= eps thì cùng cụm
      - điểm biên: thuộc cụm của điểm lõi gần nhất BÊN TRÁI nếu cách <= eps, nếu không thì điểm lõi gần nhất
        bên phải (sklearn duyệt theo thứ tự chỉ số nên cụm sớm hơn "nhận" điểm biên trước)."""
    t_in = np.asarray(times_ms, dtype=np.int64)
    n = len(t_in)
    labels_out = -np.ones(n, dtype=np.int64)
    if n == 0:
        return labels_out
    order = np.argsort(t_in, kind="stable")
    t = t_in[order]
    eps_ms = int(eps_ms)
    cnt = np.searchsorted(t, t + eps_ms, "right") - np.searchsorted(t, t - eps_ms, "left")
    core = cnt >= min_samples
    ci = np.flatnonzero(core)
    if len(ci) == 0:
        return labels_out
    labels = -np.ones(n, dtype=np.int64)
    ct = t[ci]
    new = np.empty(len(ci), dtype=bool)
    new[0] = True
    new[1:] = (ct[1:] - ct[:-1]) > eps_ms
    core_lab = np.cumsum(new) - 1
    labels[ci] = core_lab
    nc = np.flatnonzero(~core)
    if len(nc):
        tb = t[nc]
        left = np.searchsorted(ct, tb, "right") - 1           # lõi cuối cùng có thời gian <= điểm biên
        right = left + 1                                      # lõi đầu tiên có thời gian > điểm biên
        has_l = left >= 0
        ok_l = has_l & (tb - ct[np.clip(left, 0, None)] <= eps_ms)
        has_r = right < len(ct)
        ok_r = ~ok_l & has_r & (ct[np.clip(right, None, len(ct) - 1)] - tb <= eps_ms)
        lb = np.where(ok_l, core_lab[np.clip(left, 0, None)],
                      np.where(ok_r, core_lab[np.clip(right, None, len(ct) - 1)], -1))
        labels[nc] = lb
    labels_out[order] = labels
    return labels_out


def _dbscan(rows, idx, eps_sec, min_samples, impl):
    if impl == "sklearn":
        # Dùng thời gian TƯƠNG ĐỐI (ms tính từ alert đầu tiên). sklearn tính khoảng cách qua khai triển
        # ||x||^2 + ||y||^2 - 2xy; với mốc epoch tuyệt đối (~1,5e9 s) sai số làm tròn của x^2 lớn hơn cả eps^2,
        # nên các cặp alert gần biên eps bị xếp sai (bản cũ của pipeline mắc lỗi này). dbscan_1d không bị ảnh hưởng.
        t = np.array([rows[i]["ts_ms"] for i in idx], dtype=np.int64)
        x = (t - t.min()).astype(np.float64).reshape(-1, 1)
        return DBSCAN(eps=eps_sec * 1000.0, min_samples=min_samples).fit_predict(x)
    return dbscan_1d([rows[i]["ts_ms"] for i in idx], int(round(eps_sec * 1000)), min_samples)


def cluster_alerts(rows, eps_sec=None, min_samples=None, anti_drop=True, impl=None):
    """rows: list dict(alert_id, ts_ms, severity, rule_desc) đã sort theo thời gian.
    Trả về (danh sách cụm [list chỉ số], tập chỉ số nhiễu).
    Tham số mặc định lấy theo cấu hình dịch vụ; truyền khác đi để thực nghiệm (eps, tắt Anti-Drop, sklearn)."""
    eps_sec = EPS_SEC if eps_sec is None else eps_sec
    min_samples = MIN_SAMPLES if min_samples is None else min_samples
    impl = DBSCAN_IMPL if impl is None else impl
    labels = _dbscan(rows, range(len(rows)), eps_sec, min_samples, impl) if len(rows) else np.array([])
    clusters = {}
    for i, lb in enumerate(labels):
        if lb >= 0:
            clusters.setdefault(int(lb), []).append(i)
    noise = [i for i, lb in enumerate(labels) if lb == -1]
    # Anti-Drop: cứu alert nguy hiểm bị coi là nhiễu (khai thác thành công chỉ sinh 1-2 alert)
    rescue = [i for i in noise if rows[i]["severity"] >= ANTI_DROP_SEVERITY or ANTI_DROP_RE.search(rows[i]["rule_desc"] or "")] \
        if anti_drop else []
    if rescue:
        sub = _dbscan(rows, rescue, eps_sec, 1, impl)
        base = max(clusters) + 1 if clusters else 0
        for i, lb in zip(rescue, sub):
            clusters.setdefault(base + int(lb), []).append(i)
    rescued = set(rescue)
    out = [sorted(v, key=lambda i: rows[i]["ts_ms"]) for v in clusters.values()]
    return sorted(out, key=lambda c: rows[c[0]]["ts_ms"]), set(noise) - rescued


def split_long(chunk_idx, rows, max_duration_sec=None, max_alerts=None):
    """Cắt cụm quá dài/quá nhiều alert thành nhiều phần liên tiếp (chống density chaining)."""
    max_duration_sec = MAX_DURATION_SEC if max_duration_sec is None else max_duration_sec
    max_alerts = MAX_ALERTS if max_alerts is None else max_alerts
    parts, cur = [], []
    for i in chunk_idx:
        if cur and (rows[i]["ts_ms"] - rows[cur[0]]["ts_ms"] > max_duration_sec * 1000 or len(cur) >= max_alerts):
            parts.append(cur)
            cur = []
        cur.append(i)
    if cur:
        parts.append(cur)
    return parts


def build_incident(src_ip, alerts, scorer, status, close_reason, part_no):
    start_ms, end_ms = alerts[0]["ts_ms"], alerts[-1]["ts_ms"]
    dest_ips = list(dict.fromkeys(a["dest_ip"] for a in alerts))
    max_sev = max(int(a["severity"]) for a in alerts)
    if RISK_MODEL == "v1":
        score = scorer.calculate_cluster_score_detailed(src_ip=src_ip, dest_ips=dest_ips, max_severity=max_sev,
                                                        alert_count=len(alerts))
    else:
        score = scorer.score_incident(src_ip, alerts, dest_ips)
    incident_id = f"INC-{datetime.fromtimestamp(start_ms / 1000, VN_TZ):%Y%m%d-%H%M%S}-{src_ip.replace('.', '_').replace(':', '_')}"
    return {
        "incident_id": incident_id,
        "cluster_id": part_no,
        "src_ip": src_ip,
        "dest_ips": dest_ips,
        "ports": [int(p) for p in dict.fromkeys(safe_int(a["dest_port"]) for a in alerts)],
        "start_time": fmt_vn(start_ms),
        "end_time": fmt_vn(end_ms),
        "alert_count": len(alerts),
        "max_severity": max_sev,
        "risk_score": score["risk_score"],
        "risk_label": score["risk_label"],
        "risk_breakdown": {k: score[k] for k in ("model", "components", "weights", "contributions", "base_score",
                                                  "correlation", "evidence", "v1") if k in score},
        "signatures": [str(s) for s in dict.fromkeys(a["signature_id"] for a in alerts)],
        "descriptions": list(dict.fromkeys(a["rule_desc"] for a in alerts)),
        "source_breakdown": dict(Counter(a["source_type"] for a in alerts)),
        "alert_ids": [a["alert_id"] for a in alerts],
        # --- trường riêng của chế độ dịch vụ ---
        "status": status,                 # open | closed
        "close_reason": close_reason,     # quiet | max_duration | max_alerts | None
        "part": part_no,                  # > 0: phần tiếp theo của một đợt tấn công kéo dài
        "start_ms": start_ms,
        "end_ms": end_ms,
    }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------
class Pipeline:
    def __init__(self, source, conn=None, clock=time.time):
        self.source = source
        self.conn = conn or store.connect()
        self.scorer = RiskScorer()
        self.clock = clock

    def now_ms(self):
        return int(self.clock() * 1000)

    # 1. INGEST -------------------------------------------------------------
    def ingest(self):
        now = self.now_ms()
        checkpoint = store.get_state(self.conn, "checkpoint_ms")
        gte = (now - INITIAL_LOOKBACK_MIN * 60_000) if checkpoint is None else checkpoint - OVERLAP_SEC * 1000
        hits = self.source.fetch(gte, now)
        new_valid = new_dropped = 0
        dropped_rules, by_source = Counter(), Counter()
        with store.transaction(self.conn):
            for h in hits:
                if not h.get("_id"):
                    continue
                n = normalize_alert(h)
                try:
                    ts = parse_ts_ms(n["timestamp"])
                except (ValueError, TypeError):
                    continue
                valid = 1 if n["src_ip"] not in ("Unknown", "", None) else 0
                cur = self.conn.execute(
                    "INSERT OR IGNORE INTO alerts(alert_id, ts_ms, src_ip, valid, data) VALUES(?,?,?,?,?)",
                    (n["alert_id"], ts, n["src_ip"] if valid else None, valid, json.dumps(n, ensure_ascii=False)))
                if cur.rowcount:  # alert thật sự mới (không trùng với lần kéo trước)
                    if valid:
                        new_valid += 1
                        by_source[n["source_type"]] += 1
                    else:
                        new_dropped += 1
                        dropped_rules[n["rule_desc"]] += 1
            store.set_state(self.conn, "checkpoint_ms", now)
            stats = store.get_state(self.conn, "stats", {}) or {}
            stats["fetched_total"] = stats.get("fetched_total", 0) + new_valid + new_dropped
            stats["valid_total"] = stats.get("valid_total", 0) + new_valid
            stats["dropped_total"] = stats.get("dropped_total", 0) + new_dropped
            vs = Counter(stats.get("valid_by_source", {})); vs.update(by_source); stats["valid_by_source"] = dict(vs)
            dr = Counter(stats.get("dropped_rules", {})); dr.update(dropped_rules); stats["dropped_rules"] = dict(dr.most_common(50))
            stats["truncated"] = bool(stats.get("truncated")) or getattr(self.source, "truncated", False)
            store.set_state(self.conn, "stats", stats)
        return len(hits), new_valid, new_dropped

    # 2-4. GROUP + CLOSE + SCORE -------------------------------------------
    def group(self):
        now = self.now_ms()
        watermark = now - LAG_SEC * 1000
        close_before = watermark - EPS_SEC * 1000   # alert cuối trước mốc này -> sự cố đã yên lặng đủ lâu
        c = self.conn
        active = c.execute(
            "SELECT a.alert_id, a.ts_ms, a.src_ip, a.data FROM alerts a "
            "LEFT JOIN incidents i ON a.incident_id = i.incident_id "
            "WHERE a.valid=1 AND a.noise=0 AND (a.incident_id IS NULL OR i.status='open') ORDER BY a.ts_ms").fetchall()
        by_src = {}
        for r in active:
            d = json.loads(r["data"])
            d["ts_ms"] = r["ts_ms"]
            d["severity"] = safe_int(d.get("severity"))
            by_src.setdefault(r["src_ip"], []).append(d)

        changed = opened = closed = 0
        with store.transaction(c):
            for src_ip, rows in by_src.items():
                # Xóa sự cố còn mở của nguồn này rồi gom lại cùng alert mới (sự cố đã đóng không bị đụng tới)
                c.execute("UPDATE alerts SET incident_id=NULL WHERE src_ip=? AND incident_id IN "
                          "(SELECT incident_id FROM incidents WHERE status='open' AND src_ip=?)", (src_ip, src_ip))
                c.execute("DELETE FROM incidents WHERE status='open' AND src_ip=?", (src_ip,))
                clusters, noise = cluster_alerts(rows)
                # Nhiễu đã "nguội" (không thể còn nối với alert nào mới) -> chốt là nhiễu
                final_noise = [rows[i]["alert_id"] for i in noise if rows[i]["ts_ms"] < close_before]
                for k in range(0, len(final_noise), 500):
                    part = final_noise[k:k + 500]
                    c.execute(f"UPDATE alerts SET noise=1 WHERE alert_id IN ({','.join('?' * len(part))})", part)
                for cl in clusters:
                    parts = split_long(cl, rows)
                    last_part_id = None
                    for p_no, p in enumerate(parts):
                        alerts = [rows[i] for i in p]
                        if p_no < len(parts) - 1:
                            status, reason = "closed", ("max_alerts" if len(p) >= MAX_ALERTS else "max_duration")
                        elif alerts[-1]["ts_ms"] < close_before:
                            status, reason = "closed", "quiet"
                        else:
                            status, reason = "open", None
                        part_no, prev_id = p_no, None
                        if p_no == 0:  # nối tiếp một sự cố vừa bị cắt vì quá dài? -> đánh số phần tiếp theo
                            prev = c.execute(
                                "SELECT incident_id, data FROM incidents WHERE src_ip=? AND status='closed' "
                                "AND end_ms >= ? AND end_ms <= ? ORDER BY end_ms DESC LIMIT 1",
                                (src_ip, alerts[0]["ts_ms"] - EPS_SEC * 1000, alerts[0]["ts_ms"])).fetchone()
                            if prev and json.loads(prev["data"]).get("close_reason") in ("max_duration", "max_alerts"):
                                part_no, prev_id = json.loads(prev["data"]).get("part", 0) + 1, prev["incident_id"]
                        elif p_no > 0:
                            prev_id = "pending"
                        inc = build_incident(src_ip, alerts, self.scorer, status, reason, part_no)
                        if prev_id and prev_id != "pending":
                            inc["continues"] = prev_id
                        elif prev_id == "pending" and last_part_id:
                            inc["continues"] = last_part_id
                        if status == "closed":
                            inc["closed_at"] = fmt_vn(now)
                        c.execute(
                            "INSERT INTO incidents(incident_id, src_ip, start_ms, end_ms, status, risk_score, risk_label, "
                            "alert_count, updated_ms, data) VALUES(?,?,?,?,?,?,?,?,?,?) "
                            "ON CONFLICT(incident_id) DO UPDATE SET end_ms=excluded.end_ms, status=excluded.status, "
                            "risk_score=excluded.risk_score, risk_label=excluded.risk_label, alert_count=excluded.alert_count, "
                            "updated_ms=excluded.updated_ms, data=excluded.data",
                            (inc["incident_id"], src_ip, inc["start_ms"], inc["end_ms"], status, inc["risk_score"],
                             inc["risk_label"], len(alerts), now, json.dumps(inc, ensure_ascii=False)))
                        ids = inc["alert_ids"]
                        for k in range(0, len(ids), 500):
                            part = ids[k:k + 500]
                            c.execute(f"UPDATE alerts SET incident_id=? WHERE alert_id IN ({','.join('?' * len(part))})",
                                      (inc["incident_id"], *part))
                        last_part_id = inc["incident_id"]
                        changed += 1
                        opened += status == "open"
                        closed += status == "closed"
            if by_src:
                store.bump_version(c)
        return changed, opened, closed

    def run_cycle(self):
        t0 = time.time()
        fetched, new_valid, new_dropped = self.ingest()
        changed, opened, closed = self.group() if (new_valid or self._has_open()) else (0, 0, 0)
        if new_dropped and not new_valid:
            with store.transaction(self.conn):
                store.bump_version(self.conn)
        info = {"fetched": fetched, "new_valid": new_valid, "new_dropped": new_dropped, "incidents_touched": changed,
                "open": self._count("open"), "closed": self._count("closed"), "cycle_sec": round(time.time() - t0, 2),
                "last_ok": fmt_vn(self.now_ms()), "error": None}
        with store.transaction(self.conn):
            store.heartbeat(self.conn, "pipeline", **info)
        log.info("Chu kỳ: kéo %d (mới %d hợp lệ, %d bị loại) | cập nhật %d sự cố (mở %d, đóng %d) | %.2fs",
                 fetched, new_valid, new_dropped, changed, info["open"], info["closed"], info["cycle_sec"])
        return info

    def _has_open(self):
        return bool(self.conn.execute("SELECT 1 FROM incidents WHERE status='open' LIMIT 1").fetchone())

    def _count(self, status):
        return self.conn.execute("SELECT COUNT(*) FROM incidents WHERE status=?", (status,)).fetchone()[0]


def main():
    ap = argparse.ArgumentParser(description="Mini-SOC pipeline service (G5-06)")
    ap.add_argument("--once", action="store_true", help="chạy 1 chu kỳ rồi thoát")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    pipe = Pipeline(IndexerSource())
    log.info("Khởi động: chu kỳ %ss, overlap %ss, lag %ss, eps %ss, sự cố tối đa %ss / %d alert, DBSCAN %s, "
             "ánh xạ severity Suricata %s, Risk %s, DB %s", CYCLE_SEC, OVERLAP_SEC, LAG_SEC, EPS_SEC, MAX_DURATION_SEC, MAX_ALERTS,
             DBSCAN_IMPL, "bật" if SURICATA_SEVERITY_MAP else "tắt", RISK_MODEL, store.DB_PATH)
    while not stop["flag"]:
        started = time.time()
        try:
            pipe.run_cycle()
        except Exception as e:  # mất kết nối Indexer... -> không đổi checkpoint, thử lại chu kỳ sau
            log.exception("Lỗi chu kỳ pipeline: %s", e)
            try:
                with store.transaction(pipe.conn):
                    store.heartbeat(pipe.conn, "pipeline", error=f"{type(e).__name__}: {e}"[:300],
                                    last_ok=(store.get_state(pipe.conn, "heartbeat:pipeline", {}) or {}).get("last_ok"))
            except Exception:
                pass
        if args.once:
            break
        while not stop["flag"] and time.time() - started < CYCLE_SEC:
            time.sleep(1)
    log.info("Dừng dịch vụ pipeline.")


if __name__ == "__main__":
    main()

