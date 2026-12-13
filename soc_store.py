"""
soc_store.py - Kho dữ liệu SQLite dùng chung cho Mini-SOC (G5-06).

Ba tiến trình cùng dùng file soc.db (chế độ WAL, an toàn khi đọc/ghi đồng thời):
    minisoc-pipeline  : ghi alerts, incidents, trạng thái pipeline
    minisoc-agent     : đọc incidents, ghi reports
    minisoc-dashboard : đọc tất cả, ghi decisions (phê duyệt chặn IP)

Bảng:
    alerts    (alert_id PK) : alert đã chuẩn hóa; valid=0 là alert nội bộ không có src_ip (chỉ để thống kê)
    incidents (incident_id PK): siêu sự cố; status = open | closed
    reports   (incident_id PK): báo cáo điều tra của ReAct Agent
    decisions (incident_id PK): quyết định phê duyệt chặn IP của chuyên viên
    state     (key PK)        : checkpoint, thống kê, heartbeat các dịch vụ, data_version
"""
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(os.getenv("MINISOC_DB", str(Path(__file__).resolve().parent / "soc.db")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id    TEXT PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    src_ip      TEXT,
    valid       INTEGER NOT NULL,          -- 1: có src_ip (đưa vào gom nhóm), 0: alert nội bộ bị loại
    noise       INTEGER NOT NULL DEFAULT 0,-- 1: DBSCAN coi là nhiễu và đã chốt (không gom nữa)
    incident_id TEXT,
    data        TEXT NOT NULL              -- JSON bản ghi chuẩn hóa (giống normalized_alerts.jsonl)
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_ms);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(valid, noise, incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    src_ip      TEXT NOT NULL,
    start_ms    INTEGER NOT NULL,
    end_ms      INTEGER NOT NULL,
    status      TEXT NOT NULL,             -- open | closed
    risk_score  REAL NOT NULL,
    risk_label  TEXT NOT NULL,
    alert_count INTEGER NOT NULL,
    updated_ms  INTEGER NOT NULL,
    data        TEXT NOT NULL              -- JSON giống 1 phần tử của incidents.json + status, close_reason...
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, risk_score);
CREATE INDEX IF NOT EXISTS idx_incidents_start ON incidents(start_ms);

CREATE TABLE IF NOT EXISTS reports (
    incident_id TEXT PRIMARY KEY,
    created_ms  INTEGER NOT NULL,
    data        TEXT NOT NULL              -- JSON giống 1 phần tử của investigation_reports.json
);

CREATE TABLE IF NOT EXISTS agent_failures (
    incident_id TEXT PRIMARY KEY,
    attempts    INTEGER NOT NULL,
    alert_count INTEGER NOT NULL,          -- sự cố thay đổi (thêm alert) thì được thử lại từ đầu
    last_error  TEXT,
    updated_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS decisions (
    incident_id TEXT PRIMARY KEY,
    created_ms  INTEGER NOT NULL,
    data        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def now_ms() -> int:
    return int(time.time() * 1000)


def connect(path: Path = None) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path or DB_PATH), timeout=30, isolation_level=None)  # tự quản lý transaction
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(SCHEMA)
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


# ---------------------------------------------------------------------------
# state (key/value JSON)
# ---------------------------------------------------------------------------
def get_state(conn, key, default=None):
    row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def set_state(conn, key, value):
    conn.execute("INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, json.dumps(value, ensure_ascii=False)))


def bump_version(conn):
    """Tăng data_version khi dữ liệu nghiệp vụ thay đổi -> Dashboard biết để tải lại."""
    conn.execute("INSERT INTO state(key, value) VALUES('data_version', '1') "
                 "ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)")


def data_version(conn) -> int:
    return int(get_state(conn, "data_version", 0) or 0)


def heartbeat(conn, service, **info):
    set_state(conn, f"heartbeat:{service}", {"ts_ms": now_ms(), **info})


# ---------------------------------------------------------------------------
# Đọc cho Dashboard / agent / xuất JSON
# ---------------------------------------------------------------------------
def load_incidents(conn, limit=None, where="1=1", params=()):
    sql = f"SELECT data FROM incidents WHERE {where} ORDER BY start_ms DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    return [json.loads(r["data"]) for r in conn.execute(sql, params)]


def load_reports(conn, incident_ids=None):
    if incident_ids is None:
        rows = conn.execute("SELECT data FROM reports ORDER BY created_ms")
        return [json.loads(r["data"]) for r in rows]
    out = []
    ids = list(incident_ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        q = f"SELECT data FROM reports WHERE incident_id IN ({','.join('?' * len(chunk))})"
        out += [json.loads(r["data"]) for r in conn.execute(q, chunk)]
    return out


def load_report(conn, incident_id):
    row = conn.execute("SELECT data FROM reports WHERE incident_id=?", (incident_id,)).fetchone()
    return json.loads(row["data"]) if row else None


def load_alerts(conn, since_ms=0, limit=None, valid_only=True):
    sql = "SELECT data FROM alerts WHERE ts_ms >= ?" + (" AND valid=1" if valid_only else "") + " ORDER BY ts_ms DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"
    rows = [json.loads(r["data"]) for r in conn.execute(sql, (since_ms,))]
    rows.reverse()
    return rows


def load_decisions(conn):
    return [json.loads(r["data"]) for r in conn.execute("SELECT data FROM decisions ORDER BY created_ms")]


def save_report(conn, incident_id, report: dict):
    with transaction(conn):
        conn.execute("INSERT INTO reports(incident_id, created_ms, data) VALUES(?,?,?) "
                     "ON CONFLICT(incident_id) DO UPDATE SET created_ms=excluded.created_ms, data=excluded.data",
                     (incident_id, now_ms(), json.dumps(report, ensure_ascii=False)))
        conn.execute("DELETE FROM agent_failures WHERE incident_id=?", (incident_id,))
        bump_version(conn)


def save_decision(conn, record: dict) -> bool:
    with transaction(conn):
        cur = conn.execute("INSERT OR IGNORE INTO decisions(incident_id, created_ms, data) VALUES(?,?,?)",
                           (record["incident_id"], now_ms(), json.dumps(record, ensure_ascii=False)))
        if cur.rowcount:
            bump_version(conn)
        return bool(cur.rowcount)


def compat_stats(conn) -> dict:
    """Thống kê pipeline theo đúng định dạng pipeline_stats.json cũ (Dashboard và evaluate_* dùng lại được)."""
    s = get_state(conn, "stats", {}) or {}
    hb = get_state(conn, "heartbeat:pipeline", {}) or {}
    dropped = sorted((s.get("dropped_rules") or {}).items(), key=lambda kv: -kv[1])[:10]
    return {
        "generated_at": hb.get("last_ok"),
        "query_window_minutes": None,
        "total_hits_in_indexer": s.get("fetched_total", 0),
        "fetched": s.get("fetched_total", 0),
        "truncated": bool(s.get("truncated")),
        "valid_alerts": s.get("valid_total", 0),
        "dropped_no_src_ip": s.get("dropped_total", 0),
        "valid_by_source": s.get("valid_by_source", {}),
        "dropped_top_rules": [{"rule_desc": k, "count": v} for k, v in dropped],
        "mode": "service",
    }
