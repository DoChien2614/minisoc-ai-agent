"""
data_loader.py - Tầng dữ liệu của Mini-SOC Dashboard (Giai đoạn 5).

Dashboard CHỈ ĐỌC các file do pipeline sinh ra, không tự chạy DBSCAN hay gọi LLM:
    normalized_alerts.jsonl       <- run_live_grouping.py
    pipeline_stats.json           <- run_live_grouping.py
    incidents.json                <- run_dbscan.py
    investigation_reports.json    <- react_agent.py
    agent_evaluation_results.json <- evaluate_agent.py (không bắt buộc)
    response_decisions.json       <- do chính Dashboard ghi (nhật ký phê duyệt chặn IP)

Chọn nguồn dữ liệu (biến môi trường MINISOC_MODE):
    auto (mặc định): thư mục cha của dashboard/ có incidents.json -> dữ liệu THỰC,
                     ngược lại -> dữ liệu MÔ PHỎNG trong dashboard/mock_data/
    live : luôn dùng thư mục cha (hoặc MINISOC_DATA_DIR nếu có)
    mock : luôn dùng dashboard/mock_data/
"""
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

DASHBOARD_DIR = Path(__file__).resolve().parent
MOCK_DIR = DASHBOARD_DIR / "mock_data"
PROJECT_DIR = DASHBOARD_DIR.parent
VN_TZ = ZoneInfo("Asia/Ho_Chi_Minh")

ALERTS_FILE = "normalized_alerts.jsonl"
STATS_FILE = "pipeline_stats.json"
INCIDENTS_FILE = "incidents.json"
REPORTS_FILE = "investigation_reports.json"
EVAL_FILE = "agent_evaluation_results.json"
DECISIONS_FILE = "response_decisions.json"
DB_FILE = "soc.db"   # G5-06: kho SQLite do minisoc-pipeline / minisoc-agent ghi
DASH_ALERT_HOURS = float(os.getenv("MINISOC_DASH_ALERT_HOURS", "24"))     # chỉ gửi alert trong N giờ gần nhất
DASH_ALERT_LIMIT = int(os.getenv("MINISOC_DASH_ALERT_LIMIT", "10000"))    # và tối đa N alert
DASH_INCIDENT_LIMIT = int(os.getenv("MINISOC_DASH_INCIDENT_LIMIT", "1000"))
WATCHED_FILES = [ALERTS_FILE, STATS_FILE, INCIDENTS_FILE, REPORTS_FILE, EVAL_FILE, DECISIONS_FILE]

MOCK_ACCOUNT = ("analyst", "MiniSOC@2026")
MIN_PASSWORD_LEN = 10

_write_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Chọn chế độ & thư mục dữ liệu
# ---------------------------------------------------------------------------
def resolve_source():
    """Trả về (mode, data_dir). mode = 'live' | 'mock'."""
    mode = os.getenv("MINISOC_MODE", "auto").strip().lower()
    live_dir = Path(os.getenv("MINISOC_DATA_DIR", str(PROJECT_DIR))).resolve()
    if mode == "mock":
        return "mock", MOCK_DIR
    if mode == "live":
        return "live", live_dir
    has_data = (live_dir / DB_FILE).exists() or (live_dir / INCIDENTS_FILE).exists()
    return ("live", live_dir) if has_data else ("mock", MOCK_DIR)


# ---------------------------------------------------------------------------
# Nguồn SQLite (G5-06)
# ---------------------------------------------------------------------------
def uses_db(data_dir: Path) -> bool:
    return (data_dir / DB_FILE).exists()


def _db(data_dir: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(data_dir / DB_FILE), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _state(conn, key, default=None):
    row = conn.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default


def _compat_stats(conn) -> dict:
    s = _state(conn, "stats", {}) or {}
    hb = _state(conn, "heartbeat:pipeline", {}) or {}
    dropped = sorted((s.get("dropped_rules") or {}).items(), key=lambda kv: -kv[1])[:10]
    return {"generated_at": hb.get("last_ok"), "total_hits_in_indexer": s.get("fetched_total", 0),
            "fetched": s.get("fetched_total", 0), "truncated": bool(s.get("truncated")),
            "valid_alerts": s.get("valid_total", 0), "dropped_no_src_ip": s.get("dropped_total", 0),
            "valid_by_source": s.get("valid_by_source", {}),
            "dropped_top_rules": [{"rule_desc": k, "count": v} for k, v in dropped], "mode": "service"}


def health(data_dir: Path) -> dict:
    """Tình trạng các dịch vụ nền (heartbeat) - gửi xuống giao diện mỗi lần làm mới."""
    if not uses_db(data_dir):
        return {}
    try:
        conn = _db(data_dir)
        try:
            return {"now_ms": int(time.time() * 1000),
                    "pipeline": _state(conn, "heartbeat:pipeline"),
                    "agent": _state(conn, "heartbeat:agent")}
        finally:
            conn.close()
    except sqlite3.Error as e:
        return {"error": str(e)}


def _load_raw_db(mode: str, data_dir: Path) -> dict:
    warnings = []
    conn = _db(data_dir)
    try:
        incidents = [json.loads(r["data"]) for r in conn.execute(
            "SELECT data FROM incidents ORDER BY start_ms DESC LIMIT ?", (DASH_INCIDENT_LIMIT,))]
        incidents.reverse()
        ids = [i["incident_id"] for i in incidents]
        reports = []
        for k in range(0, len(ids), 500):
            chunk = ids[k:k + 500]
            reports += [json.loads(r["data"]) for r in conn.execute(
                f"SELECT data FROM reports WHERE incident_id IN ({','.join('?' * len(chunk))})", chunk)]
        since = int((time.time() - DASH_ALERT_HOURS * 3600) * 1000)
        alerts = [json.loads(r["data"]) for r in conn.execute(
            "SELECT data FROM alerts WHERE valid=1 AND ts_ms >= ? ORDER BY ts_ms DESC LIMIT ?", (since, DASH_ALERT_LIMIT))]
        alerts.reverse()
        total_recent = conn.execute("SELECT COUNT(*) FROM alerts WHERE valid=1 AND ts_ms >= ?", (since,)).fetchone()[0]
        if total_recent > len(alerts):
            warnings.append(f"Chỉ hiển thị {len(alerts):,} / {total_recent:,} alert gần nhất trong {DASH_ALERT_HOURS:g} giờ (giới hạn tải trang)")
        if conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] > len(incidents):
            warnings.append(f"Chỉ hiển thị {DASH_INCIDENT_LIMIT:,} sự cố gần nhất")
        decisions = [json.loads(r["data"]) for r in conn.execute("SELECT data FROM decisions ORDER BY created_ms")]
        failures = _agent_failures(conn)
        stats = _compat_stats(conn)
    finally:
        conn.close()
    return {"alerts": alerts, "pipeline_stats": stats, "incidents": incidents, "reports": reports,
            "evaluation": None, "decisions": decisions, "agent_failures": failures,
            "meta": {"mode": mode, "source": "sqlite", "served_at": now_vn_str(), "warnings": warnings}}


AGENT_MAX_ATTEMPTS = int(os.getenv("MINISOC_AGENT_MAX_ATTEMPTS", "5"))
AGENT_BACKOFF_SEC = [60, 120, 300, 600]   # giống agent_service.py


def _agent_failures(conn) -> list:
    """Các lần AI Agent điều tra lỗi (LLM quá tải, hết thời gian...) để Dashboard hiện 'AI lỗi' thay vì 'Chờ AI'."""
    try:
        rows = conn.execute("SELECT incident_id, attempts, alert_count, last_error, updated_ms FROM agent_failures").fetchall()
    except sqlite3.Error:
        return []
    out = []
    for r in rows:
        exhausted = r["attempts"] >= AGENT_MAX_ATTEMPTS
        wait = AGENT_BACKOFF_SEC[min(r["attempts"], len(AGENT_BACKOFF_SEC)) - 1]
        out.append({"incident_id": r["incident_id"], "attempts": r["attempts"], "alert_count": r["alert_count"],
                    "last_error": (r["last_error"] or "")[:300], "at_ms": r["updated_ms"],
                    "max_attempts": AGENT_MAX_ATTEMPTS, "next_retry_ms": None if exhausted else r["updated_ms"] + wait * 1000})
    return out


def files_signature(data_dir: Path) -> str:
    """Dấu vân tay dữ liệu: SQLite -> data_version (chỉ tăng khi dữ liệu nghiệp vụ đổi);
    file JSON -> (mtime, size) các file. Dấu vân tay đổi thì Dashboard tải lại dữ liệu."""
    if uses_db(data_dir):
        try:
            conn = _db(data_dir)
            try:
                return f"db:{_state(conn, 'data_version', 0)}"
            finally:
                conn.close()
        except sqlite3.Error:
            return "db:error"
    parts = []
    for name in WATCHED_FILES:
        p = data_dir / name
        parts.append(f"{name}:{p.stat().st_mtime_ns}:{p.stat().st_size}" if p.exists() else f"{name}:-")
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]


def read_credentials(mode: str, data_dir: Path):
    """Mock: tài khoản mẫu. Live: DASHBOARD_USER / DASHBOARD_PASSWORD từ biến môi trường
    hoặc file .env của dự án (chỉ đọc đúng 2 khóa này, không nạp các bí mật khác)."""
    if mode == "mock":
        return MOCK_ACCOUNT
    creds = {k: os.environ.get(k) for k in ("DASHBOARD_USER", "DASHBOARD_PASSWORD")}
    env_path = data_dir / ".env"
    if not all(creds.values()) and env_path.exists():
        for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if key in creds and not creds[key]:
                creds[key] = value.strip().strip('"').strip("'")
    return creds["DASHBOARD_USER"], creds["DASHBOARD_PASSWORD"]


def credentials_error(mode: str, data_dir: Path, user, password):
    if mode == "mock":
        return ""
    if not user or not password:
        return f"Chưa cấu hình tài khoản. Thêm DASHBOARD_USER và DASHBOARD_PASSWORD vào {data_dir / '.env'} rồi tải lại trang."
    if len(password) < MIN_PASSWORD_LEN:
        return f"DASHBOARD_PASSWORD trong .env quá ngắn ({len(password)} ký tự, cần ≥ {MIN_PASSWORD_LEN}). Sửa lại rồi tải lại trang."
    return ""


# ---------------------------------------------------------------------------
# Đọc file
# ---------------------------------------------------------------------------
def _read_json(path: Path, warnings: list, required=True):
    if not path.exists():
        if required:
            warnings.append(f"Chưa có file {path.name}")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        warnings.append(f"Không đọc được {path.name}: {e}")
        return None


def _read_jsonl(path: Path, warnings: list):
    if not path.exists():
        warnings.append(f"Chưa có file {path.name}")
        return []
    rows, bad = [], 0
    with path.open(encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    bad += 1
    if bad:
        warnings.append(f"Bỏ qua {bad} dòng lỗi trong {path.name}")
    return rows


def load_raw(mode: str, data_dir: Path) -> dict:
    """Gói toàn bộ dữ liệu thô gửi cho giao diện (đúng nguyên cấu trúc các file pipeline)."""
    if mode == "live" and uses_db(data_dir):
        return _load_raw_db(mode, data_dir)
    warnings = []
    data = {
        "alerts": _read_jsonl(data_dir / ALERTS_FILE, warnings),
        "pipeline_stats": _read_json(data_dir / STATS_FILE, warnings),
        "incidents": _read_json(data_dir / INCIDENTS_FILE, warnings) or [],
        "reports": _read_json(data_dir / REPORTS_FILE, warnings) or [],
        "evaluation": _read_json(data_dir / EVAL_FILE, warnings, required=False),
        "decisions": _read_json(data_dir / DECISIONS_FILE, warnings, required=False) or [],
    }
    data["meta"] = {"mode": mode, "served_at": now_vn_str(), "warnings": warnings}
    return data


def read_report(data_dir: Path, incident_id: str):
    """Báo cáo AI của 1 sự cố (dùng khi phê duyệt chặn IP: lấy IP từ báo cáo, không tin trình duyệt)."""
    if uses_db(data_dir):
        conn = _db(data_dir)
        try:
            row = conn.execute("SELECT data FROM reports WHERE incident_id=?", (incident_id,)).fetchone()
            return json.loads(row["data"]) if row else None
        finally:
            conn.close()
    reports = _read_json(data_dir / REPORTS_FILE, [], required=False) or []
    return next((r for r in reports if r.get("incident_id") == incident_id), None)


# ---------------------------------------------------------------------------
# Ghi quyết định phê duyệt (Human-in-the-loop)
# ---------------------------------------------------------------------------
def save_decision(data_dir: Path, record: dict) -> bool:
    """Ghi thêm 1 quyết định vào response_decisions.json (ghi nguyên tử). Mỗi sự cố chỉ 1 quyết định."""
    if uses_db(data_dir):
        conn = _db(data_dir)
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute("INSERT OR IGNORE INTO decisions(incident_id, created_ms, data) VALUES(?,?,?)",
                               (record["incident_id"], int(time.time() * 1000), json.dumps(record, ensure_ascii=False)))
            if cur.rowcount:
                conn.execute("INSERT INTO state(key, value) VALUES('data_version', '1') ON CONFLICT(key) "
                             "DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)")
            conn.execute("COMMIT")
            return bool(cur.rowcount)
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
    path = data_dir / DECISIONS_FILE
    with _write_lock:
        decisions = []
        if path.exists():
            try:
                decisions = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                decisions = []
        if any(d.get("incident_id") == record["incident_id"] for d in decisions):
            return False
        decisions.append(record)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(decisions, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)
        return True


def now_vn_str():
    return datetime.now(VN_TZ).strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# Nhật ký chặn / gỡ chặn IP và IP bị chặn tự động trên Victim
# ---------------------------------------------------------------------------
ACTIONS_FILE = "response_actions.json"
AR_TIMEOUT_SEC = int(os.getenv("MINISOC_AR_TIMEOUT_SEC", "600"))   # khớp <timeout> của Active Response trong ossec.conf
_ACTIONS_SQL = ("CREATE TABLE IF NOT EXISTS block_actions (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "created_ms INTEGER NOT NULL, data TEXT NOT NULL)")


def save_block_action(data_dir: Path, record: dict):
    """Ghi 1 thao tác chặn/gỡ chặn (ai, lúc nào, IP, kết quả) để lưu vết và hiển thị lịch sử."""
    if uses_db(data_dir):
        conn = _db(data_dir)
        try:
            conn.execute(_ACTIONS_SQL)
            conn.execute("INSERT INTO block_actions(created_ms, data) VALUES(?, ?)",
                         (int(time.time() * 1000), json.dumps(record, ensure_ascii=False)))
        finally:
            conn.close()
        return
    path = data_dir / ACTIONS_FILE
    with _write_lock:
        items = _read_json(path, [], required=False) or []
        items.append(record)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(items[-1000:], ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(path)


def load_block_actions(data_dir: Path, limit: int = 100) -> list:
    if uses_db(data_dir):
        conn = _db(data_dir)
        try:
            conn.execute(_ACTIONS_SQL)
            rows = conn.execute("SELECT data FROM block_actions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [json.loads(r["data"]) for r in rows]
        finally:
            conn.close()
    items = _read_json(data_dir / ACTIONS_FILE, [], required=False) or []
    return list(reversed(items[-limit:]))


def _is_ar_event(alert: dict):
    """Cảnh báo Wazuh do firewall-drop sinh ra: 651 = Host Blocked, 652 = Host Unblocked."""
    sid, desc = str(alert.get("signature_id", "")), str(alert.get("rule_desc", ""))
    if sid == "651" or "Host Blocked" in desc:
        return "blocked"
    if sid == "652" or "Host Unblocked" in desc:
        return "unblocked"
    return None


def victim_auto_blocks(data_dir: Path) -> list:
    """IP đang bị Wazuh Active Response chặn trên Victim (suy ra từ cảnh báo rule 651/652 trong AR_TIMEOUT_SEC gần nhất).
    Victim không cho SSH từ Dashboard nên không đọc trực tiếp iptables được; hết timeout thì Wazuh tự gỡ."""
    since = int((time.time() - AR_TIMEOUT_SEC) * 1000)
    events = []
    if uses_db(data_dir):
        conn = _db(data_dir)
        try:
            rows = conn.execute("SELECT ts_ms, data FROM alerts WHERE ts_ms >= ? AND (data LIKE '%Host Blocked%' "
                                "OR data LIKE '%Host Unblocked%' OR data LIKE '%\"signature_id\": \"651\"%' "
                                "OR data LIKE '%\"signature_id\": \"652\"%') ORDER BY ts_ms", (since,)).fetchall()
            events = [(r["ts_ms"], json.loads(r["data"])) for r in rows]
        finally:
            conn.close()
    else:
        for a in _read_jsonl(data_dir / ALERTS_FILE, []):
            try:
                ts = int(datetime.fromisoformat(re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", a.get("timestamp", ""))).timestamp() * 1000)
            except ValueError:
                continue
            if ts >= since:
                events.append((ts, a))
        events.sort(key=lambda e: e[0])
    state = {}
    for ts, a in events:
        kind = _is_ar_event(a)
        ip = a.get("src_ip")
        if not kind or not ip or ip == "Unknown":
            continue
        if kind == "blocked":
            state[ip] = {"ip": ip, "since_ms": ts, "agent": a.get("agent_name") or "Victim"}
        else:
            state.pop(ip, None)
    return list(state.values())
