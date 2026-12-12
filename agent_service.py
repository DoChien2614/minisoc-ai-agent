"""
agent_service.py - Dịch vụ AI Agent chạy nền (G5-06), systemd unit: minisoc-agent.

Lấy sự cố từ SQLite theo HÀNG ĐỢI ƯU TIÊN và giao cho ReAct Agent (react_agent.SOCReActAgent) điều tra:
  - Sự cố ĐÃ ĐÓNG có mức >= AGENT_MIN_LEVEL (mặc định MEDIUM), chưa có báo cáo hoặc báo cáo đã lỗi thời
    (incident_snapshot khác sự cố hiện tại) -> điều tra, xếp theo Risk Score giảm dần.
  - Sự cố đang MỞ nhưng đã CRITICAL -> điều tra SỚM (không chờ đóng); khi sự cố đóng sẽ điều tra lại.
  - Sự cố LOW -> không gọi AI (tiết kiệm lượt gọi LLM); vẫn hiển thị trên Dashboard.
  - Giãn cách giữa 2 lần gọi (AGENT_INTERVAL_SEC) để không vượt giới hạn request/phút của LLM API.
  - Lỗi (LLM quá tải 503, giới hạn 429...) thì thử lại sau 1, 2, 5, 10 phút; quá 5 lần thì bỏ qua
    cho đến khi sự cố có thêm alert. Trong lúc điều tra, luồng phụ gửi heartbeat mỗi 15 giây.

Chạy thử bằng tay (trong thư mục dự án, đã kích hoạt .venv):
    python3 agent_service.py            # chạy liên tục
    python3 agent_service.py --once     # điều tra 1 sự cố đầu hàng đợi rồi thoát
"""
import argparse
import json
import logging
import os
import signal
import sys
import threading
import time

import soc_store as store

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
MIN_LEVEL = os.getenv("MINISOC_AGENT_MIN_LEVEL", "MEDIUM").upper()
INTERVAL_SEC = int(os.getenv("MINISOC_AGENT_INTERVAL_SEC", "10"))   # nghỉ giữa 2 lần điều tra
POLL_SEC = int(os.getenv("MINISOC_AGENT_POLL_SEC", "10"))           # chu kỳ kiểm tra hàng đợi khi rảnh
MAX_ATTEMPTS = int(os.getenv("MINISOC_AGENT_MAX_ATTEMPTS", "5"))
BACKOFF_SEC = [60, 120, 300, 600]
# Giới hạn thời gian: 1 lần gọi LLM (giây) và cả 1 lần điều tra (giây). Hết giờ -> ghi lỗi, chuyển sự cố khác, thử lại sau.
LLM_TIMEOUT_SEC = int(os.getenv("MINISOC_LLM_TIMEOUT_SEC", "60"))
LLM_MAX_RETRIES = int(os.getenv("MINISOC_LLM_MAX_RETRIES", "2"))
# Chuỗi LLM dự phòng (đọc từ .env, xem build_chain): model chính -> các model Gemini khác -> các model Groq.
# Chuyển sang model kế tiếp khi gặp lỗi tạm thời (503 quá tải, 429 giới hạn, hết giờ, 413 quá dài) hoặc model không tồn tại.
MODEL_COOLDOWN_SEC = int(os.getenv("MINISOC_MODEL_COOLDOWN_SEC", "300"))  # model lỗi: tạm bỏ qua 5 phút, lỗi liên tiếp
MODEL_COOLDOWN_MAX_SEC = int(os.getenv("MINISOC_MODEL_COOLDOWN_MAX_SEC", "3600"))  # thì nhân đôi (10, 20, 40...) tối đa 60 phút
ATTEMPT_TIMEOUT_SEC = int(os.getenv("MINISOC_ATTEMPT_TIMEOUT_SEC", "180"))  # tối đa cho 1 model / 1 sự cố
SWITCH_ERRORS = ("503", "unavailable", "overloaded", "high demand", "429", "resource_exhausted", "rate limit",
                 "rate_limit", "quota", "timeout", "timed out", "deadline", "vượt quá", "413", "too large",
                 "404", "not found", "not_found", "is not supported", "decommissioned", "does not exist")
MODEL_ENV = {"gemini": "GEMINI_MODEL", "groq": "GROQ_MODEL", "ollama": "OLLAMA_MODEL"}
HEARTBEAT_SEC = 15
EARLY_CRITICAL = os.getenv("MINISOC_AGENT_EARLY_CRITICAL", "1") == "1"

# Các trường của incidents.json mà ReAct Agent cần (bỏ trường nội bộ của dịch vụ)
AGENT_FIELDS = ["incident_id", "cluster_id", "src_ip", "dest_ips", "ports", "start_time", "end_time", "alert_count",
                "max_severity", "risk_score", "risk_label", "risk_breakdown", "signatures", "descriptions",
                "source_breakdown", "alert_ids"]

log = logging.getLogger("minisoc-agent")


def allowed_levels():
    i = LEVELS.index(MIN_LEVEL) if MIN_LEVEL in LEVELS else 1
    return LEVELS[i:]


def is_stale(inc, report):
    snap = (report or {}).get("incident_snapshot") or {}
    return (snap.get("start_time"), snap.get("end_time"), snap.get("alert_count")) != \
        (inc.get("start_time"), inc.get("end_time"), inc.get("alert_count"))


def build_queue(conn):
    """Danh sách sự cố cần điều tra, đã xếp ưu tiên. Trả về list (incident, lý do)."""
    levels = allowed_levels()
    rows = conn.execute(
        f"SELECT i.data AS inc, i.status, r.data AS rep, f.attempts, f.alert_count AS f_count, f.updated_ms AS f_time "
        f"FROM incidents i LEFT JOIN reports r ON r.incident_id = i.incident_id "
        f"LEFT JOIN agent_failures f ON f.incident_id = i.incident_id "
        f"WHERE (i.status='closed' AND i.risk_label IN ({','.join('?' * len(levels))})) "
        f"   OR (i.status='open' AND i.risk_label='CRITICAL') "
        f"ORDER BY i.risk_score DESC, i.start_ms ASC", levels).fetchall()
    queue = []
    for r in rows:
        inc = json.loads(r["inc"])
        rep = json.loads(r["rep"]) if r["rep"] else None
        if r["attempts"] and r["f_count"] == inc["alert_count"]:
            if r["attempts"] >= MAX_ATTEMPTS:
                continue  # đã lỗi quá nhiều lần và sự cố chưa đổi -> bỏ qua
            wait = BACKOFF_SEC[min(r["attempts"], len(BACKOFF_SEC)) - 1]
            if store.now_ms() - r["f_time"] < wait * 1000:
                continue  # đang trong thời gian chờ thử lại (tránh dồn dập khi LLM quá tải)
        if r["status"] == "open":
            if EARLY_CRITICAL and rep is None:
                queue.append((inc, "CRITICAL đang diễn ra, điều tra sớm"))
        elif rep is None:
            queue.append((inc, "sự cố mới đóng"))
        elif is_stale(inc, rep):
            queue.append((inc, "sự cố thay đổi sau lần điều tra trước"))
    return queue


def record_failure(conn, inc, err):
    with store.transaction(conn):
        conn.execute(
            "INSERT INTO agent_failures(incident_id, attempts, alert_count, last_error, updated_ms) VALUES(?,?,?,?,?) "
            "ON CONFLICT(incident_id) DO UPDATE SET attempts = CASE WHEN agent_failures.alert_count = excluded.alert_count "
            "THEN agent_failures.attempts + 1 ELSE 1 END, alert_count=excluded.alert_count, last_error=excluded.last_error, "
            "updated_ms=excluded.updated_ms",
            (inc["incident_id"], 1, inc["alert_count"], str(err)[:500], store.now_ms()))
        store.bump_version(conn)  # Dashboard thấy ngay trạng thái "AI lỗi"


def limit_llm(llm):
    """Đặt thời gian chờ và số lần tự thử lại cho client LLM (mặc định của thư viện có thể chờ rất lâu khi API quá tải)."""
    applied = []
    for name, value in (("timeout", LLM_TIMEOUT_SEC), ("request_timeout", LLM_TIMEOUT_SEC), ("max_retries", LLM_MAX_RETRIES)):
        if hasattr(llm, name):
            try:
                setattr(llm, name, value)
                applied.append(f"{name}={value}")
            except Exception:  # thuộc tính chỉ đọc ở một số phiên bản thư viện
                pass
    return applied


def should_switch(err) -> bool:
    text = f"{type(err).__name__}: {err}".lower()
    return any(k in text for k in SWITCH_ERRORS)


def _split(name):
    return [m.strip() for m in os.getenv(name, "").split(",") if m.strip()]


def build_chain():
    """Danh sách (provider, model) theo thứ tự ưu tiên, lấy từ .env:
         LLM_PROVIDER + model chính (GEMINI_MODEL / GROQ_MODEL) đứng đầu,
         rồi GEMINI_FALLBACK_MODELS, rồi GROQ_FALLBACK_MODELS (danh sách cách nhau bằng dấu phẩy).
       Nếu khai báo LLM_CHAIN (vd "gemini:gemini-2.5-flash,groq:openai/gpt-oss-120b") thì dùng đúng thứ tự đó."""
    chain = []
    if os.getenv("LLM_CHAIN", "").strip():
        for item in _split("LLM_CHAIN"):
            prov, _, model = item.partition(":")
            chain.append((prov.strip().lower(), model.strip()))
    else:
        primary = os.getenv("LLM_PROVIDER", "gemini").strip().lower()
        chain.append((primary, os.getenv(MODEL_ENV.get(primary, ""), "")))
        chain += [("gemini", m) for m in _split("GEMINI_FALLBACK_MODELS")]
        chain += [("groq", m) for m in _split("GROQ_FALLBACK_MODELS")]
    seen, out = set(), []
    for key in chain:
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


class LLMChain:
    """Giữ 1 agent cho mỗi (provider, model); tạo khi cần lần đầu (khóa API đọc từ .env như bình thường)."""

    def __init__(self, chain):
        self.chain = chain
        self.agents = {}
        self.cool_until = {}
        self.fail_streak = {}   # số lần lỗi liên tiếp của từng model

    @staticmethod
    def label(key):
        return f"{key[0]}:{key[1] or 'mặc định'}"

    def agent(self, key):
        if key not in self.agents:
            from react_agent import SOCReActAgent
            prov, model = key
            names = {"LLM_PROVIDER", MODEL_ENV.get(prov, "LLM_PROVIDER")}
            saved = {k: os.environ.get(k) for k in names}
            try:
                os.environ["LLM_PROVIDER"] = prov
                if model and prov in MODEL_ENV:
                    os.environ[MODEL_ENV[prov]] = model
                ag = SOCReActAgent(temperature=0.1, max_iterations=6)
                limit_llm(ag.llm)
                self.agents[key] = ag
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        return self.agents[key]

    def order(self):
        now = time.time()
        ready = [k for k in self.chain if self.cool_until.get(k, 0) <= now]
        return ready or list(self.chain)   # tất cả đang tạm nghỉ -> vẫn thử lại theo thứ tự

    def _failed(self, key):
        n = self.fail_streak.get(key, 0) + 1
        self.fail_streak[key] = n
        cool = min(MODEL_COOLDOWN_SEC * 2 ** (n - 1), MODEL_COOLDOWN_MAX_SEC)
        self.cool_until[key] = time.time() + cool
        return cool

    def investigate(self, payload):
        errors = []
        t_all = time.time()
        for key in self.order():
            try:
                ag = self.agent(key)
            except Exception as e:  # thiếu khóa API, thiếu thư viện...
                errors.append(f"{self.label(key)}: không khởi tạo được ({type(e).__name__}: {str(e)[:120]})")
                log.warning("  Bỏ qua %s: %s", self.label(key), e)
                continue
            t0 = time.time()
            try:
                result = run_with_timeout(lambda: ag.investigate(payload, verbose=False), ATTEMPT_TIMEOUT_SEC)
            except Exception as e:
                if not should_switch(e):
                    raise   # lỗi không phải do model (vd dữ liệu) -> không thử model khác
                cool = self._failed(key)
                errors.append(f"{self.label(key)} ({time.time() - t0:.0f}s): {type(e).__name__}: {str(e)[:150]}")
                log.warning("  %s lỗi sau %.0fs -> thử model kế tiếp, tạm bỏ qua model này %d phút. (%s)",
                            self.label(key), time.time() - t0, cool // 60, str(e)[:150])
                continue
            self.fail_streak.pop(key, None)
            result["llm_provider"] = key[0]
            result["llm_model"] = key[1] or "mặc định"
            # investigation_time_sec: thời gian của model đã điều tra thành công (dùng để so sánh model)
            # total_time_sec: tổng thời gian thực, gồm cả thời gian chờ các model lỗi trước đó
            result["total_time_sec"] = round(time.time() - t_all, 2)
            if errors:
                result["llm_fallback_from"] = errors
            return result
        raise RuntimeError("Tất cả model trong chuỗi đều lỗi: " + " | ".join(errors)[:900])


def run_with_timeout(fn, timeout_sec):
    """Chạy fn() trong luồng phụ; quá timeout_sec thì báo lỗi để vòng lặp chính không bị treo vô hạn."""
    box = {}

    def target():
        try:
            box["result"] = fn()
        except BaseException as e:  # chuyển lỗi về luồng chính
            box["error"] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout_sec)
    if t.is_alive():
        raise TimeoutError(f"Điều tra vượt quá {timeout_sec}s (LLM không phản hồi kịp)")
    if "error" in box:
        raise box["error"]
    return box["result"]


def keepalive(stop_evt, info):
    """Luồng phụ: gửi heartbeat mỗi 15 giây trong lúc đang điều tra (LLM có thể chậm/đang tự thử lại),
    để Dashboard không báo nhầm 'mất tín hiệu'. Dùng kết nối SQLite riêng cho luồng này."""
    conn = store.connect()
    try:
        while not stop_evt.wait(HEARTBEAT_SEC):
            with store.transaction(conn):
                store.heartbeat(conn, "agent", **info)
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="Mini-SOC AI agent service (G5-06)")
    ap.add_argument("--once", action="store_true", help="điều tra 1 sự cố đầu hàng đợi rồi thoát")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))

    import react_agent  # noqa: F401  nạp .env (load_dotenv trong llm_factory) trước khi đọc chuỗi model
    llms = LLMChain(build_chain())
    agent = llms.agent(llms.chain[0])  # khởi tạo model chính ngay để báo lỗi cấu hình sớm
    log.info("Chuỗi LLM: %s", " -> ".join(llms.label(k) for k in llms.chain))
    log.info("Giới hạn: mỗi lần gọi LLM %ss (thử lại %s lần), mỗi model/sự cố %ss, model lỗi tạm nghỉ %ss",
             LLM_TIMEOUT_SEC, LLM_MAX_RETRIES, ATTEMPT_TIMEOUT_SEC, MODEL_COOLDOWN_SEC)
    conn = store.connect()
    done = 0
    log.info("Khởi động: LLM=%s, mức tối thiểu %s, nghỉ %ss giữa các lần, điều tra sớm CRITICAL=%s, DB %s",
             agent.provider, MIN_LEVEL, INTERVAL_SEC, EARLY_CRITICAL, store.DB_PATH)

    while not stop["flag"]:
        queue = build_queue(conn)
        if not queue:
            with store.transaction(conn):
                store.heartbeat(conn, "agent", busy=None, queue=0, done=done, min_level=MIN_LEVEL, provider=agent.provider)
            if args.once:
                log.info("Hàng đợi trống.")
                break
            for _ in range(POLL_SEC):
                if stop["flag"]:
                    break
                time.sleep(1)
            continue

        inc, reason = queue[0]
        iid = inc["incident_id"]
        with store.transaction(conn):
            store.heartbeat(conn, "agent", busy=iid, busy_since=store.now_ms(), queue=len(queue), done=done, min_level=MIN_LEVEL, provider=agent.provider)
        log.info("Điều tra %s (%s %.2f, %d alert) - %s. Còn %d trong hàng đợi.",
                 iid, inc["risk_label"], inc["risk_score"], inc["alert_count"], reason, len(queue) - 1)
        stop_evt = threading.Event()
        beat = threading.Thread(target=keepalive, daemon=True, args=(stop_evt, dict(
            busy=iid, busy_since=store.now_ms(), queue=len(queue), done=done, min_level=MIN_LEVEL, provider=agent.provider)))
        beat.start()
        try:
            payload = {k: inc[k] for k in AGENT_FIELDS if k in inc}
            result = llms.investigate(payload)
            result["investigated_on_status"] = inc.get("status")
            store.save_report(conn, iid, result)
            done += 1
            with store.transaction(conn):
                store.heartbeat(conn, "agent", busy=None, queue=len(queue) - 1, done=done, min_level=MIN_LEVEL, provider=agent.provider)
            r = result.get("report", {})
            log.info("  -> %s | %s | AI: %s | chặn IP: %s | %.1fs | %s", iid, r.get("attack_status"), r.get("risk_level"),
                     r.get("should_block_ip"), result.get("investigation_time_sec", 0),
                     LLMChain.label((result["llm_provider"], result["llm_model"])))
        except Exception as e:  # lỗi LLM/API/công cụ -> ghi lại, thử lại sau
            log.exception("  -> Lỗi điều tra %s: %s", iid, e)
            record_failure(conn, inc, f"{type(e).__name__}: {e}")
            with store.transaction(conn):
                store.heartbeat(conn, "agent", busy=None, queue=len(queue), done=done, min_level=MIN_LEVEL,
                                provider=agent.provider, error=f"{iid}: {type(e).__name__}: {e}"[:300])
        finally:
            stop_evt.set()
            beat.join(timeout=5)
        if args.once:
            break
        for _ in range(INTERVAL_SEC):
            if stop["flag"]:
                break
            time.sleep(1)
    log.info("Dừng dịch vụ agent.")


if __name__ == "__main__":
    main()

