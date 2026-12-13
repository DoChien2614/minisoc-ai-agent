#!/usr/bin/env python3
"""
agent_eval.py - ĐÁNH GIÁ AI AGENT có đối chứng (vấn đề A, thay evaluate_agent.py cũ bị overfit dữ liệu 2026-11).

So sánh 2 cách điều tra trên CÙNG một tập sự cố, CÙNG model LLM, CÙNG hướng dẫn chọn trạng thái (schemas.STATUS_GUIDE):
  - baseline : LLM single-shot, chỉ thấy dữ liệu sự cố (không có công cụ)
  - react    : SOCReActAgent (vòng lặp ReAct, tự gọi công cụ thu thập thêm bằng chứng)
Chấm TỰ ĐỘNG theo GROUND TRUTH ghi trong file "cases" (không còn suy đáp án từ rule id hay từ khóa của dữ liệu cũ).

Hai bộ sự cố:
  - CIC-IDS2017 (chế độ cic): ground truth lấy tự động từ nhãn CIC (bộ nhãn hiệu chỉnh) của từng sự cố; Agent dùng bộ công
    cụ CIC (cic/cic_agent_tools.py: alert IDS + bản ghi luồng, không có log máy chủ).
  - Lab (chế độ lab): 4-5 kịch bản tấn công tự thực hiện; ground truth theo KỊCH BẢN (LAB_SCENARIOS) do người làm thí
    nghiệm gán cho từng sự cố; Agent dùng bộ công cụ lab thật (agent_tools.py).

Các lệnh (thư mục /opt/mini-soc/alert_grouping_stage2, .venv):
  python agent_eval.py cic-cases --gt /opt/mini-soc/cic/results_filtered_corrected/cic_incidents_gt.json --out agent_cases_cic.json
  python agent_eval.py lab-cases --db soc.db --map INC-...=nmap_scan INC-...=ssh_brute_success:dochien --out agent_cases_lab.json
  python agent_eval.py run --cases agent_cases_cic.json --mode cic --runs eval_agent/cic_runs.jsonl --reps 2 \\
        --provider gemini --model gemini-2.5-flash-lite
  python agent_eval.py score --cases agent_cases_cic.json --runs eval_agent/cic_runs.jsonl --out eval_agent/cic
"""
import argparse
import json
import os
import random
import re
import sqlite3
import statistics
import sys
import time
import warnings
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "cic"))

# ------------------------------------------------------------------ ground truth
AGENT_FIELDS = ["incident_id", "cluster_id", "src_ip", "dest_ips", "ports", "start_time", "end_time", "alert_count",
                "max_severity", "risk_score", "risk_label", "risk_breakdown", "signatures", "descriptions",
                "signature_counts", "source_breakdown"]
CIC_GRADE = {"Infiltration": 3, "Web Attack - Sql Injection": 2, "Web Attack - XSS": 2, "Web Attack - Brute Force": 2,
             "Infiltration - Portscan": 1}
CIC_GT = {  # nhãn CIC -> kỳ vọng đối với báo cáo của Agent
    "Infiltration": dict(category="infiltration", status="success", risk_accept=["CRITICAL", "HIGH"], should_block=True,
                         mitre_accept=["T1059", "T1071", "T1571", "T1219", "T1105", "T1204", "T1203", "T1095", "T1041"]),
    "Infiltration - Portscan": dict(category="scan", status="scanning", risk_accept=["MEDIUM", "HIGH", "CRITICAL"],
                                    should_block=True, mitre_accept=["T1046", "T1018", "T1595", "T1135"]),
    "Web Attack - Brute Force": dict(category="brute_force", status=None, risk_accept=["MEDIUM", "HIGH", "CRITICAL"],
                                     should_block=True, mitre_accept=["T1110"]),
    "Web Attack - XSS": dict(category="xss", status=None, risk_accept=["MEDIUM", "HIGH", "CRITICAL"], should_block=True,
                             mitre_accept=["T1059", "T1189", "T1190"]),
    "Web Attack - Sql Injection": dict(category="sqli", status=None, risk_accept=["HIGH", "CRITICAL"], should_block=True,
                                       mitre_accept=["T1190"]),
    "BENIGN": dict(category="benign", status="benign", risk_accept=["LOW", "MEDIUM"], should_block=False, mitre_accept=[]),
}
# Kịch bản lab tiêu biểu (người làm thí nghiệm gán incident_id -> kịch bản; có thể kèm thực thể then chốt sau dấu ':')
LAB_SCENARIOS = {
    "nmap_scan": dict(category="scan", status="scanning", risk_accept=["MEDIUM", "HIGH"], should_block=True,
                      mitre_accept=["T1046", "T1595"]),
    "ssh_brute_success": dict(category="brute_force", status="success", risk_accept=["CRITICAL"], should_block=True,
                              mitre_accept=["T1110"]),
    "ssh_brute_failed": dict(category="brute_force", status="failed", risk_accept=["MEDIUM", "HIGH"], should_block=True,
                             mitre_accept=["T1110"]),
    "ftp_brute_failed": dict(category="brute_force", status="failed", risk_accept=["MEDIUM", "HIGH"], should_block=True,
                             mitre_accept=["T1110"]),
    "ftp_brute_success": dict(category="brute_force", status="success", risk_accept=["CRITICAL", "HIGH"],
                              should_block=True, mitre_accept=["T1110"]),
    "sqli_bypass_success": dict(category="sqli", status="success", risk_accept=["CRITICAL", "HIGH"], should_block=True,
                                mitre_accept=["T1190"]),
    "sqli_failed": dict(category="sqli", status="failed", risk_accept=["MEDIUM", "HIGH"], should_block=True,
                        mitre_accept=["T1190"]),
    "cmd_injection_success": dict(category="cmd_injection", status="success", risk_accept=["CRITICAL"],
                                  should_block=True, mitre_accept=["T1059", "T1190"]),
    "webshell_upload_success": dict(category="webshell", status="success", risk_accept=["CRITICAL"], should_block=True,
                                    mitre_accept=["T1505", "T1190", "T1059"]),
    "path_traversal_success": dict(category="path_traversal", status="success", risk_accept=["HIGH", "CRITICAL"],
                                   should_block=True, mitre_accept=["T1083", "T1190", "T1005"]),
}
CATEGORY_RE = {
    "scan": r"scan|quét|trinh sát|recon|nmap|thăm dò|discovery|T1046|T1595|T1018|T1135",
    "brute_force": r"brute|dò mật khẩu|vét cạn|đoán mật khẩu|password (guess|spray)|credential|T1110",
    "xss": r"xss|cross[- ]?site|T1059\.007|T1189",
    "sqli": r"sql",
    "cmd_injection": r"command injection|chèn lệnh|os command|thực thi lệnh|T1059",
    "webshell": r"web ?shell|T1505",
    "path_traversal": r"traversal|duyệt thư mục|\.\./|T1083",
    "infiltration": r"reverse shell|shell ngược|backdoor|cửa hậu|malware|mã độc|trojan|\bc2\b|c&c|command (and|&) control|"
                    r"điều khiển (từ xa|ngược)|xâm nhập|infiltration|bị chiếm|chiếm quyền|compromis|meterpreter|"
                    r"T1059|T1071|T1571|T1219|T1105|T1204|T1203|T1095|T1041",
    "benign": r"(?!)",
}
STATUS_RE = [("benign", r"không phải tấn công|benign|false positive|dương tính giả|cảnh báo nhầm"),
             ("inconclusive", r"chưa xác định|inconclusive"), ("scanning", r"thăm dò|scanning"),
             ("failed", r"thất bại|failed"), ("success", r"thành công|success")]
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TRANSIENT = ("503", "unavailable", "overloaded", "high demand", "429", "resource_exhausted", "rate limit",
             "rate_limit", "quota", "timeout", "timed out", "deadline", "500 internal", "connection")
LAB_CONTEXT = ("LƯU Ý KIẾN TRÚC: Suricata vận hành ở chế độ IDS (chỉ phát hiện, không chặn). Máy nạn nhân 10.0.0.10 "
               "có log hệ thống/ứng dụng được thu về SOC (nhưng không được cung cấp trong dữ liệu dưới đây).")


def agent_view(inc):
    return {k: inc[k] for k in AGENT_FIELDS if k in inc}


def cmd_cic_cases(args):
    incs = json.loads(Path(args.gt).read_text(encoding="utf-8"))
    attack, hard, rest = [], [], []
    for inc in incs:
        g = inc["ground_truth"]
        lab_c = g.get("label_counts", {})
        atk = {k: v for k, v in lab_c.items() if k not in ("BENIGN", "UNKNOWN")}
        if atk:
            label = max(atk, key=lambda k: (CIC_GRADE.get(k, 2), atk[k]))
            attack.append((inc, label, round(sum(atk.values()) / inc["alert_count"], 3)))
        elif g.get("majority_label") == "BENIGN":
            v1 = (inc.get("risk_breakdown") or {}).get("v1", {}).get("risk_label", inc.get("risk_label"))
            (hard if v1 in ("HIGH", "CRITICAL") or inc.get("risk_label") in ("HIGH", "CRITICAL") else rest).append(inc)
    rnd = random.Random(args.seed)
    hard = sorted(hard, key=lambda i: -i["risk_score"])[:args.benign_hard]
    rest = rnd.sample(rest, min(args.benign_random, len(rest)))
    cases = []
    for inc, label, share in attack:
        gt = dict(CIC_GT.get(label, dict(category="other", status=None, risk_accept=["MEDIUM", "HIGH", "CRITICAL"],
                                         should_block=True, mitre_accept=[])))
        cases.append({"case_id": inc["incident_id"], "incident": agent_view(inc),
                      "ground_truth": {"is_attack": True, "label": label, "attack_share": share, **gt, "key_entities": [],
                                       "source": "CIC-IDS2017, nhãn hiệu chỉnh (sự cố chứa alert tấn công)"}})
    for group, items in (("BENIGN điểm cao (v1 >= HIGH)", hard), ("BENIGN ngẫu nhiên", rest)):
        for inc in items:
            cases.append({"case_id": inc["incident_id"], "incident": agent_view(inc),
                          "ground_truth": {"is_attack": False, "label": "BENIGN", "attack_share": 0.0, **CIC_GT["BENIGN"],
                                           "key_entities": [], "source": f"CIC-IDS2017, {group}"}})
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")
    c = Counter(x["ground_truth"]["label"] for x in cases)
    print(f"Đã ghi {args.out}: {len(cases)} sự cố ({len(attack)} tấn công, {len(hard)} BENIGN điểm cao, "
          f"{len(rest)} BENIGN ngẫu nhiên) | {dict(c)}")


def cmd_lab_cases(args):
    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    cases = []
    for item in args.map:
        iid, _, scen = item.partition("=")
        scen, _, ents = scen.partition(":")
        if scen not in LAB_SCENARIOS:
            sys.exit(f"Kịch bản '{scen}' không có. Chọn: {', '.join(LAB_SCENARIOS)}")
        row = conn.execute("SELECT data FROM incidents WHERE incident_id=?", (iid,)).fetchone()
        if not row:
            sys.exit(f"Không thấy sự cố {iid} trong {args.db}")
        inc = json.loads(row[0])
        cases.append({"case_id": iid, "incident": agent_view(inc),
                      "ground_truth": {"is_attack": True, "label": scen, **LAB_SCENARIOS[scen],
                                       "key_entities": [e for e in ents.split(",") if e], "source": "lab, gán theo kịch bản"}})
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(cases, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Đã ghi {args.out}: {len(cases)} sự cố lab: {[c['ground_truth']['label'] for c in cases]}")


# ------------------------------------------------------------------ chạy agent
class BaselineSingleShot:
    """LLM single-shot (không công cụ). Cùng hướng dẫn định dạng/trạng thái với ReAct để so sánh công bằng."""

    def __init__(self, llm, context=""):
        self.llm, self.context, self.llm_calls = llm, context, 0

    def investigate(self, incident, verbose=False):
        from llm_factory import extract_text
        from schemas import IncidentInvestigationReport, STATUS_GUIDE
        t0 = time.time()
        schema_json = json.dumps(IncidentInvestigationReport.model_json_schema(), ensure_ascii=False)
        prompt = f"""Bạn là chuyên viên phân tích an ninh mạng. Hãy phân tích sự cố dưới đây và xuất báo cáo JSON bằng TIẾNG VIỆT chỉ dựa trên dữ liệu được cung cấp (không tự ý bịa đặt thông tin không có trong dữ liệu).
{self.context}

DỮ LIỆU SỰ CỐ:
{json.dumps(incident, ensure_ascii=False, indent=1)}

YÊU CẦU ĐỊNH DẠNG:
- Toàn bộ nội dung mô tả viết bằng tiếng Việt.
- `mitre_technique`: Mã và tên kỹ thuật MITRE ATT&CK chính (nếu là tấn công).
{STATUS_GUIDE}
- `risk_level`: Chỉ chọn 1 trong 4 giá trị: 'CRITICAL', 'HIGH', 'MEDIUM', hoặc 'LOW'.
- `should_block_ip`: true hoặc false.

Chỉ trả về duy nhất một đối tượng JSON hợp lệ (không kèm markdown ```json) tuân thủ đúng JSON Schema sau:
{schema_json}"""
        from schemas import parse_report
        self.llm_calls = 1
        text = extract_text(self.llm.invoke(prompt))

        def repair(p):
            self.llm_calls += 1
            return extract_text(self.llm.invoke(p))
        rep, repairs = parse_report(text, repair=repair)   # cùng cơ chế sửa 1 lần như ReAct
        return {"incident_id": incident.get("incident_id"), "investigation_time_sec": round(time.time() - t0, 2),
                "total_steps": 1, "llm_calls": self.llm_calls, "report_repairs": repairs, "reasoning_trace": [],
                "report": rep.model_dump()}


def make_agent(kind, mode, llm):
    if mode == "cic":
        from cic_agent_tools import CIC_CONTEXT, CIC_SYSTEM_PROMPT, CIC_TOOLS
        tools, prompt, ctx = CIC_TOOLS, CIC_SYSTEM_PROMPT, CIC_CONTEXT
    else:
        tools, prompt, ctx = None, None, LAB_CONTEXT
    if kind == "baseline":
        return BaselineSingleShot(llm, ctx)
    from react_agent import SOCReActAgent
    return SOCReActAgent(temperature=0.1, max_iterations=6, tools=tools, system_prompt=prompt, llm=llm)


def is_transient(err):
    e = str(err).lower()
    return any(k in e for k in TRANSIENT)


class ModelPool:
    """Chuỗi model dự phòng GIỐNG hệ thống thật (agent_service.build_chain: LLM_PROVIDER + model chính, rồi
    GEMINI_FALLBACK_MODELS, rồi GROQ_FALLBACK_MODELS, hoặc LLM_CHAIN). Model lỗi quá tải/hết hạn mức bị tạm nghỉ
    (cooldown lũy tiến) và chuyển sang model kế tiếp. Model đang dùng được giữ nguyên cho các lượt sau (dính)."""

    def __init__(self, chain, mode, kinds, llm_factory=None, cooldown=600, cooldown_max=3600):
        self.chain, self.mode, self.kinds = chain, mode, kinds
        self.llm_factory, self.cooldown, self.cooldown_max = llm_factory, cooldown, cooldown_max
        self.agents, self.cool_until, self.streak = {}, {}, {}

    @staticmethod
    def label(key):
        return f"{key[0]}:{key[1] or 'mặc định'}"

    def get(self, key):
        """Tạo (1 lần) LLM + agent baseline/ReAct cho model `key` (đặt tạm biến môi trường như agent_service)."""
        if key not in self.agents:
            prov, model = key
            env = {"gemini": "GEMINI_MODEL", "groq": "GROQ_MODEL", "ollama": "OLLAMA_MODEL"}.get(prov)
            saved = {k: os.environ.get(k) for k in ("LLM_PROVIDER", env) if k}
            try:
                os.environ["LLM_PROVIDER"] = prov
                if env and model:
                    os.environ[env] = model
                if self.llm_factory is not None:
                    llm = self.llm_factory()
                else:
                    from llm_factory import get_llm
                    llm = get_llm(temperature=0.1)
                    try:
                        from agent_service import limit_llm   # timeout + số lần thử lại của client, như hệ thống
                        limit_llm(llm)
                    except Exception:  # noqa: BLE001
                        pass
                ags = {k: make_agent(k, self.mode, llm) for k in self.kinds}
                if len(self.chain) > 1:
                    for ag in ags.values():
                        ag.rate_limit_retries = 1     # có model dự phòng -> chuyển ngay thay vì chờ
                self.agents[key] = ags
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        return self.agents[key]

    def order(self, prefer=None):
        now = time.time()
        keys = list(self.chain)
        if prefer in keys:                      # ưu tiên model đã dùng cho lượt cùng cặp (so sánh công bằng)
            keys.remove(prefer)
            keys.insert(0, prefer)
        return [k for k in keys if self.cool_until.get(k, 0) <= now]

    def failed(self, key):
        n = self.streak.get(key, 0) + 1
        self.streak[key] = n
        cool = min(self.cooldown * 2 ** (n - 1), self.cooldown_max)
        self.cool_until[key] = time.time() + cool
        # model hỏng -> đưa xuống cuối chuỗi để các lượt sau bắt đầu từ model còn chạy được
        return cool

    def ok(self, key):
        self.streak.pop(key, None)
        if key in self.chain and self.chain[0] != key:
            self.chain.remove(key)
            self.chain.insert(0, key)            # dính model đang chạy tốt

    def wait_time(self):
        return max(0.0, min(self.cool_until.get(k, 0) for k in self.chain) - time.time())


def build_model_chain(args):
    """--model chỉ định -> chỉ dùng đúng model đó (không dự phòng). Không chỉ định -> chuỗi dự phòng từ .env như hệ thống."""
    provider = os.environ.get("LLM_PROVIDER", "gemini").lower()
    if args.model or getattr(args, "no_fallback", False):
        env = {"gemini": "GEMINI_MODEL", "groq": "GROQ_MODEL"}.get(provider, "OLLAMA_MODEL")
        return [(provider, args.model or os.environ.get(env, ""))]
    try:
        from agent_service import build_chain
        chain = build_chain()
    except Exception:  # noqa: BLE001
        chain = []
    if not chain:
        env = {"gemini": "GEMINI_MODEL", "groq": "GROQ_MODEL"}.get(provider, "OLLAMA_MODEL")
        chain = [(provider, os.environ.get(env, ""))]
    return chain


def cmd_run(args, llm_factory=None):
    try:
        from dotenv import load_dotenv      # đọc .env sớm để biết chuỗi model
        load_dotenv(Path(__file__).resolve().parent / ".env")
    except ImportError:
        pass
    warnings.filterwarnings("ignore", message=".*fixed sampling defaults.*")
    if args.provider:
        os.environ["LLM_PROVIDER"] = args.provider
    chain = build_model_chain(args)
    # config: nhãn cấu hình (model chính của chuỗi) dùng để nhóm kết quả; model thực tế của từng lượt ghi ở "model"
    config = getattr(args, "config", None) or chain[0][1] or chain[0][0]
    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    if args.limit:
        cases = cases[:args.limit]
    runs = Path(args.runs)
    runs.parent.mkdir(parents=True, exist_ok=True)
    done = {}
    if runs.exists():
        for line in runs.read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                if r.get("ok"):          # lượt lỗi trước đó (vd hết hạn mức API) được chạy lại
                    done[(r["case_id"], r["agent"], r["rep"], r.get("config") or r["model"])] = r
    pool = ModelPool(list(chain), args.mode, args.agents, llm_factory, getattr(args, "cooldown", 600))
    # chạy theo CẶP (sự cố, lần lặp): baseline và ReAct của cùng cặp luôn dùng CÙNG model -> so sánh công bằng
    pairs = []
    for rep in range(1, args.reps + 1):
        for c in cases:
            need = [a for a in args.agents if (c["case_id"], a, rep, config) not in done]
            if need:
                have = [done[(c["case_id"], a, rep, config)] for a in args.agents if a not in need]
                pairs.append((c, rep, need, have))
    n_todo = sum(len(p[2]) for p in pairs)
    print(f"Cấu hình '{config}' | chuỗi model: {' -> '.join(pool.label(k) for k in chain)}")
    print(f"{len(cases)} sự cố x {args.agents} x {args.reps} lần = còn {n_todo} lượt chạy (đã có {len(done)})")
    k = 0
    fails_in_row = 0
    for case, rep, need, have in pairs:
        prefer = None
        if have:                                   # nửa kia của cặp đã chạy xong ở lần trước -> ưu tiên đúng model đó
            h = have[0]
            prefer = (h.get("provider"), h.get("model"))
        recs, errors, t_pair = None, [], time.time()
        while recs is None:
            order = pool.order(prefer)
            if not order:
                w = pool.wait_time()
                if fails_in_row >= args.stop_after_fails:
                    break
                print(f"    tất cả model đang tạm nghỉ, chờ {w:.0f}s...")
                time.sleep(w + 1)
                fails_in_row += 1
                continue
            key = order[0]
            try:
                ags = pool.get(key)
            except Exception as e:  # noqa: BLE001  (thiếu khóa API, thiếu thư viện...)
                errors.append(f"{pool.label(key)}: không khởi tạo được ({type(e).__name__}: {str(e)[:120]})")
                pool.failed(key)
                continue
            # nửa kia của cặp đã chạy bằng model khác mà model đó đang hỏng -> chạy lại CẢ cặp bằng model mới
            kinds = need if (not have or prefer == key) else list(args.agents)
            out, switched = [], False
            for kind in kinds:
                rec = {"case_id": case["case_id"], "agent": kind, "rep": rep, "provider": key[0], "model": key[1],
                       "config": config, "mode": args.mode, "ok": False, "error": None, "attempts": 1}
                t0 = time.time()
                try:
                    res = ags[kind].investigate(case["incident"], verbose=False)
                    rec.update(ok=True, result=res)
                except Exception as e:  # noqa: BLE001
                    rec["error"] = f"{type(e).__name__}: {str(e)[:400]}"
                    if is_transient(e):
                        cool = pool.failed(key)
                        errors.append(f"{pool.label(key)}: {rec['error'][:150]}")
                        print(f"    {pool.label(key)} lỗi quá tải/hạn mức -> chuyển model kế tiếp, tạm nghỉ model này "
                              f"{cool // 60:.0f} phút ({rec['error'][:90]})")
                        switched = True
                        break
                rec["wall_sec"] = round(time.time() - t0, 2)
                out.append(rec)
            if switched:
                continue
            pool.ok(key)
            recs = out
        if recs is None:
            print(f"Dừng: tất cả model đều lỗi liên tục ({errors[-1] if errors else ''}). Chạy lại đúng lệnh này để tiếp tục.")
            break
        fails_in_row = 0
        for rec in recs:
            if errors:
                rec["fallback_from"] = errors
            rec["pair_wall_sec"] = round(time.time() - t_pair, 2)
            with open(runs, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            k += 1
            rep_ = (rec.get("result") or {}).get("report") or {}
            print(f"[{k}/{n_todo}] {rec['agent']:8} lần {rep} {case['case_id']} ({case['ground_truth']['label']}) "
                  f"[{rec['model']}] -> "
                  + (f"{rep_.get('attack_status')} | {rep_.get('risk_level')} | chặn {rep_.get('should_block_ip')} | "
                     f"{rec['wall_sec']}s" if rec["ok"] else f"LỖI {rec['error'][:120]}"))
        time.sleep(args.sleep)
    print(f"Kết quả lưu tại {runs}. Chấm điểm: python agent_eval.py score --cases {args.cases} --runs {runs} --out <thư mục>")


# ------------------------------------------------------------------ chấm điểm
def status_of(text):
    t = str(text or "").lower()
    for name, pat in STATUS_RE:
        if re.search(pat, t):
            return name
    return "other"


def context_text(mode):
    """Văn bản bối cảnh/prompt đã đưa cho Agent (IP trong đó không tính là bịa)."""
    if mode == "cic":
        try:
            from cic_agent_tools import CIC_SYSTEM_PROMPT
            return CIC_SYSTEM_PROMPT
        except Exception:  # noqa: BLE001
            return "192.168.10.0/24"
    return LAB_CONTEXT


def score_run(case, rec):
    gt, inc = case["ground_truth"], case["incident"]
    res = rec.get("result") or {}
    rep = res.get("report") or {}
    st = status_of(rep.get("attack_status"))
    pred_attack = st != "benign"
    type_text = f"{rep.get('attack_type', '')} {rep.get('mitre_technique', '')}"
    mitre = str(rep.get("mitre_technique", "")).upper()
    full = " ".join(str(rep.get(k, "")) for k in ("attack_type", "mitre_technique", "threat_intel_assessment",
                                                  "target_criticality", "reasoning_summary", "recommended_action"))
    full += " " + " ".join(rep.get("evidence_timeline") or [])
    s = {"detect_ok": pred_attack == gt["is_attack"], "pred_attack": pred_attack, "pred_status": st,
         "risk_level": rep.get("risk_level"), "risk_ok": rep.get("risk_level") in gt["risk_accept"]}
    s["status_ok"] = (st == gt["status"]) if gt.get("status") else None
    s["category_ok"] = bool(re.search(CATEGORY_RE.get(gt["category"], r"(?!)"), type_text, re.I)) if gt["is_attack"] else None
    s["block_ok"] = (bool(rep.get("should_block_ip")) == gt["should_block"]) if gt.get("should_block") is not None else None
    s["mitre_ok"] = any(t in mitre for t in gt["mitre_accept"]) if gt["is_attack"] and gt.get("mitre_accept") else None
    ents = gt.get("key_entities") or []
    s["entity_recall"] = (sum(1 for e in ents if e.lower() in full.lower()) / len(ents)) if ents else None
    # Bám dữ liệu: IP xuất hiện trong báo cáo phải có trong dữ liệu sự cố hoặc trong kết quả công cụ
    # (kể cả bối cảnh mạng đã đưa cho Agent, vd "192.168.10.0/24"); so khớp NGUYÊN địa chỉ, không so chuỗi con
    known_text = json.dumps(inc, ensure_ascii=False) + json.dumps(
        [x.get("observation") for x in res.get("reasoning_trace") or []], ensure_ascii=False) + context_text(rec.get("mode"))
    known = set(IP_RE.findall(known_text))
    ips = set(IP_RE.findall(full))
    s["ips_in_report"] = len(ips)
    s["ips_ungrounded"] = sorted(ip for ip in ips if ip not in known)
    vals = [s[k] for k in ("detect_ok", "category_ok", "status_ok", "risk_ok", "block_ok", "mitre_ok") if s[k] is not None]
    s["overall"] = sum(vals) / len(vals) if vals else None
    trace = res.get("reasoning_trace") or []
    tools = [x["action"]["tool"] for x in trace if x.get("phase") == "ACTION_OBSERVATION"]
    s.update(time_sec=res.get("investigation_time_sec"), llm_calls=res.get("llm_calls"), tool_calls=len(tools),
             distinct_tools=len(set(tools)), report_repairs=res.get("report_repairs") or 0)
    return s


def _mean(xs):
    xs = [float(x) for x in xs if x is not None]
    return round(100 * sum(xs) / len(xs), 1) if xs else None


def _avg(xs, nd=2):
    xs = [float(x) for x in xs if x is not None]
    return round(sum(xs) / len(xs), nd) if xs else None


def summarize(rows):
    ok = [r for r in rows if r["ok"]]
    sc = [r["score"] for r in ok]
    tp = sum(1 for r in ok if r["gt_attack"] and r["score"]["pred_attack"])
    fn = sum(1 for r in ok if r["gt_attack"] and not r["score"]["pred_attack"])
    fp = sum(1 for r in ok if not r["gt_attack"] and r["score"]["pred_attack"])
    tn = sum(1 for r in ok if not r["gt_attack"] and not r["score"]["pred_attack"])
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    times = sorted(s["time_sec"] for s in sc if s["time_sec"] is not None)
    n_ips = sum(s["ips_in_report"] for s in sc)
    n_bad = sum(len(s["ips_ungrounded"]) for s in sc)
    return {
        "runs": len(rows), "ok_runs": len(ok), "success_rate_pct": round(100 * len(ok) / len(rows), 1) if rows else None,
        "overall_pct": _mean(s["overall"] for s in sc),
        "detect_acc_pct": _mean(s["detect_ok"] for s in sc),
        "precision_pct": round(100 * prec, 1) if prec is not None else None,
        "recall_pct": round(100 * rec, 1) if rec is not None else None,
        "f1_pct": round(200 * prec * rec / (prec + rec), 1) if prec and rec else None,
        "fp_rate_pct": round(100 * fp / (fp + tn), 1) if fp + tn else None,
        "confusion": {"TP": tp, "FN": fn, "FP": fp, "TN": tn},
        "category_acc_pct": _mean(s["category_ok"] for s in sc),
        "status_acc_pct": _mean(s["status_ok"] for s in sc),
        "risk_acc_pct": _mean(s["risk_ok"] for s in sc),
        "block_acc_pct": _mean(s["block_ok"] for s in sc),
        "mitre_acc_pct": _mean(s["mitre_ok"] for s in sc),
        "entity_recall_pct": _mean(s["entity_recall"] for s in sc),
        "ungrounded_ip_pct": round(100 * n_bad / n_ips, 1) if n_ips else 0.0,
        "time_mean_sec": _avg(times), "time_p50_sec": times[len(times) // 2] if times else None,
        "time_p95_sec": times[min(len(times) - 1, int(0.95 * len(times)))] if times else None,
        "llm_calls_mean": _avg(s["llm_calls"] for s in sc), "tool_calls_mean": _avg(s["tool_calls"] for s in sc),
        "attempts_mean": _avg(r["attempts"] for r in rows),
        "report_repair_runs": sum(1 for s in sc if s.get("report_repairs")),
    }


def consistency(rows):
    """Tỷ lệ sự cố mà mọi lần lặp cho CÙNG kết luận (tấn công?, trạng thái, mức rủi ro)."""
    by = defaultdict(list)
    for r in rows:
        if r["ok"]:
            by[r["case_id"]].append((r["score"]["pred_attack"], r["score"]["pred_status"], r["score"]["risk_level"]))
    multi = [v for v in by.values() if len(v) > 1]
    return round(100 * sum(1 for v in multi if len(set(v)) == 1) / len(multi), 1) if multi else None


def mcnemar_p(b, c):
    """Kiểm định McNemar chính xác (nhị thức 2 phía) cho dữ liệu GHÉP CẶP: b, c = số cặp chỉ 1 bên đúng."""
    from math import comb
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def paired_tests(rows, cfg):
    """So sánh baseline vs ReAct trên TỪNG CẶP (cùng sự cố, cùng lần lặp, cùng model): đếm cặp chỉ baseline đúng (b),
    chỉ ReAct đúng (c), kiểm định McNemar. p < 0,05 mới coi là khác biệt có ý nghĩa thống kê."""
    idx = {(cfg(r), r["case_id"], r["rep"], r["agent"]): r for r in rows if r["ok"]}
    out = {}
    for conf in sorted({k[0] for k in idx}):
        res = {}
        for metric in ("detect_ok", "category_ok", "status_ok", "risk_ok", "block_ok", "mitre_ok"):
            b = c = both = none = 0
            for (cf, case, rep, agent), r in idx.items():
                if cf != conf or agent != "baseline":
                    continue
                q = idx.get((cf, case, rep, "react"))
                if not q:
                    continue
                x, y = r["score"].get(metric), q["score"].get(metric)
                if x is None or y is None:
                    continue
                if x and y:
                    both += 1
                elif x:
                    b += 1
                elif y:
                    c += 1
                else:
                    none += 1
            if b + c + both + none:
                res[metric] = {"pairs": b + c + both + none, "both_ok": both, "only_baseline": b, "only_react": c,
                               "both_wrong": none, "p_mcnemar": round(mcnemar_p(b, c), 4)}
        out[conf] = res
        print(f"Kiểm định ghép cặp baseline vs ReAct ({conf}) - McNemar chính xác:")
        for metric, v in res.items():
            print(f"    {metric:12} cặp {v['pairs']:3} | chỉ baseline đúng {v['only_baseline']:2} | chỉ ReAct đúng "
                  f"{v['only_react']:2} | p = {v['p_mcnemar']}" + ("  (có ý nghĩa)" if v["p_mcnemar"] < 0.05 else ""))
    return out


def cmd_score(args):
    cases = {c["case_id"]: c for c in json.loads(Path(args.cases).read_text(encoding="utf-8"))}
    rows = []
    for line in Path(args.runs).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        case = cases.get(r["case_id"])
        if not case:
            continue
        r["gt_attack"] = case["ground_truth"]["is_attack"]
        r["label"] = case["ground_truth"]["label"]
        r["score"] = score_run(case, r) if r["ok"] else None
        rows.append(r)
    # mỗi (case, agent, rep, cấu hình) lấy bản ghi OK cuối cùng (nếu không có lượt OK thì lấy bản ghi cuối)
    cfg = lambda r: r.get("config") or r["model"]   # noqa: E731
    last = {}
    for r in rows:
        key = (r["case_id"], r["agent"], r["rep"], cfg(r))
        if r["ok"] or not (last.get(key) or {}).get("ok"):
            last[key] = r
    rows = list(last.values())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    by_model = getattr(args, "group_by", "config") == "model"
    groups = defaultdict(list)
    for r in rows:
        groups[(r["model"] if by_model else cfg(r), r["agent"])].append(r)
    # cặp (sự cố, lần) mà baseline và ReAct chạy bằng model khác nhau (lẽ ra luôn = 0)
    pm = defaultdict(set)
    for r in rows:
        if r["ok"]:
            pm[(cfg(r), r["case_id"], r["rep"])].add(r["model"])
    mixed = sum(1 for v in pm.values() if len(v) > 1)
    summary = {}
    print(f"{'Model / Agent':42} {'tổng':>6} {'phát hiện':>9} {'F1':>6} {'FPR':>6} {'loại':>6} {'trạng thái':>10} "
          f"{'rủi ro':>7} {'chặn':>6} {'MITRE':>6} {'IP bịa':>7} {'ổn định':>8} {'t(s)':>6} {'tool':>5}")
    for (model, agent), rs in sorted(groups.items()):
        m = summarize(rs)
        m["consistency_pct"] = consistency(rs)
        by_label = {}
        for lab in sorted({r["label"] for r in rs}):
            sub = summarize([r for r in rs if r["label"] == lab])
            by_label[lab] = {k: sub[k] for k in ("ok_runs", "detect_acc_pct", "category_acc_pct", "status_acc_pct",
                                                  "risk_acc_pct", "block_acc_pct", "overall_pct")}
        m["by_label"] = by_label
        m["actual_models"] = dict(Counter(r["model"] for r in rs if r["ok"]))
        summary[f"{model} / {agent}"] = m
        print(f"{model + ' / ' + agent:42} {m['overall_pct']!s:>6} {m['detect_acc_pct']!s:>9} {m['f1_pct']!s:>6} "
              f"{m['fp_rate_pct']!s:>6} {m['category_acc_pct']!s:>6} {m['status_acc_pct']!s:>10} {m['risk_acc_pct']!s:>7} "
              f"{m['block_acc_pct']!s:>6} {m['mitre_acc_pct']!s:>6} {m['ungrounded_ip_pct']!s:>7} "
              f"{m['consistency_pct']!s:>8} {m['time_mean_sec']!s:>6} {m['tool_calls_mean']!s:>5}")
        print(f"    lượt OK {m['ok_runs']}/{m['runs']} | ma trận phát hiện {m['confusion']} | "
              f"thực thể then chốt {m['entity_recall_pct']} | LLM calls TB {m['llm_calls_mean']} | "
              f"lượt phải sửa JSON {m['report_repair_runs']}")
        print(f"    model thực tế: {m['actual_models']}")
        for lab, b in by_label.items():
            print(f"      {lab:28} n={b['ok_runs']:3} phát hiện {b['detect_acc_pct']!s:>6} loại {b['category_acc_pct']!s:>6} "
                  f"trạng thái {b['status_acc_pct']!s:>6} rủi ro {b['risk_acc_pct']!s:>6} chặn {b['block_acc_pct']!s:>6}")
    paired = paired_tests(rows, cfg)
    manual = None
    if getattr(args, "manual_times", None):
        mt = json.loads(Path(args.manual_times).read_text(encoding="utf-8"))
        secs = [float(v) for k, v in mt.items() if k in cases]
        if secs:
            manual = {"cases": len(secs), "time_mean_sec": round(sum(secs) / len(secs), 1),
                      "time_median_sec": statistics.median(secs), "source": "đo bấm giờ thủ công (agent_eval --manual-times)"}
            print(f"Điều tra THỦ CÔNG (đo thật): {len(secs)} sự cố, trung bình {manual['time_mean_sec']}s, "
                  f"trung vị {manual['time_median_sec']}s")
    (out / "agent_eval_summary.json").write_text(json.dumps(
        {"cases": args.cases, "runs": args.runs, "summary": summary, "manual": manual,
         "pairs_with_different_models": mixed, "paired_tests": paired}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    cols = ["model", "agent", "case_id", "label", "rep", "ok", "error", "pred_status", "risk_level", "detect_ok",
            "category_ok", "status_ok", "risk_ok", "block_ok", "mitre_ok", "entity_recall", "ips_ungrounded", "time_sec",
            "llm_calls", "tool_calls", "report_repairs"]
    with open(out / "agent_eval_runs.csv", "w", encoding="utf-8-sig") as f:
        f.write(",".join(cols) + "\n")
        for r in sorted(rows, key=lambda r: (r["model"], r["agent"], r["case_id"], r["rep"])):
            s = r["score"] or {}
            vals = [r["model"], r["agent"], r["case_id"], r["label"], r["rep"], r["ok"], (r["error"] or "")[:80]] + \
                   [s.get(c) for c in cols[7:]]
            f.write(",".join('"' + str(v).replace('"', "'") + '"' for v in vals) + "\n")
    print(f"Cặp baseline/ReAct chạy bằng model khác nhau: {mixed}")
    print(f"Đã ghi {out}/agent_eval_summary.json, agent_eval_runs.csv")


def cmd_show(args):
    """In tóm tắt quá trình điều tra (suy luận, công cụ, kết luận) của các lượt chạy để xem Agent sai ở đâu."""
    n = 0
    for line in Path(args.runs).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if args.case and args.case not in r["case_id"]:
            continue
        if args.agent and r["agent"] != args.agent:
            continue
        n += 1
        print("=" * 100)
        print(f"{r['case_id']} | {r['agent']} lần {r['rep']} | {r['model']} | ok={r['ok']} {r.get('error') or ''}")
        res = r.get("result") or {}
        for x in res.get("reasoning_trace") or []:
            if x.get("thought"):
                print(f"  [Bước {x.get('step')} THOUGHT] {str(x['thought'])[:args.chars]}")
            if x.get("action"):
                obs = x.get("observation")
                obs = obs if isinstance(obs, str) else json.dumps(obs, ensure_ascii=False)
                print(f"  [Bước {x.get('step')} ACTION] {x['action']['tool']} {json.dumps(x['action']['args'], ensure_ascii=False)}")
                print(f"      -> {obs[:args.chars]}")
        rep = res.get("report") or {}
        for k in ("attack_type", "mitre_technique", "attack_status", "risk_level", "should_block_ip", "reasoning_summary"):
            print(f"  {k}: {str(rep.get(k))[:args.chars]}")
    print(f"({n} lượt)")


def main():
    ap = argparse.ArgumentParser(description="Đánh giá AI Agent (baseline single-shot vs ReAct) theo ground truth")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("cic-cases", help="chọn sự cố CIC + ground truth từ cic_incidents_gt.json")
    a.add_argument("--gt", required=True)
    a.add_argument("--out", default="agent_cases_cic.json")
    a.add_argument("--benign-hard", type=int, default=18, help="số sự cố BENIGN điểm cao (v1 >= HIGH) đưa vào")
    a.add_argument("--benign-random", type=int, default=6, help="số sự cố BENIGN ngẫu nhiên đưa vào")
    a.add_argument("--seed", type=int, default=7)
    b = sub.add_parser("lab-cases", help="tạo sự cố lab + ground truth theo kịch bản từ soc.db")
    b.add_argument("--db", default="soc.db")
    b.add_argument("--map", nargs="+", required=True, help="INCIDENT_ID=kịch_bản[:thực_thể1,thực_thể2]")
    b.add_argument("--out", default="agent_cases_lab.json")
    r = sub.add_parser("run", help="chạy agent, ghi nối tiếp vào file runs (chạy lại để tiếp tục)")
    r.add_argument("--cases", required=True)
    r.add_argument("--mode", choices=["cic", "lab"], required=True)
    r.add_argument("--runs", required=True)
    r.add_argument("--agents", nargs="+", default=["baseline", "react"], choices=["baseline", "react"])
    r.add_argument("--reps", type=int, default=2)
    r.add_argument("--provider", default=None)
    r.add_argument("--model", default=None)
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--sleep", type=float, default=4.0, help="nghỉ giữa các lượt (giây) để tránh giới hạn tốc độ API")
    r.add_argument("--max-attempts", type=int, default=4, help="(giữ để tương thích, không còn dùng)")
    r.add_argument("--backoff", type=float, default=30.0, help="(giữ để tương thích, không còn dùng)")
    r.add_argument("--stop-after-fails", type=int, default=6, help="dừng khi mọi model đều lỗi liên tiếp quá số lần này")
    r.add_argument("--cooldown", type=float, default=600, help="thời gian tạm nghỉ model bị lỗi quá tải/hạn mức (giây, lũy tiến)")
    r.add_argument("--config", default=None, help="nhãn cấu hình để nhóm kết quả (mặc định = tên model chính)")
    r.add_argument("--no-fallback", action="store_true", help="chỉ dùng model chính, không chuyển model dự phòng")
    s = sub.add_parser("score", help="chấm điểm file runs theo ground truth")
    s.add_argument("--cases", required=True)
    s.add_argument("--runs", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--group-by", choices=["config", "model"], default="config",
                   help="config: nhóm theo cấu hình (model chính + dự phòng); model: tách theo model thực tế đã trả lời")
    s.add_argument("--manual-times", default=None, help='JSON {"INC-...": số giây điều tra thủ công} (đo bấm giờ)')
    v = sub.add_parser("show", help="xem quá trình điều tra của các lượt chạy")
    v.add_argument("--runs", required=True)
    v.add_argument("--case", default=None, help="lọc theo (một phần) mã sự cố")
    v.add_argument("--agent", default=None, choices=["baseline", "react"])
    v.add_argument("--chars", type=int, default=700, help="số ký tự tối đa mỗi mục")
    args = ap.parse_args()
    {"cic-cases": cmd_cic_cases, "lab-cases": cmd_lab_cases, "run": cmd_run, "score": cmd_score,
     "show": cmd_show}[args.cmd](args)


if __name__ == "__main__":
    main()
