#!/usr/bin/env python3
"""
test_agent_eval.py - kiểm thử TOÀN CHUỖI đánh giá Agent chế độ CIC bằng LLM GIẢ (không gọi API thật, không tốn hạn mức):
  cic_incidents_gt.json -> agent_eval cic-cases -> run (baseline + ReAct, gọi tool CIC thật trên kho cic_store.db)
  -> score. Kiểm tra: vòng lặp ReAct gọi đúng tool CIC, kết quả tool không chứa nhãn, chấm điểm đúng với đáp án đã biết.

Dùng: python tests/test_agent_eval.py --gt <cic_incidents_gt.json> --store <cic_store.db> --work <thư mục tạm>
"""
import argparse
import json
import os
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "cic"))
# agent_tools (lab) kết nối Wazuh Indexer khi import -> thay bằng mô-đun rỗng khi kiểm thử chế độ CIC
sys.modules.setdefault("agent_tools", types.SimpleNamespace(AGENT_TOOLS=[]))

from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402


class FakeLLM:
    """Mô phỏng LLM: lượt 1 gọi 3 tool CIC, lượt 2 kết luận; lời gọi tổng hợp trả JSON theo luật đơn giản."""

    def __init__(self):
        self.tool_names = []

    def bind_tools(self, tools):
        self.tool_names = [t.name for t in tools]
        return self

    @staticmethod
    def _incident(messages):
        txt = messages[1].content
        return json.loads(txt[txt.index("{"):])

    def invoke(self, payload):
        if isinstance(payload, list):           # vòng lặp ReAct
            inc = self._incident(payload)
            if not any(isinstance(m, ToolMessage) for m in payload):
                args = {"ip": inc["src_ip"], "start_time": inc["start_time"], "end_time": inc["end_time"]}
                return AIMessage(content="Thu thập bằng chứng.", tool_calls=[
                    {"name": "check_asset", "args": {"ip": inc["src_ip"]}, "id": "c1"},
                    {"name": "query_suricata", "args": args, "id": "c2"},
                    {"name": "query_flows", "args": args, "id": "c3"}])
            return AIMessage(content="Đã đủ bằng chứng, kết luận.")
        text = str(payload)                     # lời gọi tổng hợp báo cáo (ReAct hoặc baseline)
        desc = text.lower()
        if "et malware" in desc or "dos prompt" in desc:
            t, st, risk, mitre, blk = "Reverse shell / C2", "Thành công (Success)", "CRITICAL", "T1059, T1071", True
        elif "script tag" in desc or "cross site" in desc:
            t, st, risk, mitre, blk = "XSS", "Chưa xác định (Inconclusive)", "HIGH", "T1189", True
        elif "sql" in desc:
            t, st, risk, mitre, blk = "SQL Injection", "Thành công (Success)", "HIGH", "T1190", True
        else:
            t, st, risk, mitre, blk = "Lưu lượng bình thường", "Không phải tấn công (Benign/False Positive)", "LOW", "", False
        rep = {"incident_id": "X", "attacker_ip": "1.2.3.4", "target_ip": "192.168.10.50", "attack_type": t,
               "mitre_technique": mitre, "threat_intel_assessment": "offline", "target_criticality": "?",
               "attack_status": st, "evidence_timeline": ["IP 9.9.9.9 bịa"], "risk_level": risk,
               "reasoning_summary": "giả lập", "recommended_action": "theo dõi", "should_block_ip": blk}
        return AIMessage(content=json.dumps(rep, ensure_ascii=False))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gt", required=True)
    ap.add_argument("--store", required=True)
    ap.add_argument("--work", required=True)
    a = ap.parse_args()
    os.environ["MINISOC_CIC_STORE"] = a.store
    import agent_eval as ae
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    cases_p, runs_p = work / "cases.json", work / "runs.jsonl"
    if runs_p.exists():
        runs_p.unlink()
    ae.cmd_cic_cases(argparse.Namespace(gt=a.gt, out=str(cases_p), benign_hard=3, benign_random=2, seed=1))
    cases = json.loads(cases_p.read_text(encoding="utf-8"))
    ok = True
    leak = [c for c in cases if "ground_truth" in c["incident"]
            or any(k in json.dumps(c["incident"]) for k in ("Infiltration", "BENIGN", "Web Attack", "label_counts"))]
    print(f"[{'OK ' if not leak else 'LỖI'}] dữ liệu sự cố đưa cho Agent không chứa nhãn ({len(cases)} sự cố)")
    ok &= not leak
    ae.cmd_run(argparse.Namespace(cases=str(cases_p), mode="cic", runs=str(runs_p), agents=["baseline", "react"],
                                  reps=2, provider="gemini", model="fake", limit=0, sleep=0, max_attempts=1, backoff=0,
                                  stop_after_fails=99), llm_factory=FakeLLM)
    recs = [json.loads(x) for x in runs_p.read_text(encoding="utf-8").splitlines()]
    react = [r for r in recs if r["agent"] == "react"]
    good = all(r["ok"] for r in recs) and len(recs) == 4 * len(cases)
    print(f"[{'OK ' if good else 'LỖI'}] {len(recs)} lượt chạy, tất cả OK: {all(r['ok'] for r in recs)}")
    ok &= good
    tools = {x["action"]["tool"] for r in react for x in r["result"]["reasoning_trace"] if "action" in x}
    obs = json.dumps([x["observation"] for r in react for x in r["result"]["reasoning_trace"] if "action" in x], ensure_ascii=False)
    t_ok = tools == {"check_asset", "query_suricata", "query_flows"} and '"total_alerts"' in obs and '"total_flows"' in obs
    print(f"[{'OK ' if t_ok else 'LỖI'}] ReAct gọi tool CIC thật: {sorted(tools)}")
    ok &= t_ok
    no_label = not any(k in obs for k in ("Infiltration", "BENIGN", "Web Attack", '"label"'))
    print(f"[{'OK ' if no_label else 'LỖI'}] kết quả tool không lộ nhãn CIC")
    ok &= no_label
    # chạy lại: không có lượt nào phải chạy thêm (tiếp tục từ file runs)
    ae.cmd_run(argparse.Namespace(cases=str(cases_p), mode="cic", runs=str(runs_p), agents=["baseline", "react"],
                                  reps=2, provider="gemini", model="fake", limit=0, sleep=0, max_attempts=1, backoff=0,
                                  stop_after_fails=99), llm_factory=FakeLLM)
    n2 = len(runs_p.read_text(encoding="utf-8").splitlines())
    print(f"[{'OK ' if n2 == len(recs) else 'LỖI'}] chạy lại lệnh run không lặp lượt đã xong ({n2} dòng)")
    ok &= n2 == len(recs)
    ae.cmd_score(argparse.Namespace(cases=str(cases_p), runs=str(runs_p), out=str(work / "score"), manual_times=None))
    summ = json.loads((work / "score" / "agent_eval_summary.json").read_text(encoding="utf-8"))["summary"]
    s = summ["fake / react"]
    exp_ok = s["ungrounded_ip_pct"] > 0 and s["consistency_pct"] == 100.0 and s["success_rate_pct"] == 100.0
    print(f"[{'OK ' if exp_ok else 'LỖI'}] chấm điểm: phát hiện IP bịa ({s['ungrounded_ip_pct']}%), ổn định 100%, "
          f"phát hiện {s['detect_acc_pct']}%, ma trận {s['confusion']}")
    ok &= exp_ok
    # chuỗi model dự phòng: model "het-han-muc" luôn báo 429 RESOURCE_EXHAUSTED -> phải chuyển sang "du-phong",
    # và baseline/ReAct của cùng cặp phải cùng model
    class QuotaLLM(FakeLLM):
        def invoke(self, payload):
            raise RuntimeError("Error calling model 'het-han-muc' (RESOURCE_EXHAUSTED): 429")

    def factory():
        return QuotaLLM() if os.environ.get("GEMINI_MODEL") == "het-han-muc" else FakeLLM()

    os.environ["LLM_CHAIN"] = "gemini:het-han-muc,gemini:du-phong"
    runs2 = work / "runs_chain.jsonl"
    if runs2.exists():
        runs2.unlink()
    ae.cmd_run(argparse.Namespace(cases=str(cases_p), mode="cic", runs=str(runs2), agents=["baseline", "react"],
                                  reps=1, provider="gemini", model=None, limit=3, sleep=0, stop_after_fails=3,
                                  cooldown=600), llm_factory=factory)
    del os.environ["LLM_CHAIN"]
    rc = [json.loads(x) for x in runs2.read_text(encoding="utf-8").splitlines()]
    fb = (len(rc) == 6 and all(r["ok"] and r["model"] == "du-phong" and r["config"] == "het-han-muc" for r in rc)
          and "fallback_from" in rc[0])
    print(f"[{'OK ' if fb else 'LỖI'}] tự chuyển model dự phòng khi hết hạn mức: {len(rc)} lượt, "
          f"model {sorted({r['model'] for r in rc})}")
    ok &= fb
    ae.cmd_score(argparse.Namespace(cases=str(cases_p), runs=str(runs2), out=str(work / "score2"), manual_times=None))
    mixed = json.loads((work / "score2" / "agent_eval_summary.json").read_text(encoding="utf-8"))["pairs_with_different_models"]
    print(f"[{'OK ' if mixed == 0 else 'LỖI'}] baseline và ReAct cùng cặp dùng cùng model (cặp lệch: {mixed})")
    ok &= mixed == 0
    print("KẾT QUẢ:", "TẤT CẢ ĐÚNG" if ok else "CÓ LỖI")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
