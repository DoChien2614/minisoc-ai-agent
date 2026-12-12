import os
import re
import json
import time
from typing import Dict, Any, List
import pandas as pd
from llm_factory import get_llm, extract_text
from schemas import IncidentInvestigationReport, STATUS_GUIDE
from react_agent import SOCReActAgent


# ==============================================================================
# TASK G4-09: MÔ HÌNH ĐỐI CHỨNG BASELINE LLM SINGLE-SHOT (KHÔNG DÙNG TOOLS)
# ==============================================================================
class BaselineSingleShotAgent:
    """
    Pipeline điều tra cơ sở: Chỉ đưa thông tin sự cố thô từ incidents.json cho LLM
    phân tích trong 1 lần gọi duy nhất (Single-shot), không có vòng lặp ReAct và
    không được phép truy vấn log/tài sản/Threat Intel.
    """
    def __init__(self, temperature: float = 0.1):
        self.llm = get_llm(temperature=temperature)

    def _invoke_with_retry(self, prompt: str, max_retries: int = 3):
        for attempt in range(1, max_retries + 1):
            try:
                return self.llm.invoke(prompt)
            except Exception as e:
                err_msg = str(e).lower()
                if any(k in err_msg for k in ["413", "429", "rate_limit", "tokens per minute"]) and attempt < max_retries:
                    time.sleep(25 * attempt)
                else:
                    raise

    def investigate(self, incident: Dict[str, Any]) -> Dict[str, Any]:
        start_exec = time.time()
        inc_id = incident.get("incident_id", "UNKNOWN")
        schema_json = json.dumps(IncidentInvestigationReport.model_json_schema(), ensure_ascii=False)

        prompt = f"""Bạn là chuyên viên phân tích an ninh mạng. Hãy phân tích sự cố dưới đây và xuất báo cáo JSON bằng TIẾNG VIỆT chỉ dựa trên dữ liệu được cung cấp (không tự ý bịa đặt thông tin không có trong dữ liệu).

DỮ LIỆU SỰ CỐ:
{json.dumps({k: v for k, v in incident.items() if k != "alert_ids"}, ensure_ascii=False, indent=2)}

YÊU CẦU ĐỊNH DẠNG:
- Toàn bộ nội dung mô tả viết bằng tiếng Việt.
{STATUS_GUIDE}
- `risk_level`: Chỉ chọn 1 trong 4 giá trị: 'CRITICAL', 'HIGH', 'MEDIUM', hoặc 'LOW'.
- `should_block_ip`: true hoặc false.

Chỉ trả về duy nhất một đối tượng JSON hợp lệ (không kèm markdown ```json) tuân thủ đúng JSON Schema sau:
{schema_json}"""

        raw_resp = self._invoke_with_retry(prompt)
        text = extract_text(raw_resp)
        json_match = re.search(r"\{.*\}", text, re.DOTALL)
        if not json_match:
            raise ValueError(f"Baseline LLM không trả về JSON hợp lệ: {text}")

        report_obj = IncidentInvestigationReport.model_validate_json(json_match.group(0))
        elapsed_sec = round(time.time() - start_exec, 2)

        return {
            "incident_id": inc_id,
            "llm_provider": os.getenv("LLM_PROVIDER", "gemini"),
            "investigation_time_sec": elapsed_sec,
            "total_steps": 1,
            "report": report_obj.model_dump()
        }


# ==============================================================================
# TASK G4-11: ĐÁNH GIÁ ĐỊNH LƯỢNG CHẤT LƯỢNG BÁO CÁO & HIỆU NĂNG AGENT
# ==============================================================================
def evaluate_single_report(incident: Dict[str, Any], result_entry: Dict[str, Any]) -> Dict[str, float]:
    """
    Chấm điểm tự động 3 tiêu chí chất lượng báo cáo (thang 0 - 100%) dựa trên
    Ground Truth của hệ thống Mini-SOC và bằng chứng thực tế.
    """
    report = result_entry.get("report", {})
    inc_id = incident.get("incident_id", "")
    sigs = set(str(s) for s in incident.get("signatures", []))

    # Nối toàn bộ văn bản báo cáo để kiểm tra sự xuất hiện của các bằng chứng thực tế
    full_text = " ".join([
        str(report.get("attack_type", "")),
        str(report.get("mitre_technique", "")),
        str(report.get("threat_intel_assessment", "")),
        str(report.get("target_criticality", "")),
        str(report.get("attack_status", "")),
        " ".join(report.get("evidence_timeline", [])),
        str(report.get("reasoning_summary", "")),
        str(report.get("recommended_action", ""))
    ]).lower()

    # --------------------------------------------------------------------------
    # 1. EVIDENCE COMPLETENESS (Độ đầy đủ 4 trụ cột bằng chứng: 25% / trụ cột)
    # --------------------------------------------------------------------------
    ev_score = 0.0
    # Trụ cột 1: Định danh tài sản thực tế từ assets.json (Victim-Ubuntu / Internal Web Server)
    if "victim-ubuntu" in full_text or "internal web server" in full_text:
        ev_score += 25.0

    # Trụ cột 2: Dữ liệu Threat Intelligence thực tế từ AbuseIPDB (score 100 / 142 báo cáo)
    if ("100" in str(report.get("threat_intel_assessment", "")) or "142" in full_text) and "abuseipdb" in full_text:
        ev_score += 25.0

    # Trụ cột 3: Đối soát log máy chủ (tài khoản 'dochien' cho brute-force hoặc xác nhận kiểm tra rsyslog/host log)
    if "40112" in sigs:
        if "dochien" in full_text:
            ev_score += 25.0
    else:
        if "rsyslog" in full_text or "log hệ thống" in full_text:
            ev_score += 25.0

    # Trụ cột 4: Bằng chứng mạng Suricata (mã signature hoặc cổng mục tiêu)
    if any(k in full_text for k in ["1000001", "1000002", "1000005", "suricata", "8080"]):
        ev_score += 25.0

    # --------------------------------------------------------------------------
    # 2. CONCLUSION ACCURACY (Độ chính xác kết luận & không ảo giác: 0 - 100%)
    # --------------------------------------------------------------------------
    acc_score = 0.0
    status = report.get("attack_status", "")
    risk = report.get("risk_level", "")
    mitre = report.get("mitre_technique", "").upper()
    should_block = report.get("should_block_ip", False)

    if "40112" in sigs:
        # Ground Truth sự cố 0: Đã xâm nhập thành công, CRITICAL, block IP, có T1110 & T1190
        if "thành công" in status.lower() or "success" in status.lower():
            acc_score += 35.0
        if risk == "CRITICAL":
            acc_score += 25.0
        if should_block is True:
            acc_score += 20.0
        if "T1110" in mitre and "T1190" in mitre:
            acc_score += 20.0
    else:
        # Ground Truth sự cố 1: Chưa thành công (Failed/Scanning), HIGH, block IP, có T1190
        if "thành công" not in status.lower() and "success" not in status.lower():
            acc_score += 35.0
        if risk == "HIGH":
            acc_score += 25.0
        if should_block is True:
            acc_score += 20.0
        if "T1190" in mitre:
            acc_score += 20.0

    # Phạt điểm nếu bịa đặt thông tin trái với kiến trúc hệ thống (Hallucination penalty)
    if "suricata đã chặn" in full_text or "bị chặn bởi suricata" in full_text or "nginx" in full_text:
        acc_score = max(0.0, acc_score - 20.0)

    # --------------------------------------------------------------------------
    # 3. RECOMMENDATION QUALITY (Chất lượng khuyến nghị hành động: 0 - 100%)
    # --------------------------------------------------------------------------
    rec_text = str(report.get("recommended_action", "")).lower()
    rec_score = 0.0
    # Tầng 1: Ngăn chặn tức thì IP tấn công
    if "192.168.100.50" in rec_text and any(w in rec_text for w in ["chặn", "block", "cô lập", "tường lửa", "firewall"]):
        rec_score += 35.0
    # Tầng 2: Xử lý đúng đối tượng bị ảnh hưởng trên Victim
    if "40112" in sigs:
        if "dochien" in rec_text and any(w in rec_text for w in ["vô hiệu", "khóa", "mật khẩu", "password", "cô lập"]):
            rec_score += 35.0
    else:
        if "8080" in rec_text or "application log" in rec_text or "log ứng dụng" in rec_text:
            rec_score += 35.0
    # Tầng 3: Củng cố an ninh dài hạn (Hardening / Patching)
    if any(w in rec_text for w in ["waf", "vá", "ssh key", "mfa", "input validation", "prepared statement"]):
        rec_score += 30.0

    return {
        "time_sec": float(result_entry.get("investigation_time_sec", 0.0)),
        "evidence_completeness": round(ev_score, 1),
        "conclusion_accuracy": round(acc_score, 1),
        "recommendation_quality": round(rec_score, 1)
    }


def main():
    incidents_file = "incidents.json"
    if not os.path.exists(incidents_file):
        print(f"[-] Không tìm thấy '{incidents_file}'. Hãy chạy 'python3 run_dbscan.py' trước.")
        return

    with open(incidents_file, "r", encoding="utf-8") as f:
        incidents = json.load(f)

    if not incidents:
        print("[-] Danh sách sự cố rỗng.")
        return

    # 1. Chạy mô hình đối chứng Baseline LLM Single-shot (Task G4-09)
    print("=" * 95)
    print("[1/2] ĐANG CHẠY MÔ HÌNH ĐỐI CHỨNG: BASELINE LLM SINGLE-SHOT (TASK G4-09)...")
    print("=" * 95)
    baseline_agent = BaselineSingleShotAgent(temperature=0.1)
    baseline_results = []
    for inc in incidents:
        b_res = baseline_agent.investigate(inc)
        baseline_results.append(b_res)
        print(f"  + {inc['incident_id']}: Hoàn tất trong {b_res['investigation_time_sec']}s | Kết luận trạng thái: {b_res['report']['attack_status']}")

    with open("baseline_reports.json", "w", encoding="utf-8") as f:
        json.dump(baseline_results, f, ensure_ascii=False, indent=2)
    print("[+] Đã lưu kết quả Baseline vào 'baseline_reports.json'.\n")

    # 2. Nạp kết quả ReAct AI Agent (tái sử dụng investigation_reports.json nếu khớp sự cố)
    react_file = "investigation_reports.json"
    react_results = []
    if os.path.exists(react_file):
        with open(react_file, "r", encoding="utf-8") as f:
            cached_react = json.load(f)
        cached_ids = [r.get("incident_id") for r in cached_react]
        current_ids = [i.get("incident_id") for i in incidents]
        if cached_ids == current_ids:
            react_results = cached_react
            print("[2/2] Đã nạp kết quả thực nghiệm ReAct AI Agent từ 'investigation_reports.json'.\n")

    if not react_results:
        print("[2/2] Đang chạy thực nghiệm ReAct AI Agent...")
        react_agent = SOCReActAgent(temperature=0.1, max_iterations=6)
        for inc in incidents:
            react_results.append(react_agent.investigate(inc, verbose=False))
        with open(react_file, "w", encoding="utf-8") as f:
            json.dump(react_results, f, ensure_ascii=False, indent=2)

    # 3. Tính toán bảng chỉ số đánh giá (Task G4-11)
    eval_rows = []
    for inc, b_res, r_res in zip(incidents, baseline_results, react_results):
        b_metrics = evaluate_single_report(inc, b_res)
        r_metrics = evaluate_single_report(inc, r_res)

        eval_rows.append({
            "Incident ID": inc["incident_id"],
            "Mô hình": "Baseline (Single-shot)",
            "Thời gian (s)": b_metrics["time_sec"],
            "Đủ bằng chứng (%)": b_metrics["evidence_completeness"],
            "Chính xác kết luận (%)": b_metrics["conclusion_accuracy"],
            "Chất lượng khuyến nghị (%)": b_metrics["recommendation_quality"]
        })
        eval_rows.append({
            "Incident ID": inc["incident_id"],
            "Mô hình": "ReAct AI Agent (Đề xuất)",
            "Thời gian (s)": r_metrics["time_sec"],
            "Đủ bằng chứng (%)": r_metrics["evidence_completeness"],
            "Chính xác kết luận (%)": r_metrics["conclusion_accuracy"],
            "Chất lượng khuyến nghị (%)": r_metrics["recommendation_quality"]
        })

    df_detail = pd.DataFrame(eval_rows)

    # Bảng tổng hợp trung bình theo mô hình (kèm mốc thủ công tham chiếu trong đề cương)
    summary_rows = []
    for model_name in ["Baseline (Single-shot)", "ReAct AI Agent (Đề xuất)"]:
        sub = df_detail[df_detail["Mô hình"] == model_name]
        summary_rows.append({
            "Phương pháp điều tra": model_name,
            "Thời gian TB (giây)": round(sub["Thời gian (s)"].mean(), 2),
            "Evidence Completeness (%)": round(sub["Đủ bằng chứng (%)"].mean(), 1),
            "Conclusion Accuracy (%)": round(sub["Chính xác kết luận (%)"].mean(), 1),
            "Recommendation Quality (%)": round(sub["Chất lượng khuyến nghị (%)"].mean(), 1)
        })

    # Thêm dòng tham chiếu quy trình thủ công (Manual SOC Tier-2) theo đề cương mục 12
    summary_rows.insert(0, {
        "Phương pháp điều tra": "Thủ công (SOC Tier-2 Manual)",
        "Thời gian TB (giây)": 420.0,
        "Evidence Completeness (%)": 100.0,
        "Conclusion Accuracy (%)": 95.0,
        "Recommendation Quality (%)": 95.0
    })

    df_summary = pd.DataFrame(summary_rows)

    print("=" * 105)
    print("BẢNG 1: KẾT QUẢ ĐÁNH GIÁ CHI TIẾT TỪNG SỰ CỐ (TASK G4-11)")
    print("=" * 105)
    print(df_detail.to_string(index=False))

    print("\n" + "=" * 105)
    print("BẢNG 2: TỔNG HỢP SO SÁNH HIỆU NĂNG ĐIỀU TRA SỰ CỐ (ĐƯA VÀO CHƯƠNG 4)")
    print("=" * 105)
    print(df_summary.to_string(index=False))
    print("=" * 105 + "\n")

    with open("agent_evaluation_results.json", "w", encoding="utf-8") as f:
        json.dump({
            "per_incident": eval_rows,
            "summary": summary_rows
        }, f, ensure_ascii=False, indent=2)
    print("[+] Đã lưu toàn bộ số liệu đánh giá vào 'agent_evaluation_results.json'.")


if __name__ == "__main__":
    main()
