import os
import re
import json
import time
from typing import Dict, Any, List
from langchain_core.messages import SystemMessage, HumanMessage, ToolMessage
from llm_factory import get_llm, extract_text
from agent_tools import AGENT_TOOLS
from schemas import IncidentInvestigationReport, STATUS_GUIDE, parse_report

# Task G4-08: Danh sách trắng (Allowlist) các công cụ chỉ đọc được phép thực thi
TOOL_ALLOWLIST = {tool.name: tool for tool in AGENT_TOOLS}

SYSTEM_PROMPT = """Bạn là Chuyên viên Phân tích An ninh Mạng tự động (SOC Tier-2 AI Analyst).
Hãy điều tra Siêu sự cố (Meta-Incident) theo quy trình ReAct (Thought -> Action -> Observation -> Conclusion).

QUY TRÌNH BẮT BUỘC:
1. Gọi `check_asset` (IP nạn nhân) để kiểm tra mức độ trọng yếu của tài sản.
2. Gọi `check_abuseipdb` (IP tấn công) để kiểm tra danh tiếng IP nguồn.
3. Gọi `query_rsyslog` (IP nạn nhân, khoảng thời gian sự cố) để đối soát toàn bộ log máy chủ (xem đăng nhập thành công hay thất bại, lưu ý kiểm tra kỹ cả `raw_syslog_samples` lẫn `wazuh_host_alerts`).
4. Gọi `query_suricata` (IP tấn công, khoảng thời gian sự cố) để đối chiếu chữ ký tấn công mạng.

NGUYÊN TẮC:
- Chỉ dùng dữ liệu thực tế từ công cụ, tuyệt đối không suy diễn hoặc bịa đặt bằng chứng.
- LƯU Ý KIẾN TRÚC HỆ THỐNG: Suricata trong hệ thống này vận hành ở chế độ IDS (chỉ giám sát, phát hiện và sinh cảnh báo; KHÔNG tự động chặn/drop gói tin). Nếu không thấy log thực thi trên host, chỉ kết luận là "chưa ghi nhận dấu hiệu xâm nhập thành công trên log hệ thống", tuyệt đối không bịa ra lý do "lưu lượng đã bị Suricata chặn".
- Khi đã gọi đủ các công cụ cần thiết, dừng gọi tool và đưa ra kết luận tổng hợp ngắn gọn, súc tích bằng tiếng Việt kèm mã MITRE ATT&CK tương ứng."""


class SOCReActAgent:
    def __init__(self, temperature: float = 0.1, max_iterations: int = 6, tools=None, system_prompt: str = None,
                 llm=None):
        """tools / system_prompt: mặc định là bộ công cụ lab (agent_tools.AGENT_TOOLS) và SYSTEM_PROMPT; chế độ
        CIC-IDS2017 truyền cic/cic_agent_tools.CIC_TOOLS + CIC_SYSTEM_PROMPT. llm: truyền sẵn (vd LLM giả khi kiểm thử)."""
        self.provider = os.getenv("LLM_PROVIDER", "gemini").lower()
        self.tools = list(tools or AGENT_TOOLS)
        self.tool_allowlist = {t.name: t for t in self.tools}
        self.system_prompt = system_prompt or SYSTEM_PROMPT
        self.llm = llm or get_llm(temperature=temperature)
        self.llm_with_tools = self.llm.bind_tools(self.tools)
        self.max_iterations = max_iterations
        self.llm_calls = 0
        self.report_repairs = 0

        # Gemini / Ollama có context window rất lớn -> giữ nguyên toàn bộ log (30.000 ký tự).
        # Groq gói miễn phí giới hạn 8.000 TPM -> giữ ngưỡng an toàn 3.500 ký tự để tránh lỗi 413.
        self.max_obs_chars = 3500 if self.provider == "groq" else 30000
        self.report_obs_chars = 1000 if self.provider == "groq" else 15000

    def _invoke_with_retry(self, runnable, payload, max_retries: int = None):
        """Tự động tạm nghỉ và thử lại nếu chạm giới hạn Tokens Per Minute (413/429) của API."""
        # rate_limit_retries: số lần thử khi gặp 429/TPM. Khi có model dự phòng nên đặt 1 (chuyển model ngay, không chờ)
        max_retries = max_retries or getattr(self, "rate_limit_retries", 3)
        for attempt in range(1, max_retries + 1):
            try:
                self.llm_calls += 1
                return runnable.invoke(payload)
            except Exception as e:
                err_msg = str(e)
                is_rate_limit = any(k in err_msg.lower() for k in ["413", "429", "rate_limit", "tokens per minute"])
                if is_rate_limit and attempt < max_retries:
                    wait_sec = 25 * attempt
                    print(f"    [!] Chạm ngưỡng TPM của API. Tạm nghỉ {wait_sec}s để hồi phục hạn ngạch (lần {attempt}/{max_retries})...")
                    time.sleep(wait_sec)
                else:
                    raise

    def _print_observation_summary(self, step: int, tool_name: str, obs_str: str):
        """Hiển thị rõ ràng bằng chứng trên terminal (hiển thị cả wazuh_host_alerts và raw_syslog_samples)."""
        try:
            data = json.loads(obs_str)
        except Exception:
            print(f"[Bước {step} - OBSERVATION] ({tool_name}): {obs_str[:400]}")
            return

        if tool_name in ["check_asset", "check_abuseipdb"]:
            compact = json.dumps(data, ensure_ascii=False)
            print(f"[Bước {step} - OBSERVATION] ({tool_name}): {compact}")

        elif tool_name == "query_rsyslog":
            w_total = data.get("total_wazuh_host_alerts", 0)
            r_total = data.get("total_raw_syslog_lines", 0)
            w_alerts = data.get("wazuh_host_alerts", [])
            r_samples = data.get("raw_syslog_samples", [])

            print(f"[Bước {step} - OBSERVATION] (query_rsyslog):")
            print(f"  -> Tổng Wazuh Host Alerts: {w_total} | Tổng Raw Syslog Lines: {r_total}")

            if w_alerts:
                print(f"  -> Mẫu Wazuh Host Alerts (hiển thị {min(3, len(w_alerts))}/{len(w_alerts)}):")
                for item in w_alerts[:3]:
                    print(f"     * [{item.get('timestamp')}] Rule {item.get('rule_id')} (Sev {item.get('severity')}): {item.get('description')} | User: {item.get('dst_user')}")

            if r_samples:
                print(f"  -> Mẫu Raw Syslog từ /var/log/remote/ (hiển thị đầu/cuối trên tổng {len(r_samples)} dòng):")
                preview_lines = r_samples if len(r_samples) <= 6 else (r_samples[:3] + ["... (các dòng ở giữa lưu đầy đủ trong investigation_reports.json) ..."] + r_samples[-3:])
                for entry in preview_lines:
                    if isinstance(entry, dict):
                        print(f"     * [{entry.get('service')}] {entry.get('raw_line')}")
                    else:
                        print(f"     {entry}")

        elif tool_name == "query_suricata":
            s_total = data.get("total_matched", 0)
            events = data.get("network_evidences", [])
            print(f"[Bước {step} - OBSERVATION] (query_suricata): Tổng {s_total} network events khớp khung giờ.")
            for ev in events[:4]:
                print(f"     * [{ev.get('timestamp')}] {ev.get('proto')} {ev.get('src_ip')}:{ev.get('src_port')} -> {ev.get('dest_ip')}:{ev.get('dest_port')} | SID {ev.get('signature_id')}: {ev.get('signature')}")
        else:
            print(f"[Bước {step} - OBSERVATION] ({tool_name}): {obs_str[:400]}")

    def _generate_structured_report(
        self, incident: Dict[str, Any], reasoning_trace: List[Dict[str, Any]], final_analysis: str
    ) -> IncidentInvestigationReport:
        """Task G4-10 & G4-12: Tổng hợp kết quả điều tra thành báo cáo chuẩn Pydantic + MITRE ATT&CK."""
        tool_evidences = [
            {
                "step": item["step"],
                "tool": item["action"]["tool"],
                "args": item["action"]["args"],
                "actual_output": (
                    json.dumps(item["observation"], ensure_ascii=False)
                    if not isinstance(item["observation"], str)
                    else item["observation"]
                )[:self.report_obs_chars]
            }
            for item in reasoning_trace
            if item.get("phase") == "ACTION_OBSERVATION"
        ]

        schema_json = json.dumps(IncidentInvestigationReport.model_json_schema(), ensure_ascii=False)
        synthesis_prompt = f"""Dựa trên dữ liệu sự cố và KẾT QUẢ THỰC TẾ TỪ CÁC CÔNG CỤ dưới đây, hãy xuất Báo cáo Điều tra Sự cố hoàn toàn bằng TIẾNG VIỆT.

1. SỰ CỐ BAN ĐẦU:
{json.dumps(incident, ensure_ascii=False)}

2. BẰNG CHỨNG THỰC TẾ TỪ CÁC CÔNG CỤ ĐIỀU TRA:
{json.dumps(tool_evidences, ensure_ascii=False)}

3. KẾT LUẬN ĐIỀU TRA CỦA AGENT:
{final_analysis}

YÊU CẦU ĐỊNH DẠNG BẮT BUỘC:
- Toàn bộ nội dung trong tất cả các trường JSON (bao gồm `threat_intel_assessment`, `target_criticality`, `evidence_timeline`, `reasoning_summary`, `recommended_action`) BẮT BUỘC phải viết bằng tiếng Việt tự nhiên, chuyên nghiệp (chỉ giữ nguyên thuật ngữ kỹ thuật chuyên ngành và mã MITRE).
- Chỉ trích dẫn đúng số liệu và bằng chứng có trong mục 1 và mục 2, không tự ý suy diễn rằng Suricata đã chặn gói tin (vì Suricata chạy ở chế độ IDS chỉ phát hiện).
- `mitre_technique`: Mã và tên kỹ thuật MITRE ATT&CK chính (ví dụ: 'T1110 - Brute Force, T1190 - Exploit Public-Facing Application').
{STATUS_GUIDE}
- `risk_level`: Chỉ chọn 1 trong 4 giá trị: 'CRITICAL', 'HIGH', 'MEDIUM', hoặc 'LOW'.
- `should_block_ip`: true nếu cần chặn IP nguồn ngay lập tức, ngược lại false.

Chỉ trả về duy nhất một đối tượng JSON hợp lệ (không kèm markdown ```json) tuân thủ đúng JSON Schema sau:
{schema_json}"""

        raw_resp = self._invoke_with_retry(self.llm, synthesis_prompt)
        text = extract_text(raw_resp)
        # LLM đôi khi bỏ sót trường bắt buộc -> gửi lại đúng lỗi kiểm tra để bổ sung (tối đa 1 lần, như Baseline)
        report, self.report_repairs = parse_report(
            text, repair=lambda p: extract_text(self._invoke_with_retry(self.llm, p)))
        return report

    def investigate(self, incident: Dict[str, Any], verbose: bool = True) -> Dict[str, Any]:
        """Thực thi vòng lặp ReAct: Thought -> Action -> Observation -> Conclusion."""
        start_exec = time.time()
        self.llm_calls = 0
        inc_id = incident.get("incident_id", "UNKNOWN")

        if verbose:
            print("\n" + "=" * 80)
            print(f"[*] BẮT ĐẦU ĐIỀU TRA TỰ ĐỘNG (ReAct AGENT - {self.provider.upper()}): {inc_id}")
            print(f"    Src IP: {incident.get('src_ip')} -> Dest IP: {incident.get('dest_ips')} | Risk ban đầu: {incident.get('risk_score')} [{incident.get('risk_label')}]")
            print("=" * 80)

        # Bỏ danh sách alert_ids (chỉ phục vụ truy vết trên Dashboard, không có giá trị suy luận cho LLM)
        incident_for_llm = {k: v for k, v in incident.items() if k != "alert_ids"}
        user_prompt = f"Hãy điều tra chi tiết sự cố an ninh mạng sau:\n{json.dumps(incident_for_llm, ensure_ascii=False)}"

        messages = [
            SystemMessage(content=self.system_prompt),
            HumanMessage(content=user_prompt)
        ]

        reasoning_trace = []
        called_signatures = set()
        final_conclusion_text = ""

        for step in range(1, self.max_iterations + 1):
            ai_msg = self._invoke_with_retry(self.llm_with_tools, messages)
            messages.append(ai_msg)

            thought_text = extract_text(ai_msg.content)
            tool_calls = getattr(ai_msg, "tool_calls", []) or []

            if not tool_calls:
                final_conclusion_text = thought_text
                if verbose:
                    print(f"\n[Bước {step} - CONCLUSION]")
                    print(f"  {final_conclusion_text}")
                reasoning_trace.append({
                    "step": step,
                    "phase": "CONCLUSION",
                    "thought": final_conclusion_text
                })
                break

            if not thought_text:
                planned_tools = ", ".join([tc["name"] for tc in tool_calls])
                thought_text = f"Cần thu thập thêm bằng chứng thực tế từ các công cụ: {planned_tools}."

            if verbose:
                print(f"\n[Bước {step} - THOUGHT]")
                print(f"  {thought_text}")

            for tc in tool_calls:
                tool_name = tc.get("name")
                tool_args = tc.get("args", {})
                tool_call_id = tc.get("id", f"call_{step}_{tool_name}")

                if verbose:
                    print(f"[Bước {step} - ACTION] Gọi tool: {tool_name}({json.dumps(tool_args, ensure_ascii=False)})")

                call_sig = f"{tool_name}:{json.dumps(tool_args, sort_keys=True)}"
                if call_sig in called_signatures:
                    obs_str = json.dumps({
                        "notice": "Công cụ này với tham số tương tự đã được gọi. Hãy dùng dữ liệu đã có để đưa ra CONCLUSION."
                    }, ensure_ascii=False)
                elif tool_name not in self.tool_allowlist:
                    obs_str = json.dumps({"error": f"Tool '{tool_name}' không nằm trong Allowlist."}, ensure_ascii=False)
                else:
                    called_signatures.add(call_sig)
                    try:
                        raw_obs = self.tool_allowlist[tool_name].invoke(tool_args)
                        obs_str = str(raw_obs)
                        if len(obs_str) > self.max_obs_chars:
                            obs_str = obs_str[:self.max_obs_chars] + "\n... [RÚT GỌN DO VƯỢT NGƯỠNG PROVIDER]"
                    except Exception as e:
                        obs_str = json.dumps({"error": f"Lỗi thực thi {tool_name}: {str(e)}"}, ensure_ascii=False)

                if verbose:
                    self._print_observation_summary(step, tool_name, obs_str)

                messages.append(ToolMessage(content=obs_str, tool_call_id=tool_call_id))

                # Chuyển chuỗi JSON của tool thành object thực sự để file investigation_reports.json đẹp và dễ đọc
                try:
                    obs_parsed = json.loads(obs_str)
                except Exception:
                    obs_parsed = obs_str

                reasoning_trace.append({
                    "step": step,
                    "phase": "ACTION_OBSERVATION",
                    "thought": thought_text,
                    "action": {
                        "tool": tool_name,
                        "args": tool_args
                    },
                    "observation": obs_parsed
                })
        else:
            final_conclusion_text = "Đã đạt giới hạn vòng lặp tối đa. Tổng hợp kết luận dựa trên các bằng chứng đã thu thập."
            if verbose:
                print(f"\n[!] {final_conclusion_text}")

        if verbose:
            print("\n[*] Đang tổng hợp Báo cáo Điều tra Sự cố (Incident Summary)...")

        report_obj = self._generate_structured_report(incident_for_llm, reasoning_trace, final_conclusion_text)
        elapsed_sec = round(time.time() - start_exec, 2)

        if verbose:
            print(f"[+] Hoàn tất điều tra sự cố {inc_id} trong {elapsed_sec} giây!")
            print("-" * 80)
            print(json.dumps(report_obj.model_dump(), ensure_ascii=False, indent=2))
            print("=" * 80)

        return {
            "incident_id": inc_id,
            "llm_provider": self.provider,
            "investigated_at": time.strftime('%Y-%m-%d %H:%M:%S'),
            "investigation_time_sec": elapsed_sec,
            "total_steps": len(reasoning_trace),
            "llm_calls": self.llm_calls,
            "report_repairs": self.report_repairs,
            # Ảnh chụp sự cố tại thời điểm điều tra -> Dashboard dùng để phát hiện báo cáo lỗi thời
            "incident_snapshot": {
                "start_time": incident.get("start_time"),
                "end_time": incident.get("end_time"),
                "alert_count": incident.get("alert_count"),
                "risk_score": incident.get("risk_score")
            },
            "reasoning_trace": reasoning_trace,
            "report": report_obj.model_dump()
        }


if __name__ == "__main__":
    incidents_file = "incidents.json"
    if not os.path.exists(incidents_file):
        print(f"[-] Không tìm thấy '{incidents_file}'. Hãy chạy 'python3 run_dbscan.py' trước.")
        exit(1)

    with open(incidents_file, "r", encoding="utf-8") as f:
        incidents = json.load(f)

    if not incidents:
        print("[-] Danh sách sự cố rỗng.")
        exit(1)

    agent = SOCReActAgent(temperature=0.1, max_iterations=6)

    results = []
    for idx, inc in enumerate(incidents):
        if idx > 0 and agent.provider == "groq":
            time.sleep(8)
        res = agent.investigate(inc, verbose=True)
        results.append(res)

    output_path = "investigation_reports.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print(f"\n[+] Đã lưu toàn bộ {len(results)} báo cáo điều tra và chuỗi suy luận vào '{output_path}'.")
