from pydantic import BaseModel, Field
from typing import List, Optional

class IncidentInvestigationReport(BaseModel):
    """Schema đầu ra chuẩn cho báo cáo điều tra sự cố của AI Agent (Task G4-02, G4-10)"""
    incident_id: str = Field(description="Mã định danh sự cố, ví dụ: INC-20261108-000805-192_168_100_50")
    attacker_ip: str = Field(description="Địa chỉ IP nguồn của kẻ tấn công")
    target_ip: str = Field(description="Địa chỉ IP tài sản mục tiêu bị tấn công")
    attack_type: str = Field(description="Loại tấn công chính (Brute-force, SQL Injection, Port Scan...)")
    mitre_technique: str = Field(description="Mã kỹ thuật MITRE ATT&CK tương ứng (ví dụ: T1110, T1190, T1046)")
    
    # Kết quả điều tra thực tế
    threat_intel_assessment: str = Field(description="Đánh giá danh tiếng IP từ Threat Intel (AbuseIPDB)")
    target_criticality: str = Field(description="Mức độ quan trọng và vai trò của tài sản mục tiêu")
    attack_status: str = Field(description="Trạng thái tấn công, 1 trong 5 giá trị: Thành công (Success), Thất bại (Failed), Đang thăm dò (Scanning), Chưa xác định (Inconclusive) - dùng khi thiếu log để biết kết quả, Không phải tấn công (Benign/False Positive) - cảnh báo nhầm trên lưu lượng bình thường")
    evidence_timeline: List[str] = Field(description="Chuỗi bằng chứng theo mốc thời gian trích xuất từ log")
    
    # Kết luận & Khuyến nghị phản ứng
    risk_level: str = Field(description="Mức độ rủi ro cuối cùng sau điều tra: CRITICAL, HIGH, MEDIUM, hoặc LOW")
    reasoning_summary: str = Field(description="Tóm tắt lập luận của AI Agent về bản chất sự cố")
    recommended_action: str = Field(description="Khuyến nghị xử lý (Ví dụ: Chặn IP trên Gateway VM2, đổi mật khẩu, vá lỗi)")
    should_block_ip: bool = Field(description="Quyết định True/False có cần kích hoạt chặn IP ngay hay không")


# Hướng dẫn chọn attack_status dùng CHUNG cho ReAct Agent và Baseline single-shot (đánh giá công bằng)
STATUS_GUIDE = (
    "- `attack_status`: Chỉ chọn 1 trong 5 giá trị, căn cứ vào bằng chứng thực tế: "
    "'Thành công (Success)' khi có bằng chứng tấn công đạt mục đích (đăng nhập thành công sau dò mật khẩu, vượt qua "
    "xác thực bằng SQL Injection, lệnh được thực thi, file độc được lưu trên máy chủ, đọc được file nhạy cảm, máy nạn nhân "
    "mở phiên điều khiển ngược ra ngoài...); 'Thất bại (Failed)' khi có bằng chứng tấn công bị từ chối (đăng nhập sai, "
    "mã lỗi 401/403/404/500, không có phiên đăng nhập...); 'Đang thăm dò (Scanning)' khi chỉ có hành vi dò quét / trinh "
    "sát, chưa nhắm khai thác một dịch vụ cụ thể; 'Chưa xác định (Inconclusive)' khi có dấu hiệu khai thác nhưng KHÔNG có "
    "log cho biết kết quả - không được đoán Thành công hay Thất bại khi thiếu bằng chứng, và nêu rõ cần thu thập thêm log "
    "gì; 'Không phải tấn công (Benign/False Positive)' khi bằng chứng cho thấy đây là lưu lượng/hoạt động bình thường bị "
    "cảnh báo nhầm (ví dụ chỉ có cảnh báo bất thường giao thức hoặc cảnh báo thông tin, không có dấu hiệu khai thác) - khi "
    "đó risk_level là LOW hoặc MEDIUM và should_block_ip là false."
)


def parse_report(text, repair=None, max_repairs=1):
    """Trích JSON báo cáo từ phản hồi LLM và kiểm tra theo schema.
    Nếu thiếu/sai trường và có hàm `repair(prompt) -> text`: gửi lại LLM đúng lỗi kiểm tra + JSON cũ để bổ sung
    (tối đa max_repairs lần). Dùng CHUNG cho ReAct và Baseline (so sánh công bằng). Trả về (report, số lần sửa)."""
    import json as _json
    import re as _re
    from pydantic import ValidationError
    repairs = 0
    while True:
        m = _re.search(r"\{.*\}", text or "", _re.DOTALL)
        err = None
        if m:
            try:
                return IncidentInvestigationReport.model_validate_json(m.group(0)), repairs
            except ValidationError as e:
                err = e
        if repair is None or repairs >= max_repairs:
            if err is not None:
                raise err
            raise ValueError(f"Phản hồi LLM không chứa JSON: {(text or '')[:300]}")
        repairs += 1
        problems = ("; ".join(f"{'.'.join(map(str, x['loc'])) or '(gốc)'}: {x['msg']}" for x in err.errors())
                    if err is not None else "không tìm thấy đối tượng JSON")
        text = repair(
            "Báo cáo JSON bạn vừa trả về KHÔNG hợp lệ theo schema. Lỗi: " + problems + "\n"
            "Hãy trả về lại TOÀN BỘ báo cáo dưới dạng MỘT đối tượng JSON hợp lệ, đủ tất cả các trường bắt buộc "
            "(giữ nguyên nội dung kết luận đã có, chỉ bổ sung/sửa trường bị lỗi, viết bằng tiếng Việt), không kèm markdown.\n"
            "JSON Schema: " + _json.dumps(IncidentInvestigationReport.model_json_schema(), ensure_ascii=False) + "\n"
            "Phản hồi trước đó:\n" + (m.group(0) if m else (text or ""))[:6000])
