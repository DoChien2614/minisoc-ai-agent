"""
cic_agent_tools.py - Bộ công cụ CHỈ ĐỌC của AI Agent ở CHẾ ĐỘ CIC-IDS2017 (đánh giá Agent trên dữ liệu chuẩn).

Cùng giao diện với agent_tools.py (lab) để SOCReActAgent dùng lại nguyên vòng lặp ReAct:
  check_asset(ip)                 : danh mục tài sản mạng CIC (cic/assets_cic.json)
  check_abuseipdb(ip)             : chế độ OFFLINE - KHÔNG tra AbuseIPDB thật (kết quả phải lặp lại được, và IP của bộ
                                    dữ liệu năm 2017 không còn ý nghĩa danh tiếng); chỉ cho biết IP nội bộ/bên ngoài
  query_suricata(ip, ...)         : alert IDS quanh sự cố, tổng hợp theo chữ ký / máy đối tác / cổng / URL HTTP
  query_flows(ip, ...)            : bản ghi LUỒNG mạng (thay cho query_rsyslog vì bộ dữ liệu không có log máy chủ)
Kho dữ liệu: cic/cic_store.py (SQLite, KHÔNG chứa nhãn). Đường dẫn: biến môi trường MINISOC_CIC_STORE.
"""
import ipaddress
import json
import os
from pathlib import Path
from typing import Optional

from langchain_core.tools import tool

import cic_store

STORE = os.getenv("MINISOC_CIC_STORE", "/opt/mini-soc/cic/data/cic_store.db")
ASSETS = Path(os.getenv("MINISOC_CIC_ASSETS", str(Path(__file__).resolve().parent / "assets_cic.json")))
HOME_NET = ipaddress.ip_network("192.168.10.0/24")
_conn = None


def _db():
    global _conn
    if _conn is None:
        if not Path(STORE).exists():
            raise FileNotFoundError(f"Chưa có kho dữ liệu CIC {STORE} (chạy cic/cic_store.py build)")
        _conn = cic_store.connect(STORE)
    return _conn


def _dump(obj):
    return json.dumps(obj, ensure_ascii=False)


@tool
def check_asset(ip: str) -> str:
    """
    Tra cứu thông tin tài sản trong mạng theo địa chỉ IP (danh mục tài sản của mạng đang giám sát).
    Đầu vào:
      - ip: Địa chỉ IP của máy cần kiểm tra.
    Đầu ra: Chuỗi JSON chứa hostname, role, criticality_level, criticality_score và máy có thuộc mạng nội bộ không.
    """
    assets = json.loads(ASSETS.read_text(encoding="utf-8"))
    known = ip in assets and not ip.startswith("_")
    a = assets.get(ip) if known else assets.get("default", {})
    try:
        internal = ipaddress.ip_address(ip) in HOME_NET
    except ValueError:
        return _dump({"error": "IP không hợp lệ", "ip": ip})
    return _dump({"ip": ip, "in_inventory": known, "internal_network": internal,
                  "hostname": a.get("hostname", "Unknown"), "role": a.get("role", "Standard Endpoint"),
                  "criticality_level": a.get("criticality_level", "Low"),
                  "criticality_score": float(a.get("criticality_score", 5.0))})


@tool
def check_abuseipdb(ip: str) -> str:
    """
    Tra cứu danh tiếng IP (Threat Intelligence). Ở chế độ đánh giá offline: không có dữ liệu danh tiếng thời gian thực.
    Đầu vào:
      - ip: Địa chỉ IP cần kiểm tra.
    Đầu ra: Chuỗi JSON cho biết IP là nội bộ hay bên ngoài và trạng thái dữ liệu Threat Intel.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return _dump({"error": "IP không hợp lệ", "ip": ip})
    return _dump({"ip": ip, "internal_network": addr in HOME_NET, "is_private": addr.is_private,
                  "abuse_confidence_score": None, "total_reports": None,
                  "note": "Chế độ đánh giá offline: không tra cứu Threat Intel thời gian thực (để kết quả lặp lại được). "
                          "Hãy đánh giá dựa trên hành vi quan sát được trong alert IDS và bản ghi luồng mạng."})


@tool
def query_suricata(ip: str, start_time: Optional[str] = None, end_time: Optional[str] = None,
                   margin_minutes: int = 2, peer_ip: Optional[str] = None) -> str:
    """
    Truy vấn alert IDS (Suricata) liên quan tới một IP quanh thời điểm sự cố: tổng hợp theo chữ ký, máy đối tác,
    cổng đích, các yêu cầu HTTP (URL, mã trạng thái) và một số sự kiện mẫu.
    Đầu vào:
      - ip: IP cần kiểm tra (IP nguồn hoặc đích).
      - start_time, end_time: khung thời gian sự cố (YYYY-MM-DD HH:MM:SS, giờ Việt Nam như trong sự cố).
      - margin_minutes: mở rộng khung thời gian trước/sau (mặc định 2, tối đa 10 phút).
      - peer_ip: (tùy chọn) chỉ lấy alert giữa ip và peer_ip.
    Đầu ra: Chuỗi JSON tổng hợp alert.
    """
    try:
        return _dump(cic_store.query_alerts(_db(), ip, start_time, end_time, margin_minutes, peer_ip))
    except Exception as e:
        return _dump({"error": f"Lỗi khi truy vấn alert IDS: {e}"})


@tool
def query_flows(ip: str, start_time: Optional[str] = None, end_time: Optional[str] = None,
                margin_minutes: int = 2, peer_ip: Optional[str] = None) -> str:
    """
    Truy vấn bản ghi LUỒNG mạng (flow) của một IP quanh thời điểm sự cố để đánh giá HÀNH VI kết nối: số máy/cổng đã
    kết nối, tỷ lệ luồng không được phản hồi, luồng bị RST, luồng rất ngắn, dung lượng gửi/nhận, các phiên dài nhất.
    (Mạng này không có log máy chủ - đây là nguồn bằng chứng bổ sung chính ngoài alert IDS.)
    Đầu vào:
      - ip: IP cần kiểm tra.
      - start_time, end_time: khung thời gian sự cố (YYYY-MM-DD HH:MM:SS, giờ Việt Nam).
      - margin_minutes: mở rộng khung thời gian (mặc định 2, tối đa 10 phút).
      - peer_ip: (tùy chọn) chỉ lấy luồng giữa ip và peer_ip.
    Đầu ra: Chuỗi JSON tổng hợp luồng mạng.
    """
    try:
        return _dump(cic_store.query_flows(_db(), ip, start_time, end_time, margin_minutes, peer_ip))
    except Exception as e:
        return _dump({"error": f"Lỗi khi truy vấn luồng mạng: {e}"})


CIC_TOOLS = [check_asset, check_abuseipdb, query_suricata, query_flows]

CIC_CONTEXT = """BỐI CẢNH: mạng doanh nghiệp, mạng nội bộ 192.168.10.0/24. Nguồn bằng chứng là alert IDS (Suricata) và bản ghi
luồng mạng (flow). KHÔNG có log máy chủ. Nhiều sự cố được gom tự động có thể chỉ là cảnh báo nhầm trên lưu lượng bình thường.
- Cảnh báo dạng bất thường giao thức (SURICATA STREAM/ICMP/HTTP/SMB...) hoặc cảnh báo thông tin/chính sách (ET INFO,
  ET POLICY, ET DNS...) KHÔNG tự nó chứng minh có tấn công. Nếu không có dấu hiệu khai thác/trinh sát/điều khiển,
  VÀ hành vi trong bản ghi luồng cũng bình thường, hãy kết luận là cảnh báo nhầm.
- Luôn đối chiếu HÀNH VI trong bản ghi luồng trước khi kết luận cảnh báo nhầm:
  + rất nhiều kết nối lặp lại từ một nguồn tới CÙNG một máy/dịch vụ (đặc biệt web, đăng nhập) trong thời gian ngắn, kích
    thước gần giống nhau -> dấu hiệu tấn công tự động (dò mật khẩu, khai thác web hàng loạt);
  + kết nối tới nhiều cổng/nhiều máy, tỷ lệ không phản hồi hoặc RST cao -> dò quét;
  + máy nội bộ mở phiên kéo dài hoặc kết nối ra ngoài tới cổng bất thường -> nghi điều khiển từ xa.
  Lưu lượng duyệt web/DNS thông thường của máy nội bộ tới nhiều máy chủ Internet khác nhau thì không phải các dấu hiệu trên.
- Suricata chạy ở chế độ IDS (chỉ phát hiện, không chặn)."""

CIC_SYSTEM_PROMPT = """Bạn là Chuyên viên Phân tích An ninh Mạng tự động (SOC Tier-2 AI Analyst).
Hãy điều tra Siêu sự cố (Meta-Incident) theo quy trình ReAct (Thought -> Action -> Observation -> Conclusion).

""" + CIC_CONTEXT + """

QUY TRÌNH:
1. Gọi `check_asset` cho máy nội bộ liên quan (máy bị nhắm tới; nếu IP nguồn thuộc mạng nội bộ thì kiểm tra cả IP nguồn).
2. Gọi `check_abuseipdb` cho IP bên ngoài liên quan (nếu có).
3. Gọi `query_suricata` (IP nguồn của sự cố, khung giờ sự cố) để xem toàn bộ chữ ký, máy đối tác, URL HTTP.
4. Gọi `query_flows` (IP nguồn, có thể lọc theo IP đối tác đáng ngờ) để đánh giá hành vi kết nối.

NGUYÊN TẮC: chỉ dùng dữ liệu thực tế từ công cụ, tuyệt đối không suy diễn hoặc bịa đặt bằng chứng. Khi đã đủ bằng chứng,
dừng gọi tool và đưa ra kết luận ngắn gọn bằng tiếng Việt kèm mã MITRE ATT&CK (nếu là tấn công)."""
