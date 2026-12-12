# Mini-SOC tích hợp AI Agent

Hệ thống SOC thu nhỏ hỗ trợ **phân loại cảnh báo** và **tự động hóa xử lý sự cố an ninh mạng**. Hệ thống gom các cảnh báo rời rạc của Suricata và Wazuh thành sự cố, chấm điểm rủi ro, giao cho AI Agent (mô hình ReAct) tự thu thập thêm nhật ký để điều tra, sinh báo cáo có cấu trúc và đề xuất chặn IP để chuyên viên phê duyệt trên Dashboard.

Đồ án tốt nghiệp ngành An toàn thông tin, Học viện Công nghệ Bưu chính Viễn thông (PTIT):

> **Xây dựng hệ thống SOC tích hợp AI Agent hỗ trợ phân loại cảnh báo và tự động hóa xử lý sự cố an ninh mạng**

- Sinh viên thực hiện: Đỗ Văn Chiến (B22DCAT042), Trần Mạnh Dương (B22DCAT069)
- Giảng viên hướng dẫn: TS. Nguyễn Ngọc Điệp

## Kiến trúc

Hệ thống chạy trên 4 máy ảo:

| Máy | Địa chỉ | Thành phần |
|---|---|---|
| Kali (`kali`) | 192.168.100.50 | Công cụ tấn công dùng cho thử nghiệm |
| Gateway & IDS (`gateway`) | 192.168.100.1 / 10.0.0.1 | Định tuyến, Suricata, Wazuh Agent, script chặn IP |
| Victim (`victim`) | 10.0.0.10 | Wazuh Agent, Rsyslog, ứng dụng web có lỗ hổng chủ đích, vsftpd |
| SOC Core (`soc-core`) | 10.0.0.100, quản trị 172.16.10.100 | Wazuh Manager/Indexer, Rsyslog server, Pipeline, AI Agent, Dashboard |

Luồng xử lý:

```
Suricata / Wazuh / Rsyslog ──► Wazuh Indexer
                                    │
                pipeline_service.py │  chuẩn hóa ─► gom nhóm DBSCAN 1 chiều theo IP nguồn
                                    │  ─► chống bỏ sót ─► chấm điểm rủi ro ─► sự cố
                                    ▼
                               soc.db (SQLite)
                                    │
                   agent_service.py │  hàng đợi theo điểm rủi ro ─► AI Agent ReAct
                                    │  (4 công cụ chỉ đọc) ─► báo cáo điều tra có cấu trúc
                                    ▼
                    Dashboard ─► chuyên viên phê duyệt ─► chặn IP trên Gateway (SSH, iptables)
```

## Thành phần chính

- **Gom nhóm cảnh báo** (`pipeline_service.py`): gom theo IP nguồn, DBSCAN một chiều trên trục thời gian (`eps` = 60 s), cơ chế chống bỏ sót cảnh báo nguy hiểm đứng lẻ, chạy liên tục theo checkpoint và đóng sự cố theo mốc thời gian.
- **Chấm điểm rủi ro** (`risk_scorer.py`, `evidence.py`): công thức cơ sở (v1) là tổ hợp có trọng số của mức nghiêm trọng, độ quan trọng tài sản, uy tín IP và tần suất; công thức đề xuất (v2) bổ sung giai đoạn bằng chứng và luật tương quan (ví dụ: đăng nhập sai nhiều lần rồi thành công).
- **AI Agent** (`react_agent.py`, `agent_tools.py`, `schemas.py`, `agent_service.py`): vòng lặp ReAct với 4 công cụ chỉ đọc (tài sản, uy tín IP, nhật ký máy chủ, cảnh báo Suricata), báo cáo kiểm tra theo schema Pydantic, chuỗi mô hình dự phòng (Gemini, Groq) có giới hạn thời gian và thời gian chờ lũy tiến.
- **Dashboard** (`dashboard/`): Tổng quan, Quản lý sự cố, Điều tra tự động, Phê duyệt; chặn và gỡ chặn IP có người phê duyệt, xem nhật ký chặn.
- **Phản ứng tự động** (`dashboard/setup/`): Wazuh Active Response trên Victim và Gateway, tự gỡ chặn sau thời gian cấu hình.
- **Ứng dụng web có lỗ hổng chủ đích** (`victim_demo_web/`): SQL Injection, brute-force, XSS, tải lên web shell, command injection, path traversal, ghi nhật ký để SOC quan sát được tầng ứng dụng.
- **Thực nghiệm** (`cic/`, `agent_eval.py`): công cụ chạy lại trên CIC-IDS2017 (Suricata offline, gán nhãn, đánh giá gom nhóm, hiệu năng, xếp hạng rủi ro) và đánh giá AI Agent so với phương án hỏi một lượt.

## Cấu trúc thư mục

```
.
├── pipeline_service.py      # Dịch vụ thu thập, gom nhóm, chấm điểm (systemd: minisoc-pipeline)
├── agent_service.py         # Dịch vụ điều tra AI (systemd: minisoc-agent)
├── soc_store.py             # Kho SQLite dùng chung (soc.db, chế độ WAL)
├── react_agent.py           # AI Agent ReAct
├── agent_tools.py           # Công cụ chỉ đọc của Agent
├── schemas.py               # Schema báo cáo điều tra
├── risk_scorer.py           # Chấm điểm rủi ro v1 và v2
├── evidence.py              # Phân loại giai đoạn bằng chứng, luật tương quan
├── llm_factory.py           # Khởi tạo mô hình ngôn ngữ theo cấu hình
├── threat_intel.py          # Tra cứu AbuseIPDB (có bộ đệm)
├── wazuh_indexer_client.py  # Đọc cảnh báo từ Wazuh Indexer
├── agent_eval.py            # Đánh giá AI Agent theo ground truth (xem AGENT_EVAL.md)
├── kiem_tra_llm.py          # Kiểm tra chuỗi mô hình ngôn ngữ
├── export_json.py           # Xuất soc.db ra JSON
├── assets.json              # Danh mục tài sản và độ quan trọng
├── run_live_grouping.py, run_dbscan.py, evaluate_*.py, ablation_study.py
│                            # Script chạy theo lô của giai đoạn đầu, giữ để tham chiếu
├── cic/                     # Thực nghiệm CIC-IDS2017 (xem cic/README.md)
├── dashboard/               # Dashboard, script Gateway, luật Wazuh, tệp systemd (xem dashboard/README.md)
├── victim_demo_web/         # Ứng dụng web có lỗ hổng chủ đích chạy trên Victim
└── tests/                   # Kiểm thử
```

## Cài đặt

Mã nguồn được đặt tại `/opt/mini-soc/alert_grouping_stage2` trên SOC Core (Ubuntu, Python 3.10).

1. Tạo môi trường ảo và cài thư viện:
   ```bash
   cd /opt/mini-soc/alert_grouping_stage2 && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
   ```
2. Tạo tệp cấu hình từ mẫu rồi điền địa chỉ, tài khoản Wazuh Indexer, nhà cung cấp và tên mô hình ngôn ngữ, khóa API, tài khoản Dashboard:
   ```bash
   cp .env.example .env && chmod 600 .env
   ```
3. Cài ba dịch vụ trong `dashboard/setup/systemd/` vào `/etc/systemd/system/` (sửa `User=` cho phù hợp), sau đó:
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now minisoc-pipeline minisoc-agent minisoc-dashboard
   ```
4. Trên Gateway: cài `soc-gate`, `soc-block`, `soc-suricata-drop.py` trong `dashboard/setup/gateway/`, tạo tài khoản `socblock` và thêm khóa SSH của SOC Core có ràng buộc forced command (chi tiết trong `dashboard/README.md`, mục 4).
5. Trên SOC Core: thêm luật trong `dashboard/setup/wazuh/` và cấu hình Active Response, rồi khởi động lại Wazuh Manager.
6. Mở Dashboard tại `http://172.16.10.100:8501` từ máy thuộc mạng quản trị.

Chạy thử Dashboard với dữ liệu mô phỏng, không cần hạ tầng:

```bash
cd dashboard && pip install -r requirements.txt && MINISOC_MODE=mock streamlit run app.py
```

## Kiểm thử

```bash
python tests/test_risk_v2.py
```
```bash
python tests/test_dbscan_1d.py
```

Kiểm thử chuỗi công cụ CIC và đánh giá Agent dùng dữ liệu giả lập do `tests/make_fake_cic.py` sinh ra; cách chạy ghi ở đầu từng tệp trong `tests/`. Kiểm thử đánh giá Agent dùng mô hình ngôn ngữ giả, không gọi API.

## Thực nghiệm

- CIC-IDS2017 (ngày thứ Năm): hướng dẫn từng bước trong [`cic/README.md`](cic/README.md). Dữ liệu pcap và CSV nhãn tải từ trang chính thức của bộ dữ liệu, không kèm trong kho.
- Đánh giá AI Agent trên CIC-IDS2017 và 5 kịch bản phòng thí nghiệm: [`AGENT_EVAL.md`](AGENT_EVAL.md).

## Kết quả chính

- Xử lý 100.000 cảnh báo trong dưới 7 giây, giảm hơn 98% số đối tượng cần xử lý trên CIC-IDS2017.
- Công thức chấm điểm đề xuất tăng AP từ 70,4 lên 78,2 và giảm báo động giả ở mức HIGH từ 19 xuống 1 so với công thức cơ sở.
- Khi có nhật ký máy chủ, AI Agent xác định đúng trạng thái tấn công ở 100% số lượt chạy, so với 80% của phương án hỏi một lượt, và nhanh hơn điều tra thủ công khoảng 28 lần.
- Trên CIC-IDS2017 (chỉ có cảnh báo mạng, không có nhật ký máy chủ), AI Agent và phương án hỏi một lượt cho kết quả tương đương.

## Hạn chế

- Gom nhóm mới dựa trên IP nguồn và thời gian.
- Đánh giá AI Agent trong phòng thí nghiệm có cỡ mẫu nhỏ; tài sản và uy tín IP trong phòng thí nghiệm chưa phản ánh môi trường thật.
- AI Agent phụ thuộc dịch vụ mô hình ngôn ngữ bên ngoài; nhánh chạy mô hình cục bộ qua Ollama có trong mã nhưng chưa được cài đặt và kiểm thử.

## Lưu ý an toàn

- `victim_demo_web/` **có lỗ hổng chủ đích**, chỉ chạy trong mạng thí nghiệm cô lập, không đưa ra Internet.
- Các tài khoản, mật khẩu xuất hiện trong mã (ứng dụng web thử nghiệm, tài khoản `analyst` của chế độ dữ liệu mô phỏng) chỉ dùng cho phòng thí nghiệm.
- Địa chỉ IP trong mã và dữ liệu mẫu là địa chỉ nội bộ của phòng thí nghiệm.
- Khóa API, mật khẩu Wazuh và tài khoản Dashboard chỉ nằm trong `.env`, không được đưa lên kho.
