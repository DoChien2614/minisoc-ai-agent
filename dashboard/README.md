# Mini-SOC Dashboard (Streamlit)

Phiên bản ghi trong tệp `VERSION`.

```
dashboard/
├── app.py                 # Streamlit: đọc dữ liệu, đăng nhập, ghi quyết định (nghiệp vụ phía server)
├── frontend/index.html    # Giao diện trình duyệt (Streamlit Custom Component)
├── data_loader.py         # Đọc file pipeline, tự chọn dữ liệu thực / mô phỏng, đọc tài khoản .env
├── response.py            # Chặn / gỡ chặn IP trên Gateway qua SSH (paramiko), tự về dry-run khi chưa có khóa
├── requirements.txt       # streamlit, paramiko
├── setup/                 # Script Gateway, luật Wazuh, tệp dịch vụ systemd
├── .streamlit/config.toml # Cấu hình Streamlit
└── mock_data/             # Dữ liệu mô phỏng = nguyên văn lần chạy pipeline 22/11/2026
```

Giao diện (4 trang: Tổng quan, Quản lý sự cố, Điều tra tự động, Phê duyệt) chạy trong trình duyệt.
Python chỉ gửi xuống trình duyệt dữ liệu đã đọc từ file và nhận lại các hành động
(đăng nhập/đăng xuất/làm mới/phê duyệt). Mật khẩu trong `.env` không bao giờ bị gửi xuống trình duyệt.

## 1. Chạy trên máy chính (dữ liệu mô phỏng)
```bash
cd dashboard
pip install -r requirements.txt
streamlit run app.py
```
Mở `http://localhost:8501`, đăng nhập `analyst` / `MiniSOC@2026` (tài khoản này chỉ dùng cho chế độ mô phỏng).

## 2. Chuyển lên SOC Core (dữ liệu thực)
**Bước 1.** Chép **cả thư mục** `dashboard/` (gồm `.streamlit/` và `mock_data/`) vào:
```
/opt/mini-soc/alert_grouping_stage2/dashboard/
```

**Bước 2.** Thêm tài khoản Dashboard vào file `.env` có sẵn của dự án. Mật khẩu tối thiểu 10 ký tự:
```
DASHBOARD_USER=soc_admin
DASHBOARD_PASSWORD=<mật_khẩu_mạnh>
```
`data_loader.py` chỉ đọc đúng 2 khóa này trong `.env`, không nạp API key hay mật khẩu Wazuh.

**Bước 3.** Cài thư viện vào `.venv` của dự án:
```bash
cd /opt/mini-soc/alert_grouping_stage2 && source .venv/bin/activate && pip install -r dashboard/requirements.txt
```

**Bước 4.** Chạy Dashboard, chỉ lắng nghe trên card quản trị. Lệnh phải chạy **từ trong thư mục `dashboard/`** để nhận theme:
```bash
cd /opt/mini-soc/alert_grouping_stage2/dashboard && streamlit run app.py --server.address 172.16.10.100 --server.port 8501
```

**Bước 5.** Trên máy thật, mở `http://172.16.10.100:8501`. Chip góc phải hiện **"Dữ liệu thực · SOC Core"** là đúng chế độ.

### Cách tự nhận chế độ (không cần sửa code)
`data_loader.py` kiểm tra thư mục cha của `dashboard/`:
- có `incidents.json` → **dữ liệu thực** (đọc file pipeline, tài khoản lấy từ `.env`);
- không có → **dữ liệu mô phỏng** trong `mock_data/`.

Có thể ép chế độ bằng biến môi trường, ví dụ demo dữ liệu mẫu ngay trên máy ảo:
```bash
MINISOC_MODE=mock streamlit run app.py ...
```
`MINISOC_DATA_DIR=/đường/dẫn` dùng khi dữ liệu nằm ở thư mục khác.

## 3. Luồng dữ liệu
Dashboard **chỉ đọc file**, không tự chạy DBSCAN hay gọi LLM. Khi chạy lại pipeline, Dashboard tự nhận file mới (cache theo thời gian sửa file); bấm **↻ Làm mới** để tải ngay.
```bash
python3 run_live_grouping.py 120   # -> normalized_alerts.jsonl, pipeline_stats.json
python3 run_dbscan.py              # -> incidents.json
python3 react_agent.py             # -> investigation_reports.json
```

| File | Dùng ở trang |
|---|---|
| `pipeline_stats.json` | Tổng quan: alert thô, luồng xử lý |
| `normalized_alerts.jsonl` | Biểu đồ, Top IP, bảng cảnh báo trong sự cố (theo `alert_ids`) |
| `incidents.json` | Quản lý sự cố, thành phần Risk Score (`risk_breakdown`) |
| `investigation_reports.json` | Điều tra tự động (báo cáo + chuỗi ReAct), đề xuất chặn (`should_block_ip`), cảnh báo báo cáo lỗi thời (`incident_snapshot`) |
| `response_decisions.json` | Dashboard tự ghi: nhật ký phê duyệt hoặc từ chối (ai, lúc nào, ghi chú, lệnh) |

Thiếu file nào thì Dashboard vẫn chạy và hiện cảnh báo ở đầu trang.

## 4. Phản ứng: chặn IP (G5-04) và Active Response (G5-05)
- **G5-04 (Human-in-the-loop):** bấm "Phê duyệt chặn" → `response.py` SSH (paramiko) tới `socblock@10.0.0.1`
  → forced command `soc-gate` → `sudo soc-block block <IP>` → `iptables -A SOC_BLOCK -s <IP> -j DROP`.
  IP lấy từ báo cáo AI; dải nội bộ/quản trị/Gateway luôn bị từ chối. Chưa có khóa `~/.ssh/minisoc_gateway` thì tự về dry-run.
  Thử bằng dòng lệnh: `python3 response.py list | status | block <IP> | unblock <IP> | unblock-auto <IP>`.
- **Trạng thái chặn (2026.11.30):** mỗi lần làm mới, Dashboard đọc `soc-block status` trên Gateway (đệm 10 giây) và cảnh báo
  Wazuh rule 651/652 (firewall-drop trên Victim). Trang *Phê duyệt* có bảng **IP đang bị chặn** (chuyên viên chặn = chain
  `SOC_BLOCK`, chặn tự động = chain `SOC_AUTO` / firewall-drop) với nút **Gỡ chặn** (bắt buộc nhập lý do) và
  **Nhật ký chặn / gỡ chặn** (bảng `block_actions` trong `soc.db`, hoặc `response_actions.json` khi chạy bằng file).
  Chặn tự động trên Victim chỉ hiển thị, tự hết hạn sau `MINISOC_AR_TIMEOUT_SEC` (mặc định 600 giây).
- **G5-05 (tự động):** Wazuh Active Response, `firewall-drop` trên Victim (rule 5712/5763) và `soc-suricata-drop.py`
  trên Gateway (rule 100200 = Suricata Nmap), tự gỡ sau 600 giây.
- File cài đặt nằm trong `setup/`: `gateway/soc-block`, `gateway/soc-gate`, `gateway/soc-suricata-drop.py`,
  `wazuh/local_rules_minisoc.xml`, `wazuh/ossec_active_response.xml`.
- Chế độ mô phỏng (`mock_data`) luôn dry-run, không bao giờ chặn thật.

## 5. Chạy tự động bằng dịch vụ nền (G5-06)
Ba file trong thư mục dự án (cùng cấp với `dashboard/`): `soc_store.py` (kho SQLite `soc.db`), `pipeline_service.py`
(kéo alert theo checkpoint + overlap 2 phút, gom nhóm luồng liên tục, đóng sự cố theo watermark, cắt sự cố > 15 phút),
`agent_service.py` (hàng đợi điều tra AI theo Risk Score, bỏ qua LOW, điều tra sớm CRITICAL đang mở).
- Có `soc.db` thì Dashboard tự đọc SQLite (ưu tiên hơn file JSON); tự làm mới mỗi 15 giây, có thông báo sự cố mới.
- File dịch vụ: `setup/systemd/minisoc-pipeline.service`, `minisoc-agent.service`, `minisoc-dashboard.service`.
- Xuất ngược ra JSON cho các script đánh giá cũ: `python3 export_json.py`.
