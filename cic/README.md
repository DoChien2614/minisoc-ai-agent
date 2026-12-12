# Thực nghiệm CIC-IDS2017 (Thursday) — hướng dẫn từng bước · bản 2026.12.07

Mục tiêu: dùng **bộ dữ liệu chuẩn CIC-IDS2017 (Thursday-WorkingHours)** để (1) đo **hiệu năng / khả năng mở rộng** của pipeline ở 1k / 10k / 100k alert và (2) đánh giá **chất lượng gom nhóm** so với nhãn chuẩn của CIC.

```
MÁY THẬT ──(VMware Shared Folder)──> GATEWAY: suricata -r Thursday.pcap (đúng bộ rule Gateway) ─> eve-alert.json
MÁY THẬT ──(scp qua mạng quản trị)──> SOC CORE: 2 CSV nhãn CIC
GATEWAY ──> MÁY THẬT ──(scp)──> SOC CORE: cic_label.py (gán nhãn) ─> cic_eval_grouping.py + cic_benchmark.py ─> kết quả
```
Toàn bộ benchmark **bỏ qua Wazuh/Indexer**, đi thẳng vào mã của `pipeline_service.py`, dùng **DB riêng** — không đụng `soc.db` đang chạy live.

## Các file

| File | Chạy trên | Việc |
|---|---|---|
| `cic/gateway/make_offline_config.py` | GATEWAY | Sinh cấu hình Suricata riêng từ `/etc/suricata/suricata.yaml` (chỉ đọc): giữ bộ rule, HOME_NET = 192.168.10.0/24 (mạng của CIC), chỉ ghi alert, tắt unix socket |
| `cic/gateway/run_suricata_offline.sh` | GATEWAY | `suricata -T` kiểm tra, rồi `suricata -r` offline, ghi `run_summary.txt` (thời gian, số alert, sha256 pcap) |
| `cic/cic_label.py` | SOC CORE | Gán nhãn từng alert theo CSV luồng CIC (khớp 5-tuple + thời gian, tự dò lệch múi giờ) |
| `cic/cic_eval_grouping.py` | SOC CORE | Đánh giá gom nhóm: DBSCAN eps 30/60/120/300 ± Anti-Drop, so với cửa sổ cố định 60/300s |
| `cic/cic_benchmark.py` | SOC CORE | Đo hiệu năng 1k/10k/100k, batch + replay, DBSCAN nhanh vs sklearn, lặp 3 lần |
| `cic/assets_cic.json` | SOC CORE | Mức trọng yếu tài sản của mạng CIC (web server, DC...) cho Risk Score |
| `tests/test_dbscan_1d.py` | SOC CORE | Chứng minh DBSCAN 1 chiều mới cho kết quả **giống hệt** sklearn |
| `tests/make_fake_cic.py` | SOC CORE | Sinh dữ liệu giả lập để chạy thử cả chuỗi trước khi có dữ liệu thật |

Thay đổi trong `pipeline_service.py` (dùng chung cho dịch vụ live và benchmark):
1. **`dbscan_1d`**: DBSCAN chính xác trên trục thời gian, O(n log n), bộ nhớ O(n). sklearn dựng danh sách lân cận nên tốn bộ nhớ O(n²) khi hàng chục nghìn alert dồn trong vài phút. Chọn bằng `MINISOC_DBSCAN_IMPL=fast|sklearn` (mặc định `fast`).
2. **Ánh xạ độ nghiêm trọng Suricata**: Wazuh gán **mọi** alert Suricata level 3 (rule 86601), làm mất `alert.severity` của chính Suricata. Nay `severity = max(level Wazuh, ánh xạ)` với priority 1→9, 2→6, 3→3, 4→2 (tắt bằng `MINISOC_SURICATA_SEVERITY_MAP=0`). Không có ánh xạ này, mọi sự cố CIC đều có S_rule = 3, nên luôn bị xếp LOW.
3. `cluster_alerts` và `split_long` nhận thêm tham số (eps, Anti-Drop, cài đặt) để chạy thực nghiệm. Giá trị mặc định giữ nguyên như cũ.

---

## Các bước thực hiện

> Quy ước: tiêu đề mỗi bước ghi rõ **MÁY** và **THƯ MỤC**. Mỗi khối lệnh copy chạy riêng.

### Bước 0 — MÁY THẬT: kiểm tra 2 file CSV đúng bản có IP
Mở PowerShell tại thư mục chứa CSV:
```powershell
Get-Content .\Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv -TotalCount 1
```
Dòng tiêu đề phải có `Source IP`, `Destination IP`, `Timestamp`. Nếu chỉ thấy ` Destination Port, Flow Duration, ...` mà không có `Source IP`, đó là bản **MachineLearningCSV**: cần tải **GeneratedLabelledFlows.zip** (thư mục `TrafficLabelling`) trên trang CIC-IDS2017. Hai bản có cùng tên file.

Tính SHA256 của pcap để sau này đối chiếu (mất 1–2 phút):
```powershell
Get-FileHash .\Thursday-WorkingHours.pcap -Algorithm SHA256
```

### Bước 1 — GATEWAY: mở rộng phân vùng sau khi nâng ổ
```bash
lsblk
```
```bash
df -h /
```
Nếu `/` đã tăng thêm ~20 GB thì bỏ qua bước này. Nếu chưa, xem tiếp:
- `/` nằm trên **LVM** (`/dev/mapper/ubuntu--vg-ubuntu--lv`, mặc định của Ubuntu Server). Giả sử phân vùng LVM là `sda3`:
```bash
sudo growpart /dev/sda 3
```
```bash
sudo pvresize /dev/sda3
```
```bash
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
```
- `/` là phân vùng thường (vd `/dev/sda2`, ext4):
```bash
sudo growpart /dev/sda 2
```
```bash
sudo resize2fs /dev/sda2
```
Cần còn trống **≥ 12 GB** (pcap 7.7 GB + kết quả).

### Bước 2 — MÁY THẬT + GATEWAY: copy pcap bằng VMware Shared Folder
1. **MÁY THẬT:** tạo thư mục `C:\cic_share` (hoặc tùy ý), đặt vào đó `Thursday-WorkingHours.pcap` và thư mục `gateway` (lấy từ gói này: `cic/gateway/`).
2. **VMware Workstation:** chuột phải VM Gateway → *Settings* → *Options* → *Shared Folders* → chọn **Enabled until next power off** → *Add…* → chọn `C:\cic_share`, đặt tên `cic` → OK.
3. **GATEWAY:** open-vm-tools đã tự mount thư mục chia sẻ vào `/mnt/hgfs/cic`, **không cần mount tay**. Chỉ cần chép công cụ và pcap vào ổ của Gateway:
```bash
sudo mkdir -p /opt/cic/tools /opt/cic/pcap /opt/cic/out && sudo cp /mnt/hgfs/cic/gateway/* /opt/cic/tools/
```
```bash
sudo cp /mnt/hgfs/cic/Thursday-WorkingHours.pcap /opt/cic/pcap/ && sha256sum /opt/cic/pcap/Thursday-WorkingHours.pcap
```
Mã băm phải trùng với kết quả `Get-FileHash` ở Bước 0. Cứ để Shared Folder bật, Bước 6 còn dùng tới.

### Bước 3 — MÁY THẬT → SOC CORE: chuyển 2 file CSV
**SOC CORE:**
```bash
sudo mkdir -p /opt/mini-soc/cic/labels /opt/mini-soc/cic/data /opt/mini-soc/cic/results && sudo chown -R dochien:dochien /opt/mini-soc/cic
```
**MÁY THẬT** (PowerShell, tại thư mục chứa CSV):
```powershell
scp .\Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv .\Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv SOC-Core:/opt/mini-soc/cic/labels/
```

### Bước 4 — SOC CORE `/opt/mini-soc/alert_grouping_stage2`: cập nhật mã và kiểm thử
Chép các file của gói vào thư mục dự án (ghi đè): `pipeline_service.py`, `requirements.txt`, thư mục `cic/`, `tests/`. Sau đó:
```bash
sudo chown -R dochien:dochien /opt/mini-soc/alert_grouping_stage2
```
```bash
cd /opt/mini-soc/alert_grouping_stage2 && source .venv/bin/activate && pip install -r requirements.txt
```
Kiểm chứng DBSCAN mới trùng với sklearn (khoảng 1 phút):
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python tests/test_dbscan_1d.py
```
Chạy thử cả chuỗi trên dữ liệu giả lập:
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python tests/make_fake_cic.py --out /tmp/fakecic && .venv/bin/python cic/cic_label.py --eve /tmp/fakecic/eve-alert.json --csv /tmp/fakecic/fake_labels.csv --out /tmp/fakecic/data && .venv/bin/python cic/cic_eval_grouping.py --input /tmp/fakecic/data/cic_alerts_labeled.jsonl --out /tmp/fakecic/results && .venv/bin/python cic/cic_benchmark.py --input /tmp/fakecic/data/cic_alerts_labeled.jsonl --out /tmp/fakecic/results --sizes 300 1000 --repeat 1
```
Áp dụng 2 thay đổi của pipeline cho dịch vụ live (chỉ ảnh hưởng sự cố mới, sự cố đã đóng giữ nguyên):
```bash
sudo systemctl restart minisoc-pipeline && sleep 5 && journalctl -u minisoc-pipeline -n 5 --no-pager
```
Dòng "Khởi động" phải có `DBSCAN fast, ánh xạ severity Suricata bật`.

### Bước 5 — GATEWAY `/opt/cic`: chạy Suricata offline
```bash
python3 -c "import yaml" || sudo apt install -y python3-yaml
```
```bash
free -h
```
```bash
sudo bash /opt/cic/tools/run_suricata_offline.sh /opt/cic/pcap/Thursday-WorkingHours.pcap /opt/cic/out
```
Lệnh mất khoảng 15–60 phút, chạy ở mức ưu tiên thấp và **không** ảnh hưởng tới Suricata live. Bước `[1/3] suricata -T` mà báo lỗi thì dừng lại, sửa cấu hình rồi chạy lại. Khi chạy xong:
```bash
cat /opt/cic/out/run_summary.txt
```
```bash
grep -iE "error|warn" /opt/cic/out/suricata.log | sort | uniq -c | sort -rn | head
```

### Bước 6 — GATEWAY → MÁY THẬT → SOC CORE: chuyển kết quả
**GATEWAY:**
```bash
sudo gzip -kf /opt/cic/out/eve-alert.json && sudo cp /opt/cic/out/eve-alert.json.gz /opt/cic/out/run_summary.txt /opt/cic/out/suricata-cic.yaml /mnt/hgfs/cic/
```
(Nếu báo "Read-only file system", vào *Shared Folders* của VM Gateway → *Properties* → bỏ chọn *Read-only*.)
Chép xong thì vào **VMware**: tắt *Shared Folders* của Gateway (chọn *Disabled*).

**MÁY THẬT** (PowerShell, tại `C:\cic_share`):
```powershell
scp .\eve-alert.json.gz .\run_summary.txt .\suricata-cic.yaml SOC-Core:/opt/mini-soc/cic/
```

### Bước 7 — SOC CORE `/opt/mini-soc/alert_grouping_stage2`: gán nhãn
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python cic/cic_label.py --eve /opt/mini-soc/cic/eve-alert.json.gz --csv /opt/mini-soc/cic/labels/*.csv --out /opt/mini-soc/cic/data
```
Công cụ xử lý theo luồng: đọc eve 2 lượt, RAM khoảng 100–150 MB với 1,35 triệu alert, thời gian vài phút. File kết quả `cic_alerts_labeled.jsonl` khoảng **1–1,5 GB**, nên cần còn trống ≥ 3 GB (`df -h /opt`).
Kiểm tra 3 điểm: `tz_offset_hours` phải là **-3**, mức khớp `flow` chiếm đa số, và có alert mang nhãn `Web Attack - ...` / `Infiltration`.
Dòng "Top họ chữ ký" cho biết loại rule nào sinh nhiều alert nhất.
Dòng "bỏ 288602 dòng rỗng" là bình thường: file CSV WebAttacks gốc của CIC có sẵn các dòng trống ở cuối.

### Bước 8 — SOC CORE: đánh giá gom nhóm
Lệnh dưới chạy trên **toàn bộ** alert. RAM khoảng 350 MB với 1,35 triệu alert, thời gian vài phút. Kết quả trùng khớp với hàm gom nhóm của dịch vụ, đã kiểm chứng bằng `tests/test_eval_grouping_equiv.py`.
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python cic/cic_eval_grouping.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl --out /opt/mini-soc/cic/results
```

### Bước 9 — SOC CORE: đo hiệu năng 1k / 10k / 100k
Bước này chạy lâu, nên dùng `nohup` để không bị dừng khi mất kết nối SSH:
```bash
free -h
```
```bash
cd /opt/mini-soc/alert_grouping_stage2 && nohup .venv/bin/python cic/cic_benchmark.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl --out /opt/mini-soc/cic/results --sizes 1000 10000 100000 --repeat 3 --keep-db > /opt/mini-soc/cic/results/benchmark.log 2>&1 &
```
```bash
tail -f /opt/mini-soc/cic/results/benchmark.log
```
(Ctrl+C để thoát `tail`, phép đo vẫn chạy tiếp.) Mỗi lần đo chỉ đọc **N alert đầu tiên theo thời gian**, nên với 1,35 triệu alert thật thì cả 3 mức 1k/10k/100k đều là dữ liệu thật, không phải nhân bản. Mức 100k ở chế độ batch dùng khoảng 650 MB RAM. Mỗi lần đo bị giới hạn 1500 MB bộ nhớ ảo; nếu báo `MemoryError`, ghi nhận đó là một kết quả đo.

### Bước 10 — tổng hợp kết quả
Các file kết quả nằm trong `/opt/mini-soc/cic/`: `run_summary.txt`, `data/label_summary.json`, `results/grouping_eval.csv`, `results/benchmark_summary.csv`, `results/benchmark.log`. File `cic_alerts_labeled.jsonl` rất lớn, chỉ dùng làm đầu vào cho các bước sau.

### Bước 11 — SOC CORE: bộ nhãn hiệu chỉnh và phương án lọc nhiễu
CSV của CIC chỉ gán Infiltration cho 36 luồng. `cic/cic_relabel.py` gán lại nhãn theo đúng lịch tấn công CIC công bố (R1–R4, xem đầu file); giai đoạn quét cổng từ 192.168.10.8 thành nhãn riêng `Infiltration - Portscan`.
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python cic/cic_relabel.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl --output /opt/mini-soc/cic/data/cic_alerts_labeled_corrected.jsonl
```
Đánh giá gom nhóm theo nhãn hiệu chỉnh, phương án đã lọc nhiễu checksum (rule 2200074):
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python cic/cic_eval_grouping.py --input /opt/mini-soc/cic/data/cic_alerts_labeled_corrected.jsonl --out /opt/mini-soc/cic/results_filtered_corrected --exclude-sig "TCPv4 invalid checksum"
```
Hiệu năng không phụ thuộc nhãn nên không cần chạy lại benchmark.

### Bước 12 — SOC CORE: đánh giá chấm điểm & xếp hạng (Risk v1 vs Risk v2, vấn đề B)
`cic/cic_eval_risk.py` gom nhóm như dịch vụ, rồi so sánh các bộ xếp hạng: Max severity, Số alert, Risk v1, Risk v2 và 5 biến thể ablation của v2. Các chỉ số gồm P@k, R@k, NDCG@k, AP và số báo động giả ≥ HIGH. Ground truth lấy từ nhãn CIC.
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python cic/cic_eval_risk.py --input /opt/mini-soc/cic/data/cic_alerts_labeled_corrected.jsonl --out /opt/mini-soc/cic/results_risk_corrected --exclude-sig "TCPv4 invalid checksum"
```
Chạy thêm với nhãn gốc của CIC để báo cáo cả 2 bộ nhãn:
```bash
cd /opt/mini-soc/alert_grouping_stage2 && .venv/bin/python cic/cic_eval_risk.py --input /opt/mini-soc/cic/data/cic_alerts_labeled.jsonl --out /opt/mini-soc/cic/results_risk_original --exclude-sig "TCPv4 invalid checksum"
```

## Lưu ý khi viết báo cáo
- HOME_NET khi chạy offline = `192.168.10.0/24` (mạng nạn nhân của CIC); bộ rule giữ nguyên như Gateway.
- Nhãn được gán theo 3 mức khớp (`flow` / `ip_pair` / `none`). Báo cáo tỷ lệ từng mức lấy từ `label_summary.json`.
- Mức 100k được **nhân bản** từ kho alert thật nếu Thursday sinh ít hơn 100k alert (cột `replicated`/`copies`). Mức này chỉ dùng để đo tốc độ.
- Ở chế độ `replay`, chỉ số quan trọng là **độ trễ chu kỳ (p95/max) so với ngân sách 30 giây**, không phải thông lượng.
- Báo cáo **cả 2 bộ nhãn**: nhãn gốc của CIC và nhãn hiệu chỉnh theo lịch tấn công công bố (số alert đổi nhãn theo từng quy tắc có trong `relabel_summary.json`).
- Rule 2200074 `SURICATA TCPv4 invalid checksum` (1.304.002 alert) là giả tượng do checksum offload khi CIC ghi pcap: dùng toàn bộ alert để đo hiệu năng, dùng phương án đã lọc để đánh giá chất lượng.
- 7.443 alert `SURICATA Ethertype unknown` (khung không phải IP, không có địa chỉ IP) bị loại ở bước gán nhãn.
- I_reputation = 0 cho IP của CIC (không tra AbuseIPDB khi benchmark, để kết quả lặp lại được).
- Risk v2 (`evidence.py`): mỗi alert được xếp vào 1 trong 4 giai đoạn (thông tin, trinh sát, tấn công thử, thành công). S bị chặn trần theo giai đoạn, cộng thêm điểm thưởng từ các luật tương quan (C1–C4). Trọng số w1–w4 giữ nguyên như v1. Mức liên quan dùng để chấm NDCG: Infiltration 3, tấn công web 2, Portscan 1, BENIGN 0. P@k, R@k và AP không phụ thuộc cách chấm mức liên quan này.
