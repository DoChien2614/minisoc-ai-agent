#!/usr/bin/env bash
# run_suricata_offline.sh - (chạy trên GATEWAY) phân tích OFFLINE pcap CIC-IDS2017 bằng đúng bộ rule của Gateway.
# KHÔNG đụng Suricata đang chạy live (cấu hình riêng, thư mục log riêng, không unix socket).
#
# Dùng:  sudo bash run_suricata_offline.sh /opt/cic/pcap/Thursday-WorkingHours.pcap /opt/cic/out
set -euo pipefail

PCAP="${1:?Thiếu đường dẫn pcap}"
OUT="${2:-/opt/cic/out}"
HERE="$(cd "$(dirname "$0")" && pwd)"
CFG="$OUT/suricata-cic.yaml"

[ -f "$PCAP" ] || { echo "Không thấy file pcap: $PCAP"; exit 1; }
mkdir -p "$OUT"
if [ -s "$OUT/eve-alert.json" ]; then
  mv "$OUT/eve-alert.json" "$OUT/eve-alert.json.bak_$(date +%Y%m%d_%H%M%S)"
  echo "[i] Đã sao lưu eve-alert.json cũ"
fi

python3 "$HERE/make_offline_config.py" --out "$CFG"

echo "[1/3] Kiểm tra cấu hình (suricata -T)..."
suricata -T -c "$CFG" -l "$OUT" -k none

echo "[2/3] Phân tích offline (có thể mất 15-60 phút, chạy ưu tiên thấp)..."
START=$(date +%s)
TIMER=""
[ -x /usr/bin/time ] && TIMER="/usr/bin/time -v -o $OUT/time.txt"   # gói "time": đo RAM đỉnh của Suricata
$TIMER nice -n 10 suricata -c "$CFG" -l "$OUT" -k none --runmode autofp -r "$PCAP" || {
  echo "Suricata lỗi - xem $OUT/suricata.log"; exit 1; }
END=$(date +%s)

echo "[3/3] Tổng kết"
ALERTS=$(grep -c '"event_type":"alert"' "$OUT/eve-alert.json" || true)
{
  echo "pcap=$PCAP"
  echo "pcap_bytes=$(stat -c %s "$PCAP")"
  echo "suricata_version=$(suricata -V 2>/dev/null | head -1)"
  echo "rules_loaded=$(grep -m1 -oE '[0-9]+ rules successfully loaded' "$OUT/suricata.log" || true)"
  echo "elapsed_sec=$((END-START))"
  echo "alerts=$ALERTS"
  [ -f "$OUT/time.txt" ] && grep -E "Maximum resident set size|Elapsed \(wall clock\)" "$OUT/time.txt" || true
} | tee "$OUT/run_summary.txt"
sha256sum "$PCAP" | tee -a "$OUT/run_summary.txt"
echo "Xong. Kết quả: $OUT/eve-alert.json ($ALERTS alert)"
