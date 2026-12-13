#!/usr/bin/env python3
"""
make_offline_config.py - (chạy trên GATEWAY) sinh file cấu hình Suricata RIÊNG cho chạy offline CIC-IDS2017.

Đọc cấu hình đang chạy /etc/suricata/suricata.yaml (CHỈ ĐỌC, không sửa) rồi ghi ra một bản sao có:
  - GIỮ NGUYÊN bộ rule (default-rule-path, rule-files), classification/reference, detect, stream, app-layer...
  - HOME_NET = mạng nội bộ của CIC-IDS2017 (192.168.10.0/24), EXTERNAL_NET = !$HOME_NET
    (trong lab HOME_NET là mạng lab; với pcap CIC phải khai báo đúng mạng của bộ dữ liệu, nếu không các rule
     "$EXTERNAL_NET -> $HOME_NET" sẽ không bao giờ khớp)
  - outputs: CHỈ eve-log loại alert (không flow/dns/http... để file kết quả không phình hàng chục GB)
  - tắt unix-command (tránh tranh socket với Suricata đang chạy live)

Dùng:
    sudo python3 make_offline_config.py --out /opt/cic/suricata-cic.yaml
"""
import argparse
import sys

try:
    import yaml
except ImportError:
    sys.exit("Thiếu PyYAML: sudo apt install -y python3-yaml")


class Loader(yaml.SafeLoader):
    pass


# suricata.yaml là YAML 1.1 - giữ "yes/no" dạng CHUỖI (không đổi thành true/false) để bản sao giống bản gốc nhất
for ch in "yYnNtTfFoO":
    Loader.yaml_implicit_resolvers[ch] = [(t, r) for t, r in Loader.yaml_implicit_resolvers.get(ch, [])
                                          if t != "tag:yaml.org,2002:bool"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="/etc/suricata/suricata.yaml")
    ap.add_argument("--out", required=True)
    ap.add_argument("--home-net", default="[192.168.10.0/24]")
    ap.add_argument("--external-net", default="!$HOME_NET")
    args = ap.parse_args()

    with open(args.src, encoding="utf-8") as f:
        text = f.read()
    cfg = yaml.load(text, Loader=Loader)
    if not isinstance(cfg, dict) or "outputs" not in cfg:
        sys.exit(f"Không đọc được cấu hình hợp lệ từ {args.src}")
    if cfg.get("include"):
        print("[!] Cấu hình gốc có 'include':", cfg["include"], "- các file include vẫn được nạp theo đường dẫn tuyệt đối.")

    ag = cfg.setdefault("vars", {}).setdefault("address-groups", {})
    old_home, old_ext = ag.get("HOME_NET"), ag.get("EXTERNAL_NET")
    ag["HOME_NET"] = args.home_net
    ag["EXTERNAL_NET"] = args.external_net

    cfg["outputs"] = [{"eve-log": {
        "enabled": "yes",
        "filetype": "regular",
        "filename": "eve-alert.json",
        "types": [{"alert": {"metadata": "yes", "tagged-packets": "no"}}],
    }}]
    cfg["unix-command"] = {"enabled": "no"}
    cfg["stats"] = {"enabled": "no"}
    cfg.pop("run-as", None)     # chạy offline bằng root: không hạ quyền (tránh lỗi ghi thư mục kết quả)
    cfg.pop("pid-file", None)
    # log nội bộ của Suricata ghi vào thư mục -l (không đụng /var/log/suricata/suricata.log của bản live)
    cfg["logging"] = {"default-log-level": "notice",
                      "outputs": [{"console": {"enabled": "yes"}},
                                  {"file": {"enabled": "yes", "level": "info", "filename": "suricata.log"}}]}

    with open(args.out, "w", encoding="utf-8") as f:
        f.write("%YAML 1.1\n---\n")
        f.write("# Sinh tự động bởi make_offline_config.py từ " + args.src + " - CHỈ dùng cho chạy offline CIC-IDS2017\n")
        yaml.safe_dump(cfg, f, sort_keys=False, allow_unicode=True, default_flow_style=False, width=4096)

    print("Đã ghi", args.out)
    print("  HOME_NET     :", old_home, "->", args.home_net)
    print("  EXTERNAL_NET :", old_ext, "->", args.external_net)
    print("  default-rule-path:", cfg.get("default-rule-path"))
    print("  rule-files   :", cfg.get("rule-files"))
    print("  outputs      : chỉ eve-log (alert) -> eve-alert.json")


if __name__ == "__main__":
    main()
