#!/usr/bin/env python3
"""
test_risk_v2.py - kiểm tra Risk v2 (evidence.py + RiskScorer.score_incident) trên các tình huống tiêu biểu của lab
và của CIC-IDS2017 (bản ghi tự dựng theo đúng định dạng chuẩn hóa của pipeline). Chạy: python tests/test_risk_v2.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import evidence  # noqa: E402
from risk_scorer import RiskScorer  # noqa: E402

KALI, VICTIM = "192.168.100.50", "10.0.0.10"


def sur(sig, sev=3, cat="", dst=VICTIM, t=0, sid="1"):
    return {"source_type": "suricata", "signature_id": sid, "rule_desc": f"Suricata: Alert - {sig}", "severity": sev,
            "category": cat, "dest_ip": dst, "ts_ms": t}


def waz(rid, desc, level, t=0, dst=VICTIM, groups=None):
    a = {"source_type": "wazuh", "signature_id": rid, "rule_desc": desc, "severity": level, "dest_ip": dst, "ts_ms": t}
    if groups:
        a["groups"] = groups
    return a


def check(name, cond, info=""):
    print(f"  [{'OK ' if cond else 'LỖI'}] {name} {info}")
    return bool(cond)


def main():
    lab = RiskScorer(str(ROOT / "assets.json"))
    cic = RiskScorer(str(ROOT / "cic" / "assets_cic.json"))
    ok = True
    print("Phân loại giai đoạn:")
    cases = [
        (sur("ET INFO Dropbox.com Offsite File Backup in Use", 9, "Potential Corporate Privacy Violation"), evidence.INFO),
        (sur("SURICATA STREAM FIN out of window", 3, "Generic Protocol Command Decode"), evidence.INFO),
        (sur("ET SCAN Possible Nmap User-Agent Observed", 9, "Web Application Attack"), evidence.RECON),
        (sur("[SOC TEST] Nmap Scan detected", 3), evidence.RECON),
        (sur("GPL ICMP PING *NIX", 3, "Misc activity"), evidence.RECON),
        (sur("ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt", 9, "Web Application Attack"), evidence.ATTEMPT),
        (sur("[SOC TEST] SQL Injection Detected - Admin Auth Bypass", 3), evidence.ATTEMPT),
        (sur("ET WEB_SERVER SQL Errors in HTTP 200 Response (error in your SQL syntax)", 9, "Web Application Attack"), evidence.SUCCESS),
        (sur("ET MALWARE Windows Microsoft Windows DOS prompt command Error not recognized", 9, "A Network Trojan was detected"), evidence.SUCCESS),
        (sur("ET ATTACK_RESPONSE Output of id command from HTTP server", 9), evidence.SUCCESS),
        (waz("5760", "sshd: authentication failed.", 5), evidence.ATTEMPT),
        (waz("5763", "sshd: brute force trying to get access to the system. Authentication failed.", 10), evidence.ATTEMPT),
        (waz("5715", "sshd: authentication success.", 3), evidence.INFO),
        (waz("40112", "Multiple authentication failures followed by a success.", 12), evidence.SUCCESS),
        (waz("100306", "demo-web: SQLi vượt xác thực THÀNH CÔNG", 13), evidence.SUCCESS),
        (waz("651", "Host Blocked by firewall-drop Active Response", 3), evidence.INFO),
        (waz("99999", "vsftpd: FTP Authentication failed", 5, groups=["vsftpd", "authentication_failed"]), evidence.ATTEMPT),
    ]
    for a, want in cases:
        got = evidence.classify_alert(a)[0]
        ok &= check(evidence.signature_text(a)[:70], got == want, f"-> {evidence.STAGE_NAMES[got]}")

    print("Lab (A = 10, I = 10 cho Kali):")
    ping = [sur("[SOC TEST] ICMP Ping from External detected", 3, t=i * 1000) for i in range(25)]
    ssh_ok = [waz("5760", "sshd: authentication failed.", 5, t=i * 1000) for i in range(6)] + \
             [waz("5715", "sshd: authentication success.", 3, t=7000)]
    ssh_fail = [waz("5760", "sshd: authentication failed.", 5, t=i * 1000) for i in range(6)]
    ssh_ok_before = [waz("5715", "sshd: authentication success.", 3, t=0)] + \
                    [waz("5760", "sshd: authentication failed.", 5, t=1000 + i) for i in range(6)]
    sqli_try = [sur("[SOC TEST] SQL Injection Detected - Admin Auth Bypass", 9, t=i) for i in range(2)]
    sqli_ok = sqli_try + [waz("100306", "demo-web: SQLi vượt xác thực THÀNH CÔNG", 13, t=5)]
    r = {k: lab.score_incident(KALI, v) for k, v in
         {"ping": ping, "ssh_ok": ssh_ok, "ssh_fail": ssh_fail, "ssh_ok_before": ssh_ok_before,
          "sqli_try": sqli_try, "sqli_ok": sqli_ok}.items()}
    for k, v in r.items():
        print(f"    {k:14} v1 {v['v1']['risk_score']:5} {v['v1']['risk_label']:8} -> v2 {v['risk_score']:5} {v['risk_label']:8} "
              f"{[x['id'] for x in v['correlation']['rules']]}")
    ok &= check("brute-force THÀNH CÔNG -> CRITICAL, có BRUTE_SUCCESS", r["ssh_ok"]["risk_label"] == "CRITICAL"
                and any(x["id"] == "BRUTE_SUCCESS" for x in r["ssh_ok"]["correlation"]["rules"]))
    ok &= check("brute-force thành công > brute-force thất bại", r["ssh_ok"]["risk_score"] > r["ssh_fail"]["risk_score"])
    ok &= check("đăng nhập thành công TRƯỚC khi dò sai không bị coi là brute thành công",
                not any(x["id"] == "BRUTE_SUCCESS" for x in r["ssh_ok_before"]["correlation"]["rules"]))
    ok &= check("brute-force thành công > ping/Nmap", r["ssh_ok"]["risk_score"] > r["ping"]["risk_score"])
    ok &= check("SQLi thành công > SQLi thử, và CRITICAL", r["sqli_ok"]["risk_score"] > r["sqli_try"]["risk_score"]
                and r["sqli_ok"]["risk_label"] == "CRITICAL")
    ok &= check("SQLi thử (chưa có bằng chứng thành công) chỉ HIGH", r["sqli_try"]["risk_label"] == "HIGH")
    ok &= check("ping/Nmap giữ nguyên HIGH như v1", r["ping"]["risk_label"] == "HIGH")

    print("CIC-IDS2017 (I = 0, HOME_NET 192.168.10.0/24):")
    benign = [sur("ET INFO Dropbox.com Offsite File Backup in Use", 9, "Potential Corporate Privacy Violation",
                  dst="192.168.10.3", t=i) for i in range(30)] + \
             [sur("SURICATA STREAM FIN out of window", 3, dst="52.84.26.77", t=40 + i) for i in range(30)]
    infil = [sur("ET MALWARE Windows Microsoft Windows DOS prompt command Error not recognized", 9,
                 "A Network Trojan was detected", dst="205.174.165.73", t=i) for i in range(200)]
    scan = [sur("SURICATA ICMPv4 unknown code", 3, dst=f"192.168.10.{h}", t=i * 10 + h)
            for i in range(20) for h in (3, 5, 9, 12, 14, 15, 16, 17, 19, 25)] + \
           [sur("ET SCAN Possible Nmap User-Agent Observed", 9, "Web Application Attack", dst="192.168.10.9", t=5000)]
    xss = [sur("ET WEB_SERVER Script tag in URI Possible Cross Site Scripting Attempt", 9, "Web Application Attack",
               dst="192.168.10.50", t=i) for i in range(100)]
    c = {"benign": cic.score_incident("192.168.10.8", benign), "infil": cic.score_incident("192.168.10.8", infil),
         "scan": cic.score_incident("192.168.10.8", scan), "xss": cic.score_incident("172.16.0.1", xss)}
    for k, v in c.items():
        print(f"    {k:14} v1 {v['v1']['risk_score']:5} {v['v1']['risk_label']:8} -> v2 {v['risk_score']:5} {v['risk_label']:8} "
              f"{[x['id'] for x in v['correlation']['rules']]}")
    ok &= check("BENIGN (ET INFO priority 1 tới DC) hạ xuống dưới HIGH", c["benign"]["risk_label"] in ("LOW", "MEDIUM")
                and c["benign"]["v1"]["risk_label"] == "HIGH")
    ok &= check("Infiltration (máy nội bộ bị chiếm) -> CRITICAL", c["infil"]["risk_label"] == "CRITICAL")
    ok &= check("Portscan nội bộ (chạm 10 máy) có INTERNAL_SRC và >= HIGH",
                any(x["id"] == "INTERNAL_SRC" for x in c["scan"]["correlation"]["rules"])
                and c["scan"]["risk_label"] in ("HIGH", "CRITICAL"))
    ok &= check("thứ tự: Infiltration > XSS > BENIGN", c["infil"]["risk_score"] > c["xss"]["risk_score"] > c["benign"]["risk_score"])

    print("Giữ tương thích v1:")
    s, lbl = lab.calculate_cluster_score(KALI, [VICTIM], 10, 7)
    ok &= check("calculate_cluster_score v1 không đổi", (s, lbl) == (9.34, "CRITICAL"), f"({s}, {lbl})")
    print("KẾT QUẢ:", "TẤT CẢ ĐÚNG" if ok else "CÓ LỖI")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
