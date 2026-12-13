"""
evidence.py - Phân loại BẰNG CHỨNG của từng alert theo giai đoạn tấn công và phát hiện TƯƠNG QUAN trong một sự cố
(vấn đề B: Risk Score v2).

Vì sao cần: Risk v1 lấy S_rule = severity CAO NHẤT của sự cố. Severity do từng rule tự đặt nên có 2 lỗi:
  - Đánh giá THẤP sự cố đã xâm nhập: "sshd: authentication success" (5715) chỉ level 3, dù đi sau hàng loạt
    lần đăng nhập sai -> brute-force thành công 7.59 ~ ping 7.44 (lab, 2026-11-22).
  - Đánh giá CAO lưu lượng vô hại: nhiều rule ET INFO/POLICY dùng classtype "policy-violation" (priority 1 -> 9),
    lỗi giao thức "SURICATA STREAM/ICMP/SMB..." -> 19 sự cố BENIGN ở mức HIGH trên CIC-IDS2017.

Cách làm (thuần luật, giải thích được, không học từ nhãn):
  Bước 1. Mỗi alert được xếp vào 1 trong 4 GIAI ĐOẠN (theo tiền tố chữ ký ET/GPL/SURICATA, classtype của Suricata,
          nhóm/ID rule của Wazuh, từ khóa) - xem classify_alert():
              0 INFO      thông tin / bất thường giao thức (SURICATA *, ET INFO, ET POLICY, đăng nhập thành công đơn lẻ)
              1 RECON     trinh sát (quét cổng, ping, Nmap, dò thông tin)
              2 ATTEMPT   tấn công / khai thác THỬ (SQLi, XSS, exploit, đăng nhập sai, brute-force)
              3 SUCCESS   bằng chứng THÀNH CÔNG / máy bị chiếm (ATTACK_RESPONSE, máy chủ trả lỗi SQL, trojan/C2,
                          web shell, command injection thành công, leo thang đặc quyền...)
  Bước 2. S_evidence = max_i min(severity_i, TRẦN[giai đoạn_i]); có bằng chứng SUCCESS -> S = 10.
          TRẦN = {INFO 3, RECON 5, ATTEMPT 7, SUCCESS 10}: một rule "thông tin" không thể đẩy sự cố lên cao chỉ vì
          rule đó tự đặt priority cao; tấn công THỬ (chưa có bằng chứng thành công) tối đa 7.
  Bước 3. Luật TƯƠNG QUAN trong sự cố (cộng điểm thưởng B_corr, tổng tối đa 2.0):
              C1 BRUTE_SUCCESS  >= 3 lần đăng nhập sai (hoặc rule brute-force) rồi có đăng nhập THÀNH CÔNG từ cùng
                                IP nguồn -> nâng các alert đăng nhập thành công lên SUCCESS (S = 10).
              C2 COMPROMISE     có bằng chứng SUCCESS (kể cả từ C1)                                    +1.0
              C3 MULTI_STAGE    có >= 2 giai đoạn khác nhau trong {RECON, ATTEMPT, SUCCESS} (chuỗi tấn công) +0.5
              C4 INTERNAL_SRC   IP nguồn thuộc mạng nội bộ VÀ (có SUCCESS hoặc chạm >= LATERAL_MIN máy nội bộ
                                khác = quét/di chuyển ngang)                                            +1.0
"""
import ipaddress
import os
import re
from functools import lru_cache

INFO, RECON, ATTEMPT, SUCCESS = 0, 1, 2, 3
STAGE_NAMES = {INFO: "Thông tin/bất thường", RECON: "Trinh sát", ATTEMPT: "Tấn công thử", SUCCESS: "Thành công/bị chiếm"}
STAGE_CAP = {INFO: 3.0, RECON: 5.0, ATTEMPT: 7.0, SUCCESS: 10.0}
BRUTE_MIN_FAILS = int(os.getenv("MINISOC_BRUTE_MIN_FAILS", "3"))
LATERAL_MIN = int(os.getenv("MINISOC_LATERAL_MIN", "5"))
BONUS = {"COMPROMISE": 1.0, "MULTI_STAGE": 0.5, "INTERNAL_SRC": 1.0}
BONUS_CAP = 2.0
RULE_NAMES = {
    "BRUTE_SUCCESS": "Dò mật khẩu rồi đăng nhập thành công",
    "COMPROMISE": "Có bằng chứng tấn công thành công / máy bị chiếm",
    "MULTI_STAGE": "Chuỗi tấn công nhiều giai đoạn",
    "INTERNAL_SRC": "Nguồn là máy nội bộ (bị chiếm hoặc quét/di chuyển ngang)",
}

# ---------------------------------------------------------------- Suricata (classtype = data.alert.category)
SUCCESS_CATS = {
    "a network trojan was detected", "successful administrator privilege gain", "successful user privilege gain",
    "malware command and control activity detected", "domain observed used for c2 detected",
    "crypto currency mining activity detected", "successful credential theft detected",
}
ATTEMPT_CATS = {
    "web application attack", "attempted administrator privilege gain", "attempted user privilege gain",
    "attempted denial of service", "denial of service", "executable code was detected", "misc attack",
    "exploit kit activity detected", "attempted login with suspicious username", "targeted malicious activity was detected",
}
RECON_CATS = {
    "detection of a network scan", "attempted information leak", "information leak", "large scale information leak",
}
SUCCESS_PREFIX = ("ET ATTACK_RESPONSE", "GPL ATTACK_RESPONSE", "ET MALWARE", "ET TROJAN", "ET CNC", "ET MOBILE_MALWARE",
                  "ET COINMINING", "ET CURRENT_EVENTS Successful")
INFO_PREFIX = ("SURICATA ", "ET INFO", "ET POLICY", "ET DNS", "ET USER_AGENTS", "ET GAMES", "ET CHAT", "ET P2P",
               "ET TOR", "ET HUNTING", "GPL POLICY", "GPL CHAT", "GPL P2P", "GPL ICMP_INFO PING")
RECON_PREFIX = ("ET SCAN", "GPL SCAN", "GPL ICMP", "ET ICMP")
ATTEMPT_PREFIX = ("ET WEB_SERVER", "ET WEB_SPECIFIC_APPS", "ET EXPLOIT", "ET SHELLCODE", "ET DOS", "ET SQL",
                  "GPL WEB_SERVER", "GPL EXPLOIT", "GPL SHELLCODE", "GPL SQL", "GPL WEB_SPECIFIC_APPS")
SUCCESS_RE = re.compile(r"SQL Errors? in HTTP 200|Successful|Output of id command|\buid=0|returned code 200|"
                        r"web ?shell (executed|access)|command injection (success|thành công)", re.I)
ATTEMPT_RE = re.compile(r"SQL ?Injection|SQLi\b|\bXSS\b|Cross[- ]Site Scripting|Command Injection|Traversal|Brute|"
                        r"Exploit|Shellcode|Web ?Shell|Remote Code|\bRCE\b|Overflow|Privilege Escalation|Upload", re.I)
RECON_RE = re.compile(r"\bScan|Nmap|\bPing\b|Sweep|Enumerat|Discovery|Fingerprint", re.I)

# ---------------------------------------------------------------- Wazuh (rule.id / rule.groups / mô tả)
W_SUCCESS_IDS = {"40112", "100306", "100309", "100310", "100311", "31106"}     # đã tự là bằng chứng thành công
W_AUTH_SUCCESS_IDS = {"5715", "5501", "100305"}
W_AUTH_FAIL_IDS = {"5503", "5710", "5711", "5716", "5718", "5758", "5760", "2501", "100301"}
W_BRUTE_IDS = {"5712", "5720", "5763", "2502", "40111", "100302"}
W_ATTEMPT_IDS = {"100303", "100304", "100307", "100308", "100312", "100320", "100321", "31103", "31104", "31105"}
W_INFO_IDS = {"601", "602", "651", "652", "653", "654", "655"}                   # Active Response của chính SOC
W_SUCCESS_GROUPS = {"authentication_success"}
W_FAIL_GROUPS = {"authentication_failed", "invalid_login", "authentication_failures"}
FOLLOWED_SUCCESS_RE = re.compile(r"followed by a success", re.I)
AUTH_FAIL_RE = re.compile(r"authentication fail|login fail|failed password|invalid user|brute force|"
                          r"multiple authentication failures|failed login", re.I)
AUTH_SUCCESS_RE = re.compile(r"authentication success|login success|accepted password|logged in|session opened", re.I)


def signature_text(a: dict) -> str:
    sig = a.get("signature")
    if sig:
        return str(sig)
    desc = str(a.get("rule_desc") or "")
    return desc.split("Alert - ", 1)[1] if desc.startswith("Suricata: Alert - ") else desc


@lru_cache(maxsize=65536)
def _classify(source_type, sig_id, text, category, groups, severity):
    """Trả (giai đoạn, thẻ). Thẻ 'auth_fail'/'auth_success' dùng cho tương quan C1."""
    if source_type == "wazuh":
        gs = set(groups)
        if sig_id in W_SUCCESS_IDS or FOLLOWED_SUCCESS_RE.search(text):
            return SUCCESS, "rule_success"
        if sig_id in W_INFO_IDS:
            return INFO, "soc_response"
        if sig_id in W_BRUTE_IDS or sig_id in W_AUTH_FAIL_IDS or gs & W_FAIL_GROUPS or AUTH_FAIL_RE.search(text):
            return ATTEMPT, "auth_fail"
        if sig_id in W_AUTH_SUCCESS_IDS or gs & W_SUCCESS_GROUPS or AUTH_SUCCESS_RE.search(text):
            return INFO, "auth_success"
        if sig_id in W_ATTEMPT_IDS or "attack" in gs or "web_attack" in gs or ATTEMPT_RE.search(text):
            return ATTEMPT, "attack"
        if "recon" in gs or RECON_RE.search(text):
            return RECON, "recon"
        return (ATTEMPT if severity >= 10 else RECON if severity >= 7 else INFO), "by_level"

    # Suricata (và mọi IDS mạng khác)
    cat = category.lower()
    if text.startswith(SUCCESS_PREFIX) or SUCCESS_RE.search(text) or cat in SUCCESS_CATS:
        return SUCCESS, "ids_success"
    if text.startswith(INFO_PREFIX):
        return INFO, "ids_info"
    if text.startswith(RECON_PREFIX) or cat in RECON_CATS:
        return RECON, "ids_recon"
    if text.startswith(ATTEMPT_PREFIX) or ATTEMPT_RE.search(text) or cat in ATTEMPT_CATS:
        return ATTEMPT, "ids_attempt"
    if RECON_RE.search(text):
        return RECON, "ids_recon"
    return (ATTEMPT if severity >= 9 else RECON if severity >= 6 else INFO), "by_priority"


def classify_alert(a: dict):
    groups = a.get("groups") or ()
    return _classify(a.get("source_type") or "suricata", str(a.get("signature_id", "")), signature_text(a),
                     str(a.get("category") or ""), tuple(groups) if isinstance(groups, (list, tuple)) else (),
                     int(a.get("severity") or 0))


def parse_nets(nets):
    out = []
    for n in nets or ():
        try:
            out.append(ipaddress.ip_network(str(n).strip(), strict=False))
        except ValueError:
            pass
    return out


@lru_cache(maxsize=65536)
def _in_nets(ip, nets_key):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets_key)


def in_home(ip, nets):
    return bool(nets) and _in_nets(str(ip), tuple(nets))


def analyze_incident(src_ip, alerts, home_nets=(), lateral_min=None):
    """Phân tích bằng chứng + tương quan của 1 sự cố (alerts: các bản ghi chuẩn hóa, cùng src_ip)."""
    lateral_min = LATERAL_MIN if lateral_min is None else lateral_min
    stage_counts = [0, 0, 0, 0]
    s_ev = 0.0
    fails, first_fail_ts, success_auth = 0, None, []
    top = {}  # chữ ký tiêu biểu theo giai đoạn
    internal_dsts = set()
    src_internal = in_home(src_ip, home_nets)
    for a in alerts:
        stage, tag = classify_alert(a)
        sev = float(a.get("severity") or 0)
        ts = a.get("ts_ms") or 0
        if tag == "auth_fail":
            fails += 1
            first_fail_ts = ts if first_fail_ts is None else min(first_fail_ts, ts)
        elif tag == "auth_success":
            success_auth.append((ts, sev))
        stage_counts[stage] += 1
        s_ev = max(s_ev, 10.0 if stage == SUCCESS else min(sev, STAGE_CAP[stage]))
        key = signature_text(a)[:120]
        t = top.setdefault(stage, {})
        t[key] = t.get(key, 0) + 1
        if src_internal:
            d = a.get("dest_ip")
            if d and d != src_ip and in_home(d, home_nets):
                internal_dsts.add(d)

    rules = []
    if fails >= BRUTE_MIN_FAILS and any(ts >= (first_fail_ts or 0) for ts, _ in success_auth):
        n_succ = sum(1 for ts, _ in success_auth if ts >= first_fail_ts)
        stage_counts[INFO] -= n_succ
        stage_counts[SUCCESS] += n_succ
        s_ev = 10.0
        rules.append({"id": "BRUTE_SUCCESS", "name": RULE_NAMES["BRUTE_SUCCESS"], "bonus": 0.0,
                      "detail": f"{fails} lần đăng nhập sai rồi {n_succ} lần đăng nhập thành công"})
    if stage_counts[SUCCESS]:
        rules.append({"id": "COMPROMISE", "name": RULE_NAMES["COMPROMISE"], "bonus": BONUS["COMPROMISE"],
                      "detail": f"{stage_counts[SUCCESS]} alert bằng chứng thành công"})
    stages_present = [s for s in (RECON, ATTEMPT, SUCCESS) if stage_counts[s]]
    if len(stages_present) >= 2:
        rules.append({"id": "MULTI_STAGE", "name": RULE_NAMES["MULTI_STAGE"], "bonus": BONUS["MULTI_STAGE"],
                      "detail": " -> ".join(STAGE_NAMES[s] for s in stages_present)})
    if src_internal and (stage_counts[SUCCESS] or len(internal_dsts) >= lateral_min):
        why = []
        if stage_counts[SUCCESS]:
            why.append("có bằng chứng bị chiếm")
        if len(internal_dsts) >= lateral_min:
            why.append(f"chạm {len(internal_dsts)} máy nội bộ khác")
        rules.append({"id": "INTERNAL_SRC", "name": RULE_NAMES["INTERNAL_SRC"], "bonus": BONUS["INTERNAL_SRC"],
                      "detail": ", ".join(why)})
    bonus = min(BONUS_CAP, sum(r["bonus"] for r in rules))
    max_stage = max((s for s in range(4) if stage_counts[s]), default=INFO)
    return {
        "s_evidence": round(s_ev, 2),
        "max_stage": max_stage,
        "max_stage_name": STAGE_NAMES[max_stage],
        "stage_counts": {STAGE_NAMES[s]: stage_counts[s] for s in range(4)},
        "key_evidence": {STAGE_NAMES[s]: sorted(top[s].items(), key=lambda kv: -kv[1])[:3] for s in sorted(top, reverse=True)},
        "rules": rules,
        "bonus": round(bonus, 2),
        "src_internal": src_internal,
        "internal_dest_count": len(internal_dsts),
    }
