import math
import json
import os

import evidence

# Mạng nội bộ (HOME_NET) dùng cho luật tương quan C4 và A_criticality theo nạn nhân.
# Thứ tự ưu tiên: khóa "_home_nets" trong file tài sản > biến môi trường MINISOC_HOME_NETS > mặc định lab.
DEFAULT_HOME_NETS = os.getenv("MINISOC_HOME_NETS", "10.0.0.0/24")


class RiskScorer:
    def __init__(self, asset_file='assets.json'):
        # Trọng số đề xuất (đã kiểm chứng qua Ablation Study - Task G3-13)
        self.weights = {
            'w1': 0.35,  # S_rule
            'w2': 0.25,  # A_criticality
            'w3': 0.25,  # I_reputation
            'w4': 0.15   # F_frequency
        }
        if os.path.exists(asset_file):
            with open(asset_file, 'r', encoding='utf-8') as f:
                self.assets = json.load(f)
        else:
            self.assets = {}
        nets = self.assets.get("_home_nets") or [n for n in DEFAULT_HOME_NETS.split(",") if n.strip()]
        self.home_nets = evidence.parse_nets(nets)

    def get_s_rule(self, max_severity):
        """Chuẩn hóa độ nghiêm trọng cao nhất của cụm về thang 0-10 (Wazuh level 0-15 được trần ở 10)."""
        return min(10.0, float(max_severity))

    def get_a_criticality(self, dest_ip):
        """Điểm trọng yếu tài sản từ assets.json."""
        asset = self.assets.get(dest_ip) if not str(dest_ip).startswith("_") else None
        asset = asset or self.assets.get('default', {})
        return float(asset.get('criticality_score', 5.0))

    def get_i_reputation(self, src_ip):
        """Điểm danh tiếng IP nguồn (giả lập cho IP Kali trong lab)."""
        if src_ip == "192.168.100.50":
            return 10.0
        return 0.0

    def get_f_frequency(self, alert_count):
        """F = min(10, 2 * log2(N))."""
        if alert_count <= 1:
            return 0.0
        return min(10.0, math.log2(alert_count) * 2)

    @staticmethod
    def get_label(score):
        if score >= 8.0:
            return "CRITICAL"
        elif score >= 6.0:
            return "HIGH"
        elif score >= 4.0:
            return "MEDIUM"
        return "LOW"

    def calculate_cluster_score_detailed(self, src_ip, dest_ips, max_severity, alert_count):
        """Tính Risk Score kèm đầy đủ thành phần S/A/I/F để giải thích (explainability) trên Dashboard."""
        s_rule = self.get_s_rule(max_severity)
        # Nếu cụm nhắm vào nhiều IP, lấy IP có điểm tài sản cao nhất
        a_crit = max([self.get_a_criticality(ip) for ip in dest_ips]) if dest_ips else 5.0
        i_rep = self.get_i_reputation(src_ip)
        f_freq = self.get_f_frequency(alert_count)

        components = {
            "S_rule": round(s_rule, 2),
            "A_criticality": round(a_crit, 2),
            "I_reputation": round(i_rep, 2),
            "F_frequency": round(f_freq, 2)
        }
        contributions = {
            "S_rule": round(self.weights['w1'] * s_rule, 3),
            "A_criticality": round(self.weights['w2'] * a_crit, 3),
            "I_reputation": round(self.weights['w3'] * i_rep, 3),
            "F_frequency": round(self.weights['w4'] * f_freq, 3)
        }
        risk_score = (self.weights['w1'] * s_rule + self.weights['w2'] * a_crit +
                      self.weights['w3'] * i_rep + self.weights['w4'] * f_freq)

        return {
            "risk_score": round(risk_score, 2),
            "risk_label": self.get_label(risk_score),
            "components": components,
            "weights": dict(self.weights),
            "contributions": contributions
        }

    def calculate_cluster_score(self, src_ip, dest_ips, max_severity, alert_count):
        """Giữ nguyên giao diện cũ (score, label) cho ablation_study.py / evaluate_baseline.py."""
        d = self.calculate_cluster_score_detailed(src_ip, dest_ips, max_severity, alert_count)
        return d["risk_score"], d["risk_label"]

    # ------------------------------------------------------------------ Risk v2 (vấn đề B)
    def score_incident(self, src_ip, alerts, dest_ips=None):
        """Risk v2 = min(10, w1*S_evidence + w2*A_victim + w3*I_reputation + w4*F_frequency + B_correlation).

        - S_evidence: severity có TRẦN theo giai đoạn tấn công của từng alert (INFO 3, RECON 5, ATTEMPT 7),
          có bằng chứng thành công -> 10 (evidence.analyze_incident).
        - A_victim: như v1 (max theo IP đích) nhưng nếu nguồn là máy NỘI BỘ bị chiếm/đang quét ngang thì chính máy
          nguồn cũng là tài sản bị hại -> lấy max với điểm tài sản của nguồn.
        - I, F: giữ nguyên v1. Trọng số giữ nguyên v1 (đã kiểm chứng bằng ablation).
        - B_correlation: tổng điểm thưởng của các luật tương quan C2-C4 (tối đa 2.0).
        Trả về cùng cấu trúc với calculate_cluster_score_detailed() + khóa "model", "correlation", "evidence", "v1".
        """
        if dest_ips is None:
            dest_ips = list(dict.fromkeys(a.get("dest_ip") for a in alerts if a.get("dest_ip")))
        max_sev = max((int(a.get("severity") or 0) for a in alerts), default=0)
        ev = evidence.analyze_incident(src_ip, alerts, self.home_nets)
        v1 = self.calculate_cluster_score_detailed(src_ip, dest_ips, max_sev, len(alerts))

        s_ev = ev["s_evidence"]
        a_crit = v1["components"]["A_criticality"]
        if ev["src_internal"] and any(r["id"] == "INTERNAL_SRC" for r in ev["rules"]):
            a_crit = max(a_crit, self.get_a_criticality(src_ip))
        i_rep = self.get_i_reputation(src_ip)
        f_freq = self.get_f_frequency(len(alerts))
        bonus = ev["bonus"]
        w = self.weights
        base = w['w1'] * s_ev + w['w2'] * a_crit + w['w3'] * i_rep + w['w4'] * f_freq
        risk = min(10.0, base + bonus)
        return {
            "risk_score": round(risk, 2),
            "risk_label": self.get_label(risk),
            "model": "v2",
            "components": {"S_rule": round(s_ev, 2), "A_criticality": round(a_crit, 2),
                           "I_reputation": round(i_rep, 2), "F_frequency": round(f_freq, 2)},
            "weights": dict(self.weights),
            "contributions": {"S_rule": round(w['w1'] * s_ev, 3), "A_criticality": round(w['w2'] * a_crit, 3),
                              "I_reputation": round(w['w3'] * i_rep, 3), "F_frequency": round(w['w4'] * f_freq, 3),
                              "B_correlation": round(bonus, 3)},
            "base_score": round(base, 2),
            "correlation": {"bonus": bonus, "cap": evidence.BONUS_CAP, "rules": ev["rules"]},
            "evidence": {k: ev[k] for k in ("max_stage", "max_stage_name", "stage_counts", "key_evidence",
                                            "src_internal", "internal_dest_count")},
            "v1": {"risk_score": v1["risk_score"], "risk_label": v1["risk_label"], "S_rule": v1["components"]["S_rule"]},
        }
