import json
import warnings
import textwrap  # 1. Import thêm textwrap
import pandas as pd
from sklearn.cluster import DBSCAN
from risk_scorer import RiskScorer

warnings.filterwarnings('ignore')

def parse_time(t_str):
    try:
        return pd.to_datetime(t_str, format='mixed').timestamp()
    except Exception:
        return 0

def get_baseline_label(score):
    if score >= 8.0: return "CRITICAL"
    if score >= 6.0: return "HIGH"
    if score >= 4.0: return "MEDIUM"
    return "LOW"

def main():
    alerts = []
    with open('normalized_alerts.jsonl', 'r', encoding='utf-8') as f:
        for line in f:
            alerts.append(json.loads(line))
            
    if not alerts: return

    df = pd.DataFrame(alerts)
    df['time_sec'] = df['timestamp'].apply(parse_time)
    scorer = RiskScorer()
    dbscan = DBSCAN(eps=60, min_samples=3)
    
    records = []
    for src_ip, group in df.groupby('src_ip'):
        X = group[['time_sec']].values
        labels = dbscan.fit_predict(X)
        group.loc[:, 'cluster'] = labels
        
        # Chốt chặn Anti-Drop cho các alert đơn lẻ có nguy cơ cao
        next_cluster_id = max(labels) + 1 if len(labels) > 0 else 0
        noise_mask = (group['cluster'] == -1) & (
            (group['severity'] >= 8) | 
            (group['rule_desc'].str.contains('SQL Injection|Exploit|Brute', case=False, na=False))
        )
        if noise_mask.any():
            noise_df = group[noise_mask]
            sub_labels = DBSCAN(eps=60, min_samples=1).fit_predict(noise_df[['time_sec']].values)
            for s_label in set(sub_labels):
                idx = noise_df[sub_labels == s_label].index
                group.loc[idx, 'cluster'] = next_cluster_id
                next_cluster_id += 1

        for cluster_id in sorted(list(set(group['cluster']))):
            if cluster_id != -1:
                cluster_data = group[group['cluster'] == cluster_id]
                alert_count = len(cluster_data)
                max_sev = int(cluster_data['severity'].max())
                dest_ips = cluster_data['dest_ip'].unique().tolist()
                
                # 1. Tính điểm theo Baseline (Thuần Severity)
                baseline_score = min(10.0, float(max_sev))
                baseline_label = get_baseline_label(baseline_score)
                
                # 2. Tính điểm theo Mô hình Đề xuất (Multi-factor)
                prop_score, prop_label = scorer.calculate_cluster_score(
                    src_ip=src_ip,
                    dest_ips=dest_ips,
                    max_severity=max_sev,
                    alert_count=alert_count
                )
                
                main_desc = cluster_data['rule_desc'].iloc[0]
                records.append({
                    'cluster_id': cluster_id,
                    'count': alert_count,
                    'max_sev': max_sev,
                    'main_action': main_desc,
                    'baseline_score': baseline_score,
                    'baseline_label': baseline_label,
                    'prop_score': prop_score,
                    'prop_label': prop_label
                })

    df_comp = pd.DataFrame(records)
    
    # Xếp hạng thứ tự ưu tiên
    df_comp['rank_baseline'] = df_comp['baseline_score'].rank(ascending=False, method='min').astype(int)
    df_comp['rank_proposed'] = df_comp['prop_score'].rank(ascending=False, method='min').astype(int)
    
    print("\n" + "="*85)
    print("BẢNG ĐỐI CHỨNG THỰC NGHIỆM: MÔ HÌNH BASELINE VS MÔ HÌNH ĐỀ XUẤT (TASK G3-12)")
    print("="*85)
    for _, r in df_comp.iterrows():
        # Tiền tố thông tin cụm
        prefix = f"Cụm {r['cluster_id']:<2} | Alerts: {r['count']:<2} | Sev: {r['max_sev']:<2} | Hành vi: "
        
        # Bẻ dòng cho phần hành vi (độ rộng tối đa mỗi dòng khoảng 50 ký tự để vừa khung 85)
        action_lines = textwrap.wrap(str(r['main_action']), width=50)
        
        if action_lines:
            print(f"{prefix}{action_lines[0]}")
            # Các dòng tiếp theo thụt lề bằng đúng độ dài prefix
            for sub_line in action_lines[1:]:
                print(f"{' ' * len(prefix)}{sub_line}")
        else:
            print(prefix)

        print(f"  -> Baseline : Điểm = {r['baseline_score']:<4} [{r['baseline_label']:<8}] | Thứ hạng ưu tiên: #{r['rank_baseline']}")
        print(f"  -> Proposed : Điểm = {r['prop_score']:<4} [{r['prop_label']:<8}] | Thứ hạng ưu tiên: #{r['rank_proposed']}")
        print("-" * 85)

if __name__ == "__main__":
    main()
