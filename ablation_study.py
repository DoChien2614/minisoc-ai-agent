import sys
import os
import json
import math
import textwrap
import pandas as pd
from sklearn.cluster import DBSCAN
import warnings

warnings.filterwarnings('ignore')

def parse_time(t_str):
    try:
        return pd.to_datetime(t_str, format='mixed').timestamp()
    except Exception:
        return 0

# Cập nhật nhãn cột đầy đủ, rõ nghĩa và đồng bộ độ dài
CONFIGS = {
    'Proposed': {'short': 'Proposed', 'w1': 0.35, 'w2': 0.25, 'w3': 0.25, 'w4': 0.15},
    'Case 1 (Equal)': {'short': 'C1-Equal', 'w1': 0.25, 'w2': 0.25, 'w3': 0.25, 'w4': 0.25},
    'Case 2 (Rule-High)': {'short': 'C2-Rule-High', 'w1': 0.45, 'w2': 0.20, 'w3': 0.20, 'w4': 0.15},
    'Case 3 (Rule-Low)': {'short': 'C3-Rule-Low', 'w1': 0.30, 'w2': 0.25, 'w3': 0.25, 'w4': 0.20},
    'Case 4 (Freq-High)': {'short': 'C4-Freq-High', 'w1': 0.30, 'w2': 0.20, 'w3': 0.20, 'w4': 0.30},
    'Case 5 (Freq-Low)': {'short': 'C5-Freq-Low', 'w1': 0.40, 'w2': 0.25, 'w3': 0.25, 'w4': 0.10},
    'Case 6 (Asset-Bias)': {'short': 'C6-Asset-Bias', 'w1': 0.35, 'w2': 0.30, 'w3': 0.20, 'w4': 0.15},
    'Case 7 (Threat-Bias)': {'short': 'C7-Threat-Bias', 'w1': 0.35, 'w2': 0.20, 'w3': 0.30, 'w4': 0.15}
}

def calc_score(w, s_rule, a_crit, i_rep, f_freq):
    return round(w['w1'] * s_rule + w['w2'] * a_crit + w['w3'] * i_rep + w['w4'] * f_freq, 2)

def evaluate_dataset(jsonl_file='normalized_alerts.jsonl'):
    if not os.path.exists(jsonl_file):
        print(f"[-] Không tìm thấy file: {jsonl_file}")
        return

    alerts = []
    with open(jsonl_file, 'r', encoding='utf-8') as f:
        for line in f:
            if line.strip():
                alerts.append(json.loads(line))
            
    if not alerts:
        print(f"[-] File {jsonl_file} rỗng.")
        return

    df = pd.DataFrame(alerts)
    df['time_sec'] = df['timestamp'].apply(parse_time)
    dbscan = DBSCAN(eps=60, min_samples=3)
    
    cluster_records = []
    for src_ip, group in df.groupby('src_ip'):
        X = group[['time_sec']].values
        labels = dbscan.fit_predict(X)
        group.loc[:, 'cluster'] = labels
        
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
                c_data = group[group['cluster'] == cluster_id]
                count = len(c_data)
                max_sev = int(c_data['severity'].max())
                desc = c_data['rule_desc'].iloc[0]
                
                s_rule = min(10.0, float(max_sev))
                a_crit = 10.0 if "10.0.0.10" in c_data['dest_ip'].values else 5.0
                i_rep = 10.0 if src_ip == "192.168.100.50" else 0.0
                f_freq = min(10.0, math.log2(count) * 2) if count > 1 else 0.0
                
                row = {
                    'cluster_id': cluster_id,
                    'count': count,
                    'desc': desc,
                    's_rule': s_rule,
                    'f_freq': round(f_freq, 2)
                }
                
                for cfg_name, w in CONFIGS.items():
                    row[cfg_name] = calc_score(w, s_rule, a_crit, i_rep, f_freq)
                    
                cluster_records.append(row)

    df_res = pd.DataFrame(cluster_records)
    
    # Tăng độ rộng cột dữ liệu lên 14 ký tự để vừa tên các Case
    col_w = 14
    desc_w = 38
    
    print("\n" + "="*175)
    print(f"KẾT QUẢ KHẢO SÁT ĐỘ NHẠY TRỌNG SỐ TRÊN FILE: {jsonl_file}")
    print("="*175)
    
    # 1. BẢNG ĐIỂM RISK SCORE
    print("\n--- 1. BẢNG ĐIỂM RISK SCORE CHI TIẾT ---")
    score_cols = " | ".join([f"{v['short']:^{col_w}}" for v in CONFIGS.values()])
    header_1 = f"{'Cụm':<4} | {'Alerts':<6} | {'Hành vi':<{desc_w}} | {score_cols}"
    sep_1 = "-" * len(header_1)
    print(header_1)
    print(sep_1)
    
    for _, r in df_res.iterrows():
        desc_lines = textwrap.wrap(str(r['desc']), width=desc_w) or [""]
        scores = " | ".join([f"{r[k]:^{col_w}.2f}" for k in CONFIGS.keys()])
        
        print(f"C_{r['cluster_id']:<2} | {r['count']:<6} | {desc_lines[0]:<{desc_w}} | {scores}")
        for extra_line in desc_lines[1:]:
            print(f"{' ':4} | {' ':6} | {extra_line:<{desc_w}} | {' ':>{len(score_cols)}}")
            
    # 2. BẢNG THỨ HẠNG (RANKING)
    print("\n--- 2. THỨ HẠNG ƯU TIÊN SỰ CỐ (RANKING) ---")
    df_ranks = df_res[['cluster_id', 'desc']].copy()
    for k in CONFIGS.keys():
        df_ranks[k] = df_res[k].rank(ascending=False, method='min').astype(int)
    
    rank_cols = " | ".join([f"{v['short']:^{col_w}}" for v in CONFIGS.values()])
    header_2 = f"{'Cụm':<4} | {'Hành vi':<{desc_w}} | {rank_cols}"
    sep_2 = "-" * len(header_2)
    print(header_2)
    print(sep_2)
    
    for _, r in df_ranks.iterrows():
        desc_lines = textwrap.wrap(str(r['desc']), width=desc_w) or [""]
        ranks = " | ".join([f"{f'#{r[k]}':^{col_w}}" for k in CONFIGS.keys()])
        
        print(f"C_{r['cluster_id']:<2} | {desc_lines[0]:<{desc_w}} | {ranks}")
        for extra_line in desc_lines[1:]:
            print(f"{' ':4} | {extra_line:<{desc_w}} | {' ':>{len(rank_cols)}}")

    # 3. PHÂN TÍCH CHỈ SỐ ĐỊNH LƯỢNG (Separation Gap)
    print("\n--- 3. CHỈ SỐ ĐỊNH LƯỢNG: ĐỘ GIÃN CÁCH (CRITICAL vs PING) ---")
    c7 = df_res[df_res['cluster_id'] == 7]
    c1 = df_res[df_res['cluster_id'] == 1]
    
    if not c7.empty and not c1.empty:
        for k in CONFIGS.keys():
            gap = round(c7[k].values[0] - c1[k].values[0], 2)
            print(f" * {k:<20}: Gap = {gap:+5.2f} điểm (Cụm 7: {c7[k].values[0]:.2f} vs Cụm 1: {c1[k].values[0]:.2f})")
    print("="*175 + "\n")

if __name__ == "__main__":
    target_file = sys.argv[1] if len(sys.argv) > 1 else 'normalized_alerts.jsonl'
    evaluate_dataset(target_file)
