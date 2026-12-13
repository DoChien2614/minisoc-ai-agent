import json
import warnings
import pandas as pd
from sklearn.cluster import DBSCAN
from risk_scorer import RiskScorer

warnings.filterwarnings('ignore')
VN_TZ = 'Asia/Ho_Chi_Minh'


def parse_time(t_str):
    try:
        return pd.to_datetime(t_str, format='mixed').timestamp()
    except Exception:
        return 0


def to_vn_time(epoch_sec):
    return pd.to_datetime(epoch_sec, unit='s', utc=True).tz_convert(VN_TZ)


def main():
    alerts = []
    with open('normalized_alerts.jsonl', 'r', encoding='utf-8') as f:
        for line in f:
            if line.strip():
                alerts.append(json.loads(line))
    if not alerts:
        print("[-] Không có dữ liệu để phân cụm.")
        return

    df = pd.DataFrame(alerts)
    df['time_sec'] = df['timestamp'].apply(parse_time)
    df = df.sort_values('time_sec').reset_index(drop=True)

    # Tương thích ngược với file jsonl cũ chưa có các trường mới
    if 'alert_id' not in df.columns:
        df['alert_id'] = ''
    if 'source_type' not in df.columns:
        df['source_type'] = 'unknown'
    df['alert_id'] = df['alert_id'].fillna('')
    df['source_type'] = df['source_type'].fillna('unknown')

    scorer = RiskScorer()
    dbscan = DBSCAN(eps=60, min_samples=3)
    all_incidents = []
    used_ids = set()

    for src_ip, group in df.groupby('src_ip'):
        print(f"\n=== KẺ TẤN CÔNG (IP NGUỒN): {src_ip} ===")
        X = group[['time_sec']].values
        labels = dbscan.fit_predict(X)
        group = group.copy()
        group.loc[:, 'cluster'] = labels

        # Anti-Drop: cứu các cảnh báo nguy cấp bị gán nhãn -1
        next_cluster_id = max(labels) + 1 if len(labels) > 0 and max(labels) >= 0 else 0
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
            if cluster_id == -1:
                continue
            cluster_data = group[group['cluster'] == cluster_id]
            alert_count = len(cluster_data)
            signatures = cluster_data['signature_id'].unique().tolist()
            ports = cluster_data['dest_port'].unique().tolist() if 'dest_port' in cluster_data else [0]
            dest_ips = cluster_data['dest_ip'].unique().tolist()
            descriptions = cluster_data['rule_desc'].unique().tolist()

            start_dt = to_vn_time(cluster_data['time_sec'].min())
            end_dt = to_vn_time(cluster_data['time_sec'].max())
            max_severity = int(cluster_data['severity'].max())

            score = scorer.calculate_cluster_score_detailed(
                src_ip=src_ip, dest_ips=dest_ips,
                max_severity=max_severity, alert_count=alert_count
            )

            # ID ổn định: dựa trên thời điểm bắt đầu + IP nguồn (không phụ thuộc số thứ tự cụm)
            base_id = f"INC-{start_dt.strftime('%Y%m%d-%H%M%S')}-{src_ip.replace('.', '_')}"
            incident_id, n = base_id, 1
            while incident_id in used_ids:
                n += 1
                incident_id = f"{base_id}-{n}"
            used_ids.add(incident_id)

            all_incidents.append({
                'incident_id': incident_id,
                'cluster_id': int(cluster_id),
                'src_ip': src_ip,
                'dest_ips': dest_ips,
                'ports': [int(p) for p in ports],
                'start_time': start_dt.strftime('%Y-%m-%d %H:%M:%S'),
                'end_time': end_dt.strftime('%Y-%m-%d %H:%M:%S'),
                'alert_count': alert_count,
                'max_severity': max_severity,
                'risk_score': score['risk_score'],
                'risk_label': score['risk_label'],
                'risk_breakdown': {
                    'components': score['components'],
                    'weights': score['weights'],
                    'contributions': score['contributions']
                },
                'signatures': [str(s) for s in signatures],
                'descriptions': descriptions,
                'source_breakdown': cluster_data['source_type'].value_counts().to_dict(),
                'alert_ids': [a for a in cluster_data['alert_id'].tolist() if a]
            })

    output_file = 'incidents.json'
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(all_incidents, f, ensure_ascii=False, indent=2)

    print(f"\n[+] Đã xuất thành công {len(all_incidents)} Siêu sự cố ra file: {output_file}")
    print(f"[*] Danh sách {len(all_incidents)} Siêu sự cố (Meta-Incidents):")
    for inc in all_incidents:
        c = inc['risk_breakdown']['components']
        print(f" -> {inc['incident_id']} (Cụm {inc['cluster_id']} - {inc['alert_count']} alerts):")
        print(f"    >>> RISK SCORE: {inc['risk_score']}/10.0 [{inc['risk_label']}] <<<")
        print(f"    + Thành phần: S={c['S_rule']} | A={c['A_criticality']} | I={c['I_reputation']} | F={c['F_frequency']}")
        print(f"    + Kẻ tấn công (Src IP): {inc['src_ip']}")
        print(f"    + Nạn nhân (Dest IP): {inc['dest_ips']} | Cổng: {inc['ports']}")
        print(f"    + Thời gian: Từ {inc['start_time']} đến {inc['end_time']}")
        print(f"    + Độ nghiêm trọng cao nhất (Max Severity): {inc['max_severity']}")
        print(f"    + Nguồn alert: {inc['source_breakdown']} | Số alert_id truy vết: {len(inc['alert_ids'])}")
        print(f"    + Mã Rule (IDs): {inc['signatures']}")
        print("    + Diễn giải hành vi:")
        for desc in inc['descriptions']:
            print(f"       - {desc}")
        print("    " + "=" * 45)


if __name__ == "__main__":
    main()
