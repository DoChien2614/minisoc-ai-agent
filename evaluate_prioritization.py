import numpy as np
import pandas as pd

# 1. GROUND TRUTH: Mức độ quan trọng thực tế (0: Low, 1: Recon, 2: High, 3: Critical)
GROUND_TRUTH = {
    3: 3, # Cụm 3: SSH Brute force dồn dập
    7: 3, # Cụm 7: SSH login success
    0: 2, # Cụm 0: Web SQL Injection
    2: 2, # Cụm 2: PAM authentication failed
    4: 1, # Cụm 4: Nmap scan + Ping
    5: 1, # Cụm 5: Nmap scan
    6: 1, # Cụm 6: SQLi đơn lẻ
    1: 0  # Cụm 1: ICMP Ping thông thường
}

# Tiêu chí: Sự cố có mức độ thực tế >= 2 được coi là "Cần ưu tiên xử lý"
RELEVANT_THRESHOLD = 2
TOTAL_RELEVANT = sum(1 for rel in GROUND_TRUTH.values() if rel >= RELEVANT_THRESHOLD)

def dcg_at_k(r, k):
    r = np.asfarray(r)[:k]
    if r.size:
        return r[0] + np.sum(r[1:] / np.log2(np.arange(2, r.size + 1)))
    return 0.

def ndcg_at_k(r, k):
    dcg_max = dcg_at_k(sorted(r, reverse=True), k)
    if not dcg_max:
        return 0.
    return dcg_at_k(r, k) / dcg_max

def evaluate_ranking(ranked_cluster_ids, k_list=[3, 5]):
    results = {}
    
    # Lấy vector relevance theo thứ tự xếp hạng
    relevance_scores = [GROUND_TRUTH.get(cid, 0) for cid in ranked_cluster_ids]
    
    for k in k_list:
        top_k = ranked_cluster_ids[:k]
        top_k_rel = relevance_scores[:k]
        
        # Đếm số sự cố thực sự quan trọng trong top k
        true_positives = sum(1 for rel in top_k_rel if rel >= RELEVANT_THRESHOLD)
        
        precision = true_positives / k
        recall = true_positives / TOTAL_RELEVANT
        ndcg = ndcg_at_k(relevance_scores, k)
        
        results[f'P@{k}'] = round(precision * 100, 1)
        results[f'R@{k}'] = round(recall * 100, 1)
        results[f'NDCG@{k}'] = round(ndcg * 100, 1)
        
    return results

def main():
    # Thứ hạng trích xuất từ kết quả thực nghiệm của các mô hình
    rankings = {
        'Baseline': [7, 3, 0, 2, 1, 4, 5, 6],
        'Case 1': [3, 0, 1, 2, 7, 4, 5, 6],
        'Case 2': [3, 7, 0, 2, 1, 4, 5, 6],
        'Case 3': [3, 7, 0, 1, 2, 4, 5, 6],
        'Case 4': [3, 0, 1, 2, 7, 4, 5, 6],
        'Case 5': [3, 7, 0, 2, 1, 4, 5, 6],
        'Case 6': [3, 7, 0, 2, 1, 4, 5, 6],
        'Case 7': [3, 7, 0, 2, 1, 4, 5, 6],
        'Proposed': [3, 7, 0, 2, 1, 4, 5, 6]
    }
    
    table = []
    for model_name, ranked_ids in rankings.items():
        metrics = evaluate_ranking(ranked_ids, k_list=[3, 5])
        row = {'Mô hình': model_name, 'Coverage': '100%'}
        row.update(metrics)
        table.append(row)
        
    df_eval = pd.DataFrame(table)
    print("\n" + "="*85)
    print("BẢNG ĐÁNH GIÁ CHẤT LƯỢNG XẾP HẠNG ƯU TIÊN SỰ CỐ (TASK G3-14)")
    print("="*85)
    print(df_eval.to_string(index=False))
    print("="*85 + "\n")

if __name__ == "__main__":
    main()
