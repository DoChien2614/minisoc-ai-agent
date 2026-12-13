import os
import urllib3
from dotenv import load_dotenv
from opensearchpy import OpenSearch

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()


class WazuhIndexerClient:
    def __init__(self):
        url = os.getenv('WAZUH_INDEXER_URL', 'https://127.0.0.1:9200')
        host = url.split('://')[1].split(':')[0]
        port = int(url.split('://')[1].split(':')[1])
        self.client = OpenSearch(
            hosts=[{'host': host, 'port': port}],
            http_auth=(os.getenv('WAZUH_INDEXER_USER'), os.getenv('WAZUH_INDEXER_PASSWORD')),
            use_ssl=True, verify_certs=False, ssl_show_warn=False
        )
        self.last_total_hits = 0  # Tổng số alert thực có trong Indexer ở lần truy vấn gần nhất

    def get_recent_alerts(self, minutes=120, size=10000):
        """Lấy alert trong N phút gần nhất (size tối đa 10000 theo index.max_result_window mặc định)."""
        query = {
            "query": {"range": {"timestamp": {"gte": f"now-{minutes}m", "lte": "now"}}},
            "sort": [{"timestamp": {"order": "asc"}}],
            "size": size,
            "track_total_hits": True
        }
        res = self.client.search(body=query, index="wazuh-alerts-*")
        self.last_total_hits = res['hits']['total']['value']
        return res['hits']['hits']
