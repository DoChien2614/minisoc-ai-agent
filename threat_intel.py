import os
import json
import ipaddress
import requests
from dotenv import load_dotenv

load_dotenv()

CACHE_FILE = "abuseipdb_cache.json"

class ThreatIntelClient:
    def __init__(self, cache_file=CACHE_FILE):
        self.api_key = os.getenv("ABUSEIPDB_API_KEY", "")
        self.cache_file = cache_file
        self.cache = self._load_cache()

    def _load_cache(self):
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_cache(self):
        with open(self.cache_file, "w", encoding="utf-8") as f:
            json.dump(self.cache, f, ensure_ascii=False, indent=2)

    def check_ip(self, ip_address: str) -> dict:
        """Tra cứu uy tín IP với cơ chế cache và xử lý IP Private lab"""
        # 1. Kiểm tra cache cục bộ (Tránh hao hụt hạn ngạch 1000 req/ngày)
        if ip_address in self.cache:
            return self.cache[ip_address]

        # 2. Xử lý IP mạng ảo / Private IP của Kali trong bài lab
        try:
            ip_obj = ipaddress.ip_address(ip_address)
            if ip_obj.is_private:
                # Giả lập phản hồi cho IP tấn công Kali trong lab
                mock_result = {
                    "ip": ip_address,
                    "is_public": False,
                    "abuse_confidence_score": 100 if ip_address == "192.168.100.50" else 0,
                    "total_reports": 142 if ip_address == "192.168.100.50" else 0,
                    "country_code": "VN (Lab Simulation)",
                    "usage_type": "Data Center/Web Hosting/Lab",
                    "domain": "attacker.lab",
                    "is_whitelisted": False,
                    "normalized_score": 10.0 if ip_address == "192.168.100.50" else 0.0
                }
                self.cache[ip_address] = mock_result
                self._save_cache()
                return mock_result
        except ValueError:
            return {"error": "Invalid IP format"}

        # 3. Gọi API thật nếu là Public IP
        if not self.api_key:
            return {"error": "Missing ABUSEIPDB_API_KEY in .env"}

        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Accept": "application/json",
            "Key": self.api_key
        }
        params = {
            "ipAddress": ip_address,
            "maxAgeInDays": "90",
            "verbose": ""
        }

        try:
            response = requests.get(url, headers=headers, params=params, timeout=10)
            if response.status_code == 200:
                data = response.json().get("data", {})
                abuse_score = data.get("abuseConfidenceScore", 0)
                result = {
                    "ip": ip_address,
                    "is_public": True,
                    "abuse_confidence_score": abuse_score,
                    "total_reports": data.get("totalReports", 0),
                    "country_code": data.get("countryCode", "Unknown"),
                    "usage_type": data.get("usageType", "Unknown"),
                    "domain": data.get("domain", "Unknown"),
                    "is_whitelisted": data.get("isWhitelisted", False),
                    "normalized_score": round(abuse_score / 10.0, 2)
                }
                self.cache[ip_address] = result
                self._save_cache()
                return result
            else:
                return {"error": f"API Error: {response.status_code}", "detail": response.text}
        except Exception as e:
            return {"error": f"Connection error: {str(e)}"}
