import requests
import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict
from dataclasses import dataclass
from rich.console import Console

console = Console()

@dataclass
class CVE:
    cve_id: str
    description: str
    severity: str
    cvss_score: float
    published_date: str
    references: List[str]

class VulnDatabase:
    def __init__(self, cache_dir: str = ".cache"):
        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(exist_ok=True)
        self.session = requests.Session()
        self.last_request = 0
        self.api_key = None
    
    def _rate_limit(self):
        elapsed = time.time() - self.last_request
        if elapsed < 0.6:
            time.sleep(0.6 - elapsed)
        self.last_request = time.time()
    
    def _get_cache_path(self, keyword: str) -> Path:
        safe_keyword = keyword.replace(" ", "_").replace("/", "_").replace(":", "_")
        return self.cache_dir / f"{safe_keyword}.json"
    
    def _is_cache_valid(self, cache_path: Path, max_age_hours: int = 24) -> bool:
        if not cache_path.exists():
            return False
        modified = datetime.fromtimestamp(cache_path.stat().st_mtime)
        return datetime.now() - modified < timedelta(hours=max_age_hours)
    
    def _convert_cpe22_to_cpe23(self, cpe22: str) -> str:
        if cpe22.startswith("cpe:/"):
            body = cpe22[5:]
            return f"cpe:2.3:{body}:*:*:*:*:*:*:*"
        return cpe22
    
    def search_cves_by_cpe(self, cpe_name: str) -> List[CVE]:
        cache_path = self._get_cache_path(f"cpe_{cpe_name}")
        
        if self._is_cache_valid(cache_path):
            with open(cache_path) as f:
                data = json.load(f)
            return self._parse_cves(data)
        
        cpe23 = self._convert_cpe22_to_cpe23(cpe_name)
        
        params = {
            "cpeName": cpe23,
            "resultsPerPage": 20
        }
        if self.api_key:
            params["apiKey"] = self.api_key
        
        headers = {
            "User-Agent": "NetworkVulnScanner/1.0 (Internship Project)"
        }
        
        try:
            self._rate_limit()
            console.print(f"[dim]🌐 Querying NVD by CPE: {cpe23}...[/dim]")
            
            response = self.session.get(
                self.base_url,
                params=params,
                headers=headers,
                timeout=30
            )
            response.raise_for_status()
            data = response.json()
            
            with open(cache_path, "w") as f:
                json.dump(data, f)
            
            return self._parse_cves(data)
            
        except requests.exceptions.RequestException as e:
            console.print(f"[yellow]⚠️  NVD CPE query failed: {e}[/yellow]")
            return []
    
    def search_cves(self, keyword: str, exact_match: bool = False) -> List[CVE]:
        cache_path = self._get_cache_path(keyword)
        
        if self._is_cache_valid(cache_path):
            with open(cache_path) as f:
                data = json.load(f)
            return self._parse_cves(data)
        
        search_term = f'"{keyword}"' if exact_match else keyword
        
        params = {
            "keywordSearch": search_term,
            "resultsPerPage": 20
        }
        if self.api_key:
            params["apiKey"] = self.api_key
        
        headers = {
            "User-Agent": "NetworkVulnScanner/1.0 (Internship Project)"
        }
        
        try:
            self._rate_limit()
            console.print(f"[dim]🌐 Querying NVD for '{keyword}'...[/dim]")
            
            response = self.session.get(
                self.base_url,
                params=params,
                headers=headers,
                timeout=30
            )
            response.raise_for_status()
            data = response.json()
            
            with open(cache_path, "w") as f:
                json.dump(data, f)
            
            return self._parse_cves(data)
            
        except requests.exceptions.RequestException as e:
            console.print(f"[yellow]⚠️  NVD query failed: {e}[/yellow]")
            return []
    
    def _parse_cves(self, data: Dict) -> List[CVE]:
        cves = []
        
        for item in data.get("vulnerabilities", []):
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id", "UNKNOWN")
            
            descriptions = cve_data.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            if not description and descriptions:
                description = descriptions[0].get("value", "")
            
            metrics = cve_data.get("metrics", {})
            cvss_score = 0.0
            severity = "UNKNOWN"
            
            for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if version in metrics and metrics[version]:
                    metric = metrics[version][0]
                    cvss_data = metric.get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    severity = cvss_data.get("baseSeverity", metric.get("baseSeverity", "UNKNOWN"))
                    break
            
            references = [
                ref.get("url", "") 
                for ref in cve_data.get("references", [])
            ]
            
            cves.append(CVE(
                cve_id=cve_id,
                description=description,
                severity=severity.upper(),
                cvss_score=cvss_score,
                published_date=cve_data.get("published", ""),
                references=references
            ))
        
        return cves
