from typing import List, Dict
from dataclasses import dataclass
from rich.console import Console

from .discovery import ServiceInfo
from .vuln_db import VulnDatabase, CVE

console = Console()

@dataclass
class VulnFinding:
    service: ServiceInfo
    cve: CVE
    confidence: str

class VulnMatcher:
    def __init__(self, db: VulnDatabase):
        self.db = db
        self.skip_services = {"http", "domain", "tcpwrapped"}
        self.top_n = 5
    
    def analyze(self, services: List[ServiceInfo]) -> List[VulnFinding]:
        all_findings = []
        
        for service in services:
            if service.state != "open":
                continue
            
            if not service.product and service.name in self.skip_services:
                continue
            
            service_findings = []
            found_cves = set()
            used_cpe = False
            
            if service.cpe:
                cves = self.db.search_cves_by_cpe(service.cpe)
                for cve in cves:
                    if cve.cve_id in found_cves or cve.cvss_score < 4.0:
                        continue
                    found_cves.add(cve.cve_id)
                    service_findings.append(VulnFinding(
                        service=service,
                        cve=cve,
                        confidence="EXACT"
                    ))
                if service_findings:
                    used_cpe = True
            
            if not service_findings:
                queries = self._build_queries(service)
                for query, confidence in queries:
                    if not query.strip():
                        continue
                    
                    cves = self.db.search_cves(query)
                    
                    for cve in cves:
                        if cve.cve_id in found_cves:
                            continue
                        
                        if cve.cvss_score < 4.0:
                            continue
                        
                        found_cves.add(cve.cve_id)
                        service_findings.append(VulnFinding(
                            service=service,
                            cve=cve,
                            confidence=confidence
                        ))
            
            if service_findings:
                service_findings.sort(key=lambda f: f.cve.cvss_score, reverse=True)
                top_findings = service_findings[:self.top_n]
                
                console.print(f"\n[bold cyan]📌 {service.host}:{service.port} ({service.product} {service.version})[/bold cyan]")
                if used_cpe and service.cpe:
                    console.print(f"[dim]   CPE: {service.cpe}[/dim]")
                console.print(f"[dim]   Showing top {len(top_findings)} of {len(service_findings)} CVE(s)[/dim]")
                
                for finding in top_findings:
                    color = "red" if finding.cve.cvss_score >= 7.0 else "yellow"
                    console.print(
                        f"   [{color}]⚠️  {finding.cve.cve_id}[/] "
                        f"(CVSS: {finding.cve.cvss_score}) [{finding.confidence} confidence]"
                    )
                
                all_findings.extend(top_findings)
        
        console.print(f"\n[bold green]✅ Total findings (top {self.top_n} per service): {len(all_findings)}[/bold green]")
        return all_findings
    
    def _build_queries(self, service: ServiceInfo) -> List[tuple]:
        queries = []
        product = service.product.strip()
        version = service.version.strip()
        name = service.name.strip()
        
        if product and version:
            queries.append((f"{product} {version}", "HIGH"))
            queries.append((f"{product} {version.split('.')[0]}", "MEDIUM"))
        
        if product:
            queries.append((product, "MEDIUM"))
        
        if name and not product:
            queries.append((name, "LOW"))
        
        return queries
