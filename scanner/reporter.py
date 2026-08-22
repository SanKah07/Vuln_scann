import json
from datetime import datetime
from pathlib import Path
from typing import List, Optional
from jinja2 import Template
from rich.console import Console

from .matcher import VulnFinding
from .validators import ValidationResult

console = Console()

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>Vulnerability Scan Report</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 1200px; margin: 0 auto; padding: 20px; background: #f5f5f5; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }
        .summary { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }
        .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }
        .stat-number { font-size: 2em; font-weight: bold; color: #667eea; }
        .finding { background: white; margin-bottom: 15px; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); border-left: 4px solid #ddd; }
        .finding.critical { border-left-color: #dc2626; }
        .finding.high { border-left-color: #ea580c; }
        .finding.medium { border-left-color: #ca8a04; }
        .finding.low { border-left-color: #16a34a; }
        .finding.info { border-left-color: #3b82f6; }
        .badge { display: inline-block; padding: 4px 12px; border-radius: 12px; font-size: 0.85em; font-weight: 600; }
        .badge.critical { background: #fee2e2; color: #dc2626; }
        .badge.high { background: #ffedd5; color: #ea580c; }
        .badge.medium { background: #fef9c3; color: #ca8a04; }
        .badge.low { background: #dcfce7; color: #16a34a; }
        .badge.info { background: #dbeafe; color: #1d4ed8; }
        .service-info { color: #666; font-size: 0.9em; margin-bottom: 10px; }
        .description { color: #374151; line-height: 1.6; }
        .references { margin-top: 10px; font-size: 0.9em; }
        .references a { color: #667eea; }
        .remediation { background: #f0fdf4; padding: 10px; border-radius: 6px; margin-top: 8px; font-size: 0.9em; color: #166534; }
        h2 { margin-top: 40px; color: #1f2937; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Network Vulnerability Scan Report</h1>
        <p>Generated on {{ timestamp }}</p>
        <p>Target: {{ target }}</p>
    </div>
    
    <div class="summary">
        <div class="stat-card">
            <div class="stat-number">{{ total_findings }}</div>
            <div>CVE Findings</div>
        </div>
        <div class="stat-card">
            <div class="stat-number" style="color: #dc2626;">{{ critical_count }}</div>
            <div>Critical</div>
        </div>
        <div class="stat-card">
            <div class="stat-number" style="color: #ea580c;">{{ high_count }}</div>
            <div>High</div>
        </div>
        <div class="stat-card">
            <div class="stat-number" style="color: #16a34a;">{{ validation_count }}</div>
            <div>Validated Issues</div>
        </div>
    </div>
    
    <h2>CVE Findings</h2>
    {% for finding in findings %}
    <div class="finding {{ finding.cve.severity.lower() }}">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <h3 style="margin: 0;">{{ finding.cve.cve_id }}</h3>
            <span class="badge {{ finding.cve.severity.lower() }}">
                {{ finding.cve.severity }} ({{ finding.cve.cvss_score }})
            </span>
        </div>
        <div class="service-info">
            📍 {{ finding.service.host }}:{{ finding.service.port }} | 
            🔧 {{ finding.service.product }} {{ finding.service.version }} | 
            🎯 Confidence: {{ finding.confidence }}
        </div>
        <div class="description">{{ finding.cve.description }}</div>
        {% if finding.cve.references %}
        <div class="references">
            <strong>References:</strong><br>
            {% for ref in finding.cve.references[:3] %}
            <a href="{{ ref }}" target="_blank">{{ ref }}</a><br>
            {% endfor %}
        </div>
        {% endif %}
    </div>
    {% endfor %}
    
    <h2>Configuration & Validation Audit</h2>
    {% for v in validations %}
    <div class="finding {{ v.severity.lower() }}">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <h3 style="margin: 0;">{{ v.name }}</h3>
            <span class="badge {{ v.severity.lower() }}">{{ v.severity }}</span>
        </div>
        <div class="description">{{ v.description }}</div>
        <div class="description"><strong>Details:</strong> {{ v.details }}</div>
        {% if v.remediation %}
        <div class="remediation"><strong>Fix:</strong> {{ v.remediation }}</div>
        {% endif %}
    </div>
    {% endfor %}
</body>
</html>
"""

class Reporter:
    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def generate_json(self, findings: List[VulnFinding], target: str, validations: Optional[List[ValidationResult]] = None) -> str:
        report = {
            "scan_metadata": {
                "target": target,
                "timestamp": datetime.now().isoformat(),
                "total_cves": len(findings),
                "total_validations": len(validations) if validations else 0
            },
            "findings": [],
            "validations": []
        }
        
        for f in findings:
            report["findings"].append({
                "host": f.service.host,
                "port": f.service.port,
                "service": f.service.name,
                "product": f.service.product,
                "version": f.service.version,
                "cve_id": f.cve.cve_id,
                "severity": f.cve.severity,
                "cvss_score": f.cve.cvss_score,
                "description": f.cve.description,
                "confidence": f.confidence,
                "references": f.cve.references[:3]
            })
        
        if validations:
            for v in validations:
                report["validations"].append({
                    "name": v.name,
                    "description": v.description,
                    "severity": v.severity,
                    "passed": v.passed,
                    "details": v.details,
                    "remediation": v.remediation
                })
        
        filepath = self.output_dir / f"scan_{target.replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filepath, "w") as f:
            json.dump(report, f, indent=2)
        
        console.print(f"[green]📄 JSON report saved: {filepath}[/green]")
        return str(filepath)
    
    def generate_html(self, findings: List[VulnFinding], target: str, validations: Optional[List[ValidationResult]] = None) -> str:
        template = Template(HTML_TEMPLATE)
        
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in findings:
            sev = f.cve.severity.upper()
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        html = template.render(
            findings=findings,
            validations=validations or [],
            target=target,
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            total_findings=len(findings),
            critical_count=severity_counts["CRITICAL"],
            high_count=severity_counts["HIGH"],
            medium_count=severity_counts["MEDIUM"],
            validation_count=len(validations) if validations else 0
        )
        
        filepath = self.output_dir / f"scan_{target.replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        with open(filepath, "w") as f:
            f.write(html)
        
        console.print(f"[green]🌐 HTML report saved: {filepath}[/green]")
        return str(filepath)
