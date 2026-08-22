import urllib.request
import urllib.error
import ssl
from typing import List
from scanner.discovery import ServiceInfo
from .base import ValidationResult

class HttpHeaderValidator:
    REQUIRED = {
        "X-Frame-Options": ("HIGH", "Clickjacking protection missing"),
        "X-Content-Type-Options": ("MEDIUM", "MIME-sniffing protection missing"),
        "Strict-Transport-Security": ("HIGH", "HSTS missing - MITM possible"),
        "Content-Security-Policy": ("MEDIUM", "CSP missing - XSS risk"),
    }
    
    def check(self, service: ServiceInfo) -> List[ValidationResult]:
        results = []
        schemes = ["http", "https"] if service.port == 443 else ["http"]
        
        for scheme in schemes:
            url = f"{scheme}://{service.host}:{service.port}/"
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                
                req = urllib.request.Request(url, method="HEAD")
                req.add_header("User-Agent", "SanKah-Scanner/1.0")
                
                resp = urllib.request.urlopen(req, timeout=10, context=ctx)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                
                for header, (severity, desc) in self.REQUIRED.items():
                    if header.lower() not in headers:
                        results.append(ValidationResult(
                            name=f"Missing {header}",
                            description=desc,
                            severity=severity,
                            passed=False,
                            details=f"HTTP {resp.status} response lacks {header}",
                            remediation=f"Add '{header}' header in server config"
                        ))
                
                server = headers.get("server", "")
                if server:
                    results.append(ValidationResult(
                        name="Server Header Disclosure",
                        description="Server banner reveals version info",
                        severity="LOW",
                        passed=False,
                        details=f"Server: {server}",
                        remediation="Hide or strip Server header"
                    ))
                
                break
            except Exception:
                continue
        
        return results
