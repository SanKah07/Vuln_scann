from typing import List
from scanner.discovery import ServiceInfo
from scanner.validators import ValidationResult, HttpHeaderValidator, SslValidator, SshValidator

class ValidationEngine:
    def validate(self, services: List[ServiceInfo]) -> List[ValidationResult]:
        results = []
        
        http_ports = {80, 8080, 8000, 3000, 5000, 9000}
        ssl_ports = {443, 8443, 9443}
        ssh_ports = {22, 2222, 8022}
        
        for service in services:
            if service.state != "open":
                continue
            
            if service.port in ssl_ports or service.name in ("https", "ssl"):
                results.extend(SslValidator().check(service))
                results.extend(HttpHeaderValidator().check(service))
            elif service.port in http_ports or service.name in ("http", "http-proxy"):
                results.extend(HttpHeaderValidator().check(service))
            
            if service.port in ssh_ports or "ssh" in service.name.lower():
                results.extend(SshValidator().check(service))
        
        return results
