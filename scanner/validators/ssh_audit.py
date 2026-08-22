import socket
from typing import List
from scanner.discovery import ServiceInfo
from .base import ValidationResult

class SshValidator:
    def check(self, service: ServiceInfo) -> List[ValidationResult]:
        results = []
        
        try:
            sock = socket.create_connection((service.host, service.port), timeout=10)
            banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
            sock.close()
            
            if "ssh" not in banner.lower():
                return results
            
            old_versions = ["OpenSSH_4.", "OpenSSH_5.", "OpenSSH_6.0", "OpenSSH_6.1", "OpenSSH_6.2", "OpenSSH_6.3"]
            if any(v in banner for v in old_versions):
                results.append(ValidationResult(
                    name="Outdated SSH Version",
                    description="SSH server runs end-of-life version",
                    severity="HIGH",
                    passed=False,
                    details=f"Banner: {banner}",
                    remediation="Upgrade to OpenSSH 9.x"
                ))
            
            if "libssh" in banner.lower():
                results.append(ValidationResult(
                    name="LibSSH Detected",
                    description="libssh has historically had severe vulnerabilities",
                    severity="MEDIUM",
                    passed=False,
                    details=f"Banner: {banner}",
                    remediation="Ensure libssh is updated to latest patch"
                ))
        except Exception:
            pass
        
        return results
