import socket
import ssl
import datetime
from typing import List
from scanner.discovery import ServiceInfo
from .base import ValidationResult

class SslValidator:
    def check(self, service: ServiceInfo) -> List[ValidationResult]:
        results = []
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((service.host, service.port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=service.host) as ssock:
                    cert = ssock.getpeercert()
                    version = ssock.version()
                    cipher = ssock.cipher()
                    
                    not_after = cert.get("notAfter")
                    if not_after:
                        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        days = (expiry - datetime.datetime.utcnow()).days
                        if days < 0:
                            results.append(ValidationResult(
                                name="Expired SSL Certificate",
                                description="TLS certificate has expired",
                                severity="HIGH",
                                passed=False,
                                details=f"Expired {abs(days)} days ago",
                                remediation="Renew certificate immediately"
                            ))
                        elif days < 30:
                            results.append(ValidationResult(
                                name="Certificate Expiring Soon",
                                description="TLS certificate expires within 30 days",
                                severity="MEDIUM",
                                passed=False,
                                details=f"Expires in {days} days",
                                remediation="Renew certificate"
                            ))
                    
                    if version in ("TLSv1", "TLSv1.1"):
                        results.append(ValidationResult(
                            name=f"Weak TLS Version ({version})",
                            description="Deprecated TLS version supported",
                            severity="HIGH",
                            passed=False,
                            details=f"Negotiated {version}",
                            remediation="Disable TLS 1.0/1.1, enforce TLS 1.2+"
                        ))
                    
                    cipher_name = cipher[0] if cipher else ""
                    weak = ["RC4", "DES", "3DES", "MD5", "NULL", "EXPORT"]
                    if any(w in cipher_name.upper() for w in weak):
                        results.append(ValidationResult(
                            name="Weak Cipher Suite",
                            description="Server negotiates weak encryption",
                            severity="HIGH",
                            passed=False,
                            details=f"Cipher: {cipher_name}",
                            remediation="Disable RC4, DES, 3DES, EXPORT ciphers"
                        ))
        except Exception:
            pass
        
        return results
