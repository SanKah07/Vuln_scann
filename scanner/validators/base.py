from dataclasses import dataclass
from typing import Optional

@dataclass
class ValidationResult:
    name: str
    description: str
    severity: str
    passed: bool
    details: str
    remediation: Optional[str] = None
