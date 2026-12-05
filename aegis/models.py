import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Tuple


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    def to_sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True)
class TaintStep:
    line: int
    col: int
    message: str


@dataclass(frozen=True)
class VulnerabilityFinding:
    rule_id: str
    cwe_id: str
    title: str
    severity: Severity
    file_path: str
    line: int
    col: int
    end_line: int
    sink: str
    code_snippet: str
    description: str
    remediation: str
    fingerprint: str
    is_tainted: bool = False
    taint_trace: Tuple[TaintStep, ...] = ()

    @staticmethod
    def compute_fingerprint(rule_id: str, file_path: str, sink: str, code_snippet: str) -> str:
        normalized = " ".join(code_snippet.strip().split())
        payload = f"{rule_id}|{file_path}|{sink}|{normalized}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:32]