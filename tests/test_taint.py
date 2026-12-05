from pathlib import Path

from aegis.sarif import to_sarif_dict
from aegis.scanner import ASTSecurityScanner

TAINT_SAMPLE = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples" / "taint_samples.py"


def test_taint_benchmark_catches_only_unsanitized_multihop_flows() -> None:
    findings = ASTSecurityScanner().scan_file(TAINT_SAMPLE)
    assert len(findings) == 3
    assert {f.cwe_id for f in findings} == {"CWE-89", "CWE-78", "CWE-22"}
    for f in findings:
        assert f.is_tainted is True
        assert len(f.taint_trace) >= 3


def test_cwe_specific_sanitizer_does_not_suppress_wrong_cwe() -> None:
    code = """
import shlex

def wrong_sanitizer_sqli(conn, username):
    quoted = shlex.quote(username)
    query = f"SELECT * FROM users WHERE name = '{quoted}'"
    conn.cursor().execute(query)
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="mismatch.py")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-89"
    assert findings[0].is_tainted is True


def test_branch_partial_sanitization_remains_vulnerable() -> None:
    code = """
import os
import shlex

def half_sanitized(host, strict):
    if strict:
        host = shlex.quote(host)
    os.system(f"ping -c 1 {host}")
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="branch.py")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-78"
    assert findings[0].is_tainted is True


def test_constant_only_dynamic_path_and_sql_produce_zero_false_positives() -> None:
    code = """
def static_helpers(conn):
    base = "/etc"
    cfg = base + "/hosts"
    with open(cfg, "r", encoding="utf-8") as fh:
        data = fh.read()
    table = "audit_log"
    query = f"SELECT count(*) FROM {table}"
    conn.cursor().execute(query)
    return data
"""
    assert ASTSecurityScanner().scan_source(code, rel_path="constants.py") == []


def test_external_taint_sources_without_function_params() -> None:
    code = """
import os
import sys

def cli_tool():
    target = sys.argv[1]
    os.system("ls " + target)
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="cli_tool.py")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-78"
    assert findings[0].is_tainted is True
    assert "sys.argv" in findings[0].taint_trace[0].message


def test_positive_is_relative_to_branch_suppresses_path_traversal() -> None:
    code = """
from pathlib import Path

def read_if_safe(filename: str) -> str:
    base = Path("/var/data").resolve()
    target = (base / filename).resolve()
    if target.is_relative_to(base):
        with open(target, "r", encoding="utf-8") as fh:
            return fh.read()
    return ""
"""
    assert ASTSecurityScanner().scan_source(code, rel_path="pos_guard.py") == []


def test_sarif_exports_codeflows_for_tainted_findings() -> None:
    findings = ASTSecurityScanner().scan_file(TAINT_SAMPLE)
    sarif = to_sarif_dict(findings)
    results = sarif["runs"][0]["results"]
    assert len(results) == 3

    for res in results:
        assert res["properties"]["tainted"] is True
        locations = res["codeFlows"][0]["threadFlows"][0]["locations"]
        assert len(locations) >= 3
        assert locations[0]["location"]["message"]["text"].startswith("Taint source:")