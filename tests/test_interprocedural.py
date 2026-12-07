from pathlib import Path

from aegis.scanner import ASTSecurityScanner

INTERPROC_SAMPLE = (
    Path(__file__).resolve().parent.parent
    / "benchmarks"
    / "vulnerable_samples"
    / "interprocedural_samples.py"
)


def test_interprocedural_benchmark_precision_and_recall() -> None:
    findings = ASTSecurityScanner().scan_file(INTERPROC_SAMPLE)
    # Expect exactly 3 findings:
    # 1. vuln_caller_from_helper_source (CWE-89 from zero-arg helper source)
    # 2. exec_raw_sql (CWE-89 sink definition)
    # 3. vuln_wrapper_sink_caller (CWE-89 cross-function wrapper sink call)
    assert len(findings) == 3
    assert all(f.cwe_id == "CWE-89" for f in findings)
    assert all(f.is_tainted for f in findings)

    sinks = {f.sink for f in findings}
    assert "*.execute" in sinks
    assert "exec_raw_sql->*.execute" in sinks


def test_helper_sanitizer_still_flags_mismatched_cwe() -> None:
    code = """
import shlex

def shell_clean(val: str) -> str:
    return shlex.quote(val)

def bad_sql(conn, username: str):
    cleaned = shell_clean(username)
    conn.cursor().execute(f"SELECT * FROM users WHERE name = '{cleaned}'")
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="wrong_helper.py")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-89"
    assert findings[0].is_tainted is True


def test_partial_return_path_sanitizer_in_helper_is_not_trusted() -> None:
    code = """
import os
import shlex

def maybe_quote(host: str, strict: bool) -> str:
    if strict:
        return shlex.quote(host)
    return host

def ping(host: str, strict: bool) -> int:
    target = maybe_quote(host, strict)
    return os.system(f"ping -c 1 {target}")
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="partial_helper.py")
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-78"


def test_two_hop_wrapper_sink_propagates_to_top_caller() -> None:
    code = """
import os

def low_exec(cmd: str) -> int:
    return os.system(cmd)

def mid_exec(cmd: str) -> int:
    return low_exec(cmd)

def top_vuln(user_arg: str) -> int:
    return mid_exec("echo " + user_arg)

def top_safe() -> int:
    return mid_exec("echo ok")
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="two_hop.py")
    sinks = {f.sink for f in findings}
    assert "os.system" in sinks
    assert "low_exec->os.system" in sinks
    assert "mid_exec->low_exec->os.system" in sinks
    # top_safe must produce zero findings
    assert len(findings) == 3


def test_keyword_argument_binding_through_helper_sanitizer() -> None:
    code = """
import os
import shlex

def build_cmd(prefix: str, target: str) -> str:
    return f"{prefix} {shlex.quote(target)}"

def run_safe(host: str) -> int:
    cmd = build_cmd(target=host, prefix="ping -c 1")
    return os.system(cmd)
"""
    assert ASTSecurityScanner().scan_source(code, rel_path="kwargs_safe.py") == []


def test_recursive_scc_terminates_cleanly_without_hanging() -> None:
    code = """
import os

def ping_a(host: str, depth: int) -> int:
    if depth <= 0:
        return os.system(f"ping -c 1 {host}")
    return ping_b(host, depth - 1)

def ping_b(host: str, depth: int) -> int:
    return ping_a(host, depth - 1)
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="recursive.py")
    assert any(f.cwe_id == "CWE-78" and f.is_tainted for f in findings)


def test_class_method_helper_sanitizer_suppresses_false_positive() -> None:
    code = """
import os
import shlex

class NetworkOps:
    def _clean(self, host: str) -> str:
        return shlex.quote(host)

    def safe_ping(self, host: str) -> int:
        return os.system(f"ping -c 1 {self._clean(host)}")
"""
    assert ASTSecurityScanner().scan_source(code, rel_path="method_safe.py") == []