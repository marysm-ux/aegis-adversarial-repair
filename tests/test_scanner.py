import json
from pathlib import Path

from aegis.cli import main as cli_main
from aegis.models import Severity
from aegis.sarif import to_sarif_dict, write_sarif
from aegis.scanner import ASTSecurityScanner

SAMPLE_FILE = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples" / "sample_app.py"


def test_scanner_detects_all_six_cwe_classes_in_benchmark_sample() -> None:
    scanner = ASTSecurityScanner()
    findings = scanner.scan_file(SAMPLE_FILE)
    detected_cwes = {f.cwe_id for f in findings}

    assert detected_cwes == {"CWE-89", "CWE-78", "CWE-95", "CWE-502", "CWE-22", "CWE-798"}
    assert len(findings) == 8  # 1 SQLi, 2 CMDi (aliased os.system + sp.run), 1 eval, 2 deserial, 1 path, 1 secret


def test_scanner_zero_false_positives_on_safe_code() -> None:
    safe_source = '''
import ast
import os
import subprocess
import yaml

API_KEY = os.getenv("API_KEY")
TEST_PASSWORD = "changeme_placeholder"

def safe_ops(conn, user_id, payload, folder):
    conn.cursor().execute("SELECT * FROM users WHERE id = ?", (user_id,))
    subprocess.run(["ls", folder], shell=False, check=True)
    ast.literal_eval("[1, 2, 3]")
    yaml.safe_load(payload)
    yaml.load(payload, Loader=yaml.SafeLoader)
    with open("settings.json", "r", encoding="utf-8") as f:
        return f.read()
'''
    scanner = ASTSecurityScanner()
    assert scanner.scan_source(safe_source, rel_path="safe.py") == []


def test_aliased_imports_are_resolved() -> None:
    aliased_code = """
from pickle import loads as decode_obj
from subprocess import Popen as launch
decode_obj(b"abc")
launch("id", shell=True)
"""
    findings = ASTSecurityScanner().scan_source(aliased_code, rel_path="aliased.py")
    assert {f.cwe_id for f in findings} == {"CWE-502", "CWE-78"}


def test_sarif_2_1_0_structure_and_determinism(tmp_path: Path) -> None:
    findings = ASTSecurityScanner().scan_file(SAMPLE_FILE)
    doc_a = to_sarif_dict(findings)
    doc_b = to_sarif_dict(findings)

    assert doc_a == doc_b
    assert doc_a["version"] == "2.1.0"
    assert len(doc_a["runs"]) == 1

    run = doc_a["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 6
    assert len(run["results"]) == len(findings)

    for res in run["results"]:
        assert res["level"] in {"error", "warning", "note"}
        loc = res["locations"][0]["physicalLocation"]
        assert not Path(loc["artifactLocation"]["uri"]).is_absolute()
        assert loc["region"]["startLine"] >= 1
        assert len(res["partialFingerprints"]["primaryLocationLineHash"]) == 32

    sarif_file = write_sarif(findings, tmp_path / "out.sarif")
    parsed = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"


def test_cli_scan_exit_codes_and_sarif_export(tmp_path: Path) -> None:
    sarif_out = tmp_path / "results.sarif"
    assert cli_main(["scan", str(SAMPLE_FILE), "--sarif", str(sarif_out)]) == 0
    assert sarif_out.exists()
    assert cli_main(["scan", str(SAMPLE_FILE), "--fail-on-high"]) == 1