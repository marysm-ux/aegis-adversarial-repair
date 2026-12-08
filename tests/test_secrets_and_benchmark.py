import json
import math
from pathlib import Path

from aegis.benchmark import Stage1BenchmarkEvaluator
from aegis.cli import main as cli_main
from aegis.scanner import ASTSecurityScanner
from aegis.secrets import AhoCorasickMatcher, shannon_entropy

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples"
SECRETS_SAMPLE = SAMPLES_DIR / "secrets_entropy_samples.py"


def test_aho_corasick_matcher_detects_overlapping_prefixes() -> None:
    matcher = AhoCorasickMatcher(["aegis_sk_", "sk_", "vault_tok_"])
    hits = matcher.search("token=aegis_sk_12345;backup=vault_tok_999")
    matched = {pat for _, pat in hits}
    assert matched == {"aegis_sk_", "sk_", "vault_tok_"}


def test_shannon_entropy_math_invariants() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert math.isclose(shannon_entropy("ab"), 1.0, rel_tol=1e-9)
    assert shannon_entropy("X9kL2mP8qR4vW7nB1cD5fG3hJ6tY0zA") > 4.5


def test_secrets_entropy_benchmark_file_catches_all_three_signals() -> None:
    findings = ASTSecurityScanner().scan_file(SECRETS_SAMPLE)
    assert len(findings) == 3
    assert all(f.rule_id == "AEGIS-006" and f.cwe_id == "CWE-798" for f in findings)
    sinks = {f.sink for f in findings}
    assert "signature:SERVICE_CRED" in sinks
    assert "signature:vault_tok_" in sinks
    assert "entropy:opaque_val" in sinks


def test_annotated_assignment_and_deduplication_on_same_line() -> None:
    code = """
API_KEY: str = "aegis_sk_9fK3mP8xQ2vL7nR4wZ6tB1cD"
"""
    findings = ASTSecurityScanner().scan_source(code, rel_path="ann.py")
    # Keyword + signature + high entropy on one line must emit exactly ONE deduplicated finding
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-798"


def test_docstrings_and_urls_never_trigger_entropy_false_positives() -> None:
    code = '''
def helper() -> str:
    """X9kL2mP8qR4vW7nB1cD5fG3hJ6tY0zA"""
    url = "https://cdn.example.org/assets/X9kL2mP8qR4vW7nB1cD5fG3hJ6tY0zA"
    return url
'''
    assert ASTSecurityScanner().scan_source(code, rel_path="safe_doc.py") == []


def test_stage1_benchmark_evaluator_achieves_high_precision_and_recall() -> None:
    report = Stage1BenchmarkEvaluator().evaluate_directory(SAMPLES_DIR)
    assert report.files_evaluated == 5
    assert report.true_positives == 18
    assert report.false_positives == 0
    assert report.false_negatives == 0
    assert math.isclose(report.precision, 1.0, rel_tol=1e-9)
    assert math.isclose(report.recall, 1.0, rel_tol=1e-9)
    assert math.isclose(report.f1_score, 1.0, rel_tol=1e-9)
    assert report.safe_controls_passed == report.safe_controls_total == 21
    assert report.loc_per_sec > 0.0


def test_cli_benchmark_subcommand_exports_json_report(tmp_path: Path) -> None:
    out_file = tmp_path / "stage1_bench.json"
    exit_code = cli_main(
        ["benchmark", str(SAMPLES_DIR), "--json-out", str(out_file), "--min-f1", "0.99"]
    )
    assert exit_code == 0
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["true_positives"] == 18
    assert data["f1_score"] == 1.0