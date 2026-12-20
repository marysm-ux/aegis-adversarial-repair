import json
from pathlib import Path

from aegis.cli import main as cli_main
from aegis.llm_backend import AdversarialDemoBackend
from aegis.models import Severity, VulnerabilityFinding
from aegis.repo_audit import (
    PathPatternTrie,
    RepoAuditor,
    check_inline_suppression,
    load_ignore_patterns,
    render_audit_markdown,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MINI_APP_DIR = REPO_ROOT / "benchmarks" / "real_world_mini_app"
AEGIS_PKG_DIR = REPO_ROOT / "aegis"


def test_path_pattern_trie_handles_exact_wildcards_globstar_and_directories() -> None:
    trie = PathPatternTrie(
        [
            "# comment line",
            "generated/",
            "*.pyc",
            "docs/**/*.py",
            "legacy_broken.py",
        ]
    )
    assert trie.pattern_count == 4
    assert trie.matches("generated") is True
    assert trie.matches("generated/auto_stub.py") is True
    assert trie.matches("generated/deep/nested.py") is True
    assert trie.matches("pkg/mod.pyc") is True
    assert trie.matches("docs/examples/demo.py") is True
    assert trie.matches("docs/sub/a/b/demo.py") is True
    assert trie.matches("legacy_broken.py") is True
    assert trie.matches("sub/legacy_broken.py") is True

    assert trie.matches("db_service.py") is False
    assert trie.matches("src/generated_ok.py") is False


def test_load_ignore_patterns_parses_aegisignore_and_comments(tmp_path: Path) -> None:
    (tmp_path / ".aegisignore").write_text(
        "# ignore vendor\nvendor/\n*.bak.py\n",
        encoding="utf-8",
    )
    with_ignore = load_ignore_patterns(tmp_path, respect_ignore=True)
    without_ignore = load_ignore_patterns(tmp_path, respect_ignore=False)

    assert "vendor/" in with_ignore
    assert "*.bak.py" in with_ignore
    assert "vendor/" not in without_ignore
    assert ".git/" in without_ignore


def test_inline_suppression_supports_blanket_and_rule_specific_ignores() -> None:
    lines = [
        "def f(conn, u):",
        "    return conn.execute(f'SELECT * FROM t WHERE x={u}')  # aegis: ignore[CWE-89]",
        "    return eval(u)  # aegis: ignore",
        "    return eval(u)  # aegis: ignore[CWE-22]",
    ]

    def _make_finding(line: int, rule: str, cwe: str) -> VulnerabilityFinding:
        return VulnerabilityFinding(
            rule_id=rule,
            cwe_id=cwe,
            title="t",
            severity=Severity.HIGH,
            file_path="x.py",
            line=line,
            col=1,
            end_line=line,
            sink="s",
            code_snippet="",
            description="",
            remediation="",
            fingerprint="fp",
        )

    assert check_inline_suppression(lines, _make_finding(2, "AEGIS-001", "CWE-89")) is not None
    assert check_inline_suppression(lines, _make_finding(3, "AEGIS-003", "CWE-95")) is not None
    # Mismatched CWE suppression must NOT suppress the finding
    assert check_inline_suppression(lines, _make_finding(4, "AEGIS-003", "CWE-95")) is None


def test_repo_audit_on_real_world_mini_app_respects_aegisignore_and_suppressions() -> None:
    report = RepoAuditor(respect_ignore=True, verify_pov=False, auto_repair=False).audit_path(
        MINI_APP_DIR
    )
    assert report.files_scanned == 3  # db_service, doc_vault, plugin_loader
    assert report.files_ignored == 2  # generated/auto_stub.py + legacy_broken.py
    assert report.parse_error_count == 0
    assert report.total_findings == 3
    assert report.suppressed_count == 1
    assert set(report.findings_by_cwe.keys()) == {"CWE-89", "CWE-22", "CWE-502"}
    assert report.suppressed_findings[0].cwe_id == "CWE-89"


def test_repo_audit_without_ignore_captures_generated_finding_and_handles_syntax_error() -> None:
    report = RepoAuditor(respect_ignore=False, verify_pov=False, auto_repair=False).audit_path(
        MINI_APP_DIR
    )
    assert report.files_scanned == 4  # includes generated/auto_stub.py
    assert report.parse_error_count == 1  # legacy_broken.py caught cleanly without crashing
    assert report.parse_errors[0].file_path == "legacy_broken.py"
    assert "SyntaxError" in report.parse_errors[0].error
    assert report.total_findings == 4
    assert "CWE-95" in report.findings_by_cwe


def test_repo_audit_with_pov_and_auto_repair_confirms_and_heals_all_targets() -> None:
    report = RepoAuditor(
        respect_ignore=True,
        verify_pov=True,
        auto_repair=True,
        backend=AdversarialDemoBackend(),
        max_rounds=3,
        timeout_sec=5.0,
    ).audit_path(MINI_APP_DIR)

    assert report.total_findings == 3
    assert report.confirmed_exploits == 3
    assert report.repaired_count == 3
    assert report.repair_failed_count == 0
    assert report.suppressed_count == 1


def test_repo_audit_dogfooding_aegis_codebase_has_zero_parse_errors_and_zero_exploits() -> None:
    report = RepoAuditor(
        respect_ignore=True,
        verify_pov=True,
        auto_repair=False,
        timeout_sec=5.0,
    ).audit_path(AEGIS_PKG_DIR)

    assert report.files_scanned >= 14
    assert report.parse_error_count == 0
    assert report.confirmed_exploits == 0


def test_markdown_audit_report_renders_summary_hotspots_and_suppressions() -> None:
    report = RepoAuditor(respect_ignore=True, verify_pov=False).audit_path(MINI_APP_DIR)
    md = render_audit_markdown(report)

    assert "# Aegis Repository Security Audit Report" in md
    assert "| Active Findings | 3 |" in md
    assert "| Inline-Suppressed Findings | 1 |" in md
    assert "## File Hotspots" in md
    assert "## Inline-Suppressed Findings (Audit Trail)" in md
    assert "`db_service.py`" in md


def test_cli_audit_subcommand_exports_sarif_json_and_markdown(tmp_path: Path) -> None:
    sarif_out = tmp_path / "audit.sarif"
    json_out = tmp_path / "audit.json"
    md_out = tmp_path / "audit.md"

    code = cli_main(
        [
            "audit",
            str(MINI_APP_DIR),
            "--verify-pov",
            "--sarif",
            str(sarif_out),
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
            "--fail-on-high",
        ]
    )
    assert code == 1  # active HIGH/CRITICAL findings exist
    assert sarif_out.exists() and json_out.exists() and md_out.exists()

    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == 3

    json_data = json.loads(json_out.read_text(encoding="utf-8"))
    assert json_data["confirmed_exploits"] == 3
    assert json_data["suppressed_count"] == 1
    assert "Aegis Repository Security Audit Report" in md_out.read_text(encoding="utf-8")