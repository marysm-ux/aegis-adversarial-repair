import json
from pathlib import Path

from aegis.cli import main as cli_main
from aegis.red_agent import PoVStatus, RedAgent
from aegis.scanner import ASTSecurityScanner

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples"
POV_TARGETS = SAMPLES_DIR / "pov_targets.py"
TAINT_SAMPLES = SAMPLES_DIR / "taint_samples.py"
SAMPLE_APP = SAMPLES_DIR / "sample_app.py"


def test_red_agent_confirms_all_six_exploitable_pov_targets() -> None:
    findings = ASTSecurityScanner().scan_file(POV_TARGETS)
    assert len(findings) == 6

    results = RedAgent(timeout_sec=5.0).verify_findings(POV_TARGETS, findings)
    assert len(results) == 6
    for res in results:
        assert res.status == PoVStatus.CONFIRMED, f"{res.function_name} failed PoV: {res.evidence}"

    confirmed_cwes = {r.cwe_id for r in results}
    assert confirmed_cwes == {"CWE-89", "CWE-78", "CWE-95", "CWE-502", "CWE-22"}


def test_red_agent_proves_all_six_safe_controls_resist_exploits() -> None:
    agent = RedAgent(timeout_sec=5.0)
    safe_cases = [
        ("safe_find_user", "CWE-89", "*.execute"),
        ("safe_run_check", "CWE-78", "subprocess.run"),
        ("safe_eval_formula", "CWE-95", "eval"),
        ("safe_decode_session", "CWE-502", "pickle.loads"),
        ("safe_load_config", "CWE-502", "yaml.load"),
        ("safe_read_doc", "CWE-22", "open"),
    ]
    for fn_name, cwe_id, sink in safe_cases:
        res = agent.verify_function(
            target_file=POV_TARGETS,
            function_name=fn_name,
            cwe_id=cwe_id,
            sink=sink,
        )
        assert res.status == PoVStatus.NOT_EXPLOITABLE, f"{fn_name} should resist PoV: {res.evidence}"


def test_red_agent_chains_stage1_multihop_taint_finding_to_confirmed_pov() -> None:
    findings = [
        f for f in ASTSecurityScanner().scan_file(TAINT_SAMPLES) if f.cwe_id == "CWE-89"
    ]
    assert len(findings) == 1
    results = RedAgent(timeout_sec=5.0).verify_findings(TAINT_SAMPLES, findings)
    assert len(results) == 1
    assert results[0].function_name == "vuln_multihop_sqli"
    assert results[0].status == PoVStatus.CONFIRMED


def test_red_agent_marks_module_level_secret_as_unsupported() -> None:
    secret_findings = [
        f for f in ASTSecurityScanner().scan_file(SAMPLE_APP) if f.cwe_id == "CWE-798"
    ]
    assert len(secret_findings) == 1
    results = RedAgent(timeout_sec=5.0).verify_findings(SAMPLE_APP, secret_findings)
    assert results[0].status == PoVStatus.UNSUPPORTED
    assert results[0].function_name == "<module>"


def test_red_agent_enforces_subprocess_timeout_on_hanging_target(tmp_path: Path) -> None:
    hanging_file = tmp_path / "hang.py"
    hanging_file.write_text(
        "def hang_eval(expr: str):\n    while True:\n        pass\n",
        encoding="utf-8",
    )
    res = RedAgent(timeout_sec=0.5).verify_function(
        target_file=hanging_file,
        function_name="hang_eval",
        cwe_id="CWE-95",
        sink="eval",
    )
    assert res.status == PoVStatus.ERROR
    assert "timed out" in res.evidence.lower()


def test_red_agent_keeps_repo_working_directory_clean() -> None:
    cwd = Path.cwd()
    findings = ASTSecurityScanner().scan_file(POV_TARGETS)
    RedAgent(timeout_sec=5.0).verify_findings(POV_TARGETS, findings)
    for artifact in ("cmdi_pwned.txt", "eval_pwned.txt", "deser_pwned.txt", "secret_canary.txt", "trigger.py"):
        assert not (cwd / artifact).exists()


def test_cli_pov_subcommand_exports_json_and_enforces_exit_code(tmp_path: Path) -> None:
    out_json = tmp_path / "pov.json"
    assert cli_main(["pov", str(POV_TARGETS), "--json-out", str(out_json)]) == 0
    assert out_json.exists()

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["confirmed_exploits"] == 6
    assert payload["total_findings"] == 6

    assert cli_main(["pov", str(POV_TARGETS), "--fail-on-confirmed"]) == 1