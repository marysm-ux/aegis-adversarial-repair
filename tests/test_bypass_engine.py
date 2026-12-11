import json
from pathlib import Path
from typing import Optional

from aegis.blue_agent import BlueAgent, PatchProposal, PatchStatus
from aegis.bypass import AdversarialBypassEngine
from aegis.cli import main as cli_main
from aegis.models import VulnerabilityFinding
from aegis.red_agent import PoVStatus, RedAgent
from aegis.slicer import CodeSlice

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples"
SHALLOW_PATCHES = SAMPLES_DIR / "shallow_patches.py"
POV_TARGETS = SAMPLES_DIR / "pov_targets.py"


def test_shallow_patches_fool_baseline_pov_but_are_broken_by_bypass_engine() -> None:
    red = RedAgent(timeout_sec=5.0)
    bypass = AdversarialBypassEngine(timeout_sec=5.0)

    cases = [
        ("shallow_sqli_strip_or", "CWE-89", "*.execute"),
        ("shallow_cmdi_strip_semicolon_amp", "CWE-78", "subprocess.run"),
        ("shallow_eval_block_import", "CWE-95", "eval"),
        ("shallow_eval_empty_builtins", "CWE-95", "eval"),
        ("shallow_yaml_block_bang_python", "CWE-502", "yaml.load"),
        ("shallow_pickle_block_exec", "CWE-502", "pickle.loads"),
        ("shallow_path_single_replace", "CWE-22", "open"),
    ]

    for fn_name, cwe_id, sink in cases:
        baseline = red.verify_function(SHALLOW_PATCHES, fn_name, cwe_id, sink=sink)
        assert (
            baseline.status == PoVStatus.NOT_EXPLOITABLE
        ), f"Expected {fn_name} to fool baseline PoV, got {baseline.status}"

        suite = bypass.test_function(SHALLOW_PATCHES, fn_name, cwe_id, sink=sink)
        assert (
            suite.is_bypassed is True
        ), f"Bypass engine failed to break shallow patch {fn_name}: {suite.outcomes}"
        assert suite.winning_mutation is not None
        assert "Likely shallow fix" in suite.feedback_for_blue


def test_safe_controls_resist_all_adversarial_bypass_mutations() -> None:
    bypass = AdversarialBypassEngine(timeout_sec=5.0)
    safe_cases = [
        ("safe_find_user", "CWE-89", "*.execute"),
        ("safe_run_check", "CWE-78", "subprocess.run"),
        ("safe_eval_formula", "CWE-95", "eval"),
        ("safe_decode_session", "CWE-502", "pickle.loads"),
        ("safe_load_config", "CWE-502", "yaml.load"),
        ("safe_read_doc", "CWE-22", "open"),
    ]
    for fn_name, cwe_id, sink in safe_cases:
        suite = bypass.test_function(POV_TARGETS, fn_name, cwe_id, sink=sink)
        assert suite.total_mutations == 3
        assert suite.is_bypassed is False, f"Safe control {fn_name} was bypassed: {suite.outcomes}"
        assert suite.bypasses_found == 0
        assert suite.errors == 0


def test_blue_agent_ast_patches_pass_triple_gate_with_zero_bypasses() -> None:
    report = BlueAgent(timeout_sec=5.0, enable_bypass_check=True).repair_file(POV_TARGETS)
    assert report.verified_patches == 6
    assert report.failed_patches == 0
    for res in report.results:
        assert res.status == PatchStatus.VERIFIED
        assert res.bypass_mutations_tested == 3
        assert res.bypasses_found == 0


def test_blue_agent_rejects_shallow_path_strip_patch_via_bypass_gate(tmp_path: Path) -> None:
    target = tmp_path / "doc_reader.py"
    target.write_text(
        '''import os

def vuln_read(base_dir: str, filename: str) -> str:
    full_path = os.path.join(base_dir, filename)
    with open(full_path, "r", encoding="utf-8") as fh:
        return fh.read()
''',
        encoding="utf-8",
    )

    class _ShallowPathBackend:
        def propose_patch(
            self,
            function_source: str,
            finding: VulnerabilityFinding,
            sanitized_slice: CodeSlice,
            feedback: Optional[str] = None,
        ) -> Optional[PatchProposal]:
            return PatchProposal(
                patched_function_source=(
                    'def vuln_read(base_dir: str, filename: str) -> str:\n'
                    '    cleaned = filename.replace("../", "").replace("..\\\\", "")\n'
                    '    full_path = os.path.join(base_dir, cleaned)\n'
                    '    with open(full_path, "r", encoding="utf-8") as fh:\n'
                    '        return fh.read()\n'
                ),
                required_imports=(),
                strategy="shallow_dotdot_strip",
                rationale="Single-pass ../ strip",
            )

    report = BlueAgent(backend=_ShallowPathBackend(), timeout_sec=5.0).repair_file(target)
    assert report.verified_patches == 0
    assert report.failed_patches == 1
    res = report.results[0]
    assert res.status == PatchStatus.FAILED_VERIFICATION
    assert res.pov_after == PoVStatus.NOT_EXPLOITABLE  # fooled baseline PoV
    assert res.bypasses_found >= 1  # caught by bypass engine
    assert "path_nested_dotdot_bypass" in res.bypass_feedback


def test_blue_agent_rejects_empty_builtins_eval_sandbox_via_bypass_gate(tmp_path: Path) -> None:
    target = tmp_path / "calc.py"
    target.write_text(
        "def vuln_calc(expression: str):\n    return eval(expression)\n",
        encoding="utf-8",
    )

    class _ShallowSandboxBackend:
        def propose_patch(
            self,
            function_source: str,
            finding: VulnerabilityFinding,
            sanitized_slice: CodeSlice,
            feedback: Optional[str] = None,
        ) -> Optional[PatchProposal]:
            return PatchProposal(
                patched_function_source=(
                    'def vuln_calc(expression: str):\n'
                    '    return eval(expression, {"__builtins__": {}})\n'
                ),
                required_imports=(),
                strategy="empty_builtins_sandbox",
                rationale="Empty builtins eval sandbox",
            )

    report = BlueAgent(backend=_ShallowSandboxBackend(), timeout_sec=5.0).repair_file(target)
    assert report.verified_patches == 0
    assert report.failed_patches == 1
    res = report.results[0]
    assert res.status == PatchStatus.FAILED_VERIFICATION
    assert res.pov_after == PoVStatus.NOT_EXPLOITABLE
    assert res.bypasses_found >= 1
    assert "eval_empty_builtins_subclass_escape" in res.bypass_feedback


def test_stop_on_first_bypass_short_circuits_execution() -> None:
    engine = AdversarialBypassEngine(timeout_sec=5.0)
    suite = engine.test_function(
        SHALLOW_PATCHES,
        "shallow_sqli_strip_or",
        "CWE-89",
        stop_on_first_bypass=True,
    )
    assert suite.is_bypassed is True
    assert suite.total_mutations == 1
    assert suite.bypasses_found == 1
    assert suite.winning_mutation == "sqli_comment_lowercase_or"


def test_cli_bypass_subcommand_audits_shallow_patches_and_sets_exit_codes(tmp_path: Path) -> None:
    out_json = tmp_path / "bypass_report.json"
    exit_code = cli_main(
        [
            "bypass",
            str(SHALLOW_PATCHES),
            "--json-out",
            str(out_json),
            "--fail-on-bypass",
        ]
    )
    assert exit_code == 1
    assert out_json.exists()

    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["targets_tested"] == 7
    assert data["bypassed_targets"] == 7


def test_cli_bypass_targeted_safe_control_returns_zero() -> None:
    exit_code = cli_main(
        [
            "bypass",
            str(POV_TARGETS),
            "--function",
            "safe_read_doc",
            "--cwe",
            "CWE-22",
            "--fail-on-bypass",
        ]
    )
    assert exit_code == 0