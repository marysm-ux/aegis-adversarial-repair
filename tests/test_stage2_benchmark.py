import json
import math
from pathlib import Path
from typing import Optional

import pytest

from aegis.blue_agent import ASTPatchBackend, PatchProposal
from aegis.cli import main as cli_main
from aegis.llm_backend import AdversarialDemoBackend
from aegis.models import VulnerabilityFinding
from aegis.slicer import CodeSlice
from aegis.stage2_benchmark import (
    Stage2BenchmarkEvaluator,
    Stage2BenchmarkReport,
    StreamingMedian,
    TargetRepairMetric,
    render_markdown_scorecard,
)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "benchmarks" / "vulnerable_samples"


def test_streaming_median_dual_heap_odd_even_and_empty() -> None:
    sm = StreamingMedian()
    assert sm.median() == 0.0

    for val, expected in [(10, 10.0), (2, 6.0), (8, 8.0), (4, 6.0), (100, 8.0)]:
        sm.add(val)
        assert math.isclose(sm.median(), expected, rel_tol=1e-9)


def test_stage2_benchmark_full_audit_with_ast_backend() -> None:
    evaluator = Stage2BenchmarkEvaluator(
        backend=ASTPatchBackend(),
        backend_name="ast",
        max_rounds=3,
        timeout_sec=5.0,
    )
    report = evaluator.evaluate_directory(SAMPLES_DIR, run_baseline_audits=True)

    assert report.pov_confirmed == report.pov_total == 6
    assert math.isclose(report.pov_confirmation_rate, 1.0)
    assert report.shallow_defeated == report.shallow_total == 7
    assert math.isclose(report.shallow_defeat_rate, 1.0)
    assert report.safe_pov_resisted == report.safe_controls_total == 6
    assert report.safe_bypass_resisted == report.safe_controls_total == 6
    assert math.isclose(report.safe_bypass_resistance_rate, 1.0)

    assert report.converged_count == report.repair_total == 6
    assert report.failed_count == 0
    assert math.isclose(report.convergence_rate, 1.0)
    assert math.isclose(report.avg_rounds_to_converge, 1.0)
    assert report.median_line_edit_distance >= 1.0
    assert 0.0 < report.mean_change_ratio < 0.35
    assert report.median_repair_latency_ms > 0.0


def test_stage2_benchmark_demo_adversarial_measures_self_healing_rounds() -> None:
    evaluator = Stage2BenchmarkEvaluator(
        backend=AdversarialDemoBackend(),
        backend_name="demo-adversarial",
        max_rounds=3,
        timeout_sec=5.0,
    )
    report = evaluator.evaluate_directory(SAMPLES_DIR, run_baseline_audits=False)

    assert report.converged_count == report.repair_total == 6
    assert report.failed_count == 0
    assert math.isclose(report.convergence_rate, 1.0)
    assert math.isclose(report.avg_rounds_to_converge, 2.0)
    assert report.total_rounds_executed == 12
    assert report.total_bypasses_caught >= 6
    assert set(report.per_cwe_converged.keys()) == {"CWE-22", "CWE-78", "CWE-89", "CWE-95", "CWE-502"}


def test_stage2_benchmark_fails_when_stubborn_backend_cannot_converge(tmp_path: Path) -> None:
    (tmp_path / "pov_targets.py").write_text(
        "def vuln_eval_formula(expression: str):\n    return eval(expression)\n",
        encoding="utf-8",
    )

    class _StubbornBackend:
        def propose_patch(
            self,
            function_source: str,
            finding: VulnerabilityFinding,
            sanitized_slice: CodeSlice,
            feedback: Optional[str] = None,
        ) -> Optional[PatchProposal]:
            return PatchProposal(
                patched_function_source=(
                    'def vuln_eval_formula(expression: str):\n'
                    '    return eval(expression, {"__builtins__": {}})\n'
                ),
                required_imports=(),
                strategy="stubborn_empty_builtins",
                rationale="Refuses to use ast.literal_eval.",
            )

    evaluator = Stage2BenchmarkEvaluator(
        backend=_StubbornBackend(),
        backend_name="stubborn",
        max_rounds=2,
        timeout_sec=5.0,
    )
    report = evaluator.evaluate_directory(tmp_path, run_baseline_audits=False)
    assert report.repair_total == 1
    assert report.converged_count == 0
    assert report.failed_count == 1
    assert report.convergence_rate == 0.0
    assert report.total_bypasses_caught >= 2


def test_stage2_benchmark_raises_for_missing_sample_files(tmp_path: Path) -> None:
    evaluator = Stage2BenchmarkEvaluator()
    with pytest.raises(FileNotFoundError):
        evaluator.evaluate_directory(tmp_path, run_baseline_audits=True)


def test_markdown_scorecard_renders_metrics_and_target_rows() -> None:
    synthetic = Stage2BenchmarkReport(
        backend_name="demo-adversarial",
        max_rounds=3,
        pov_confirmed=6,
        pov_total=6,
        pov_confirmation_rate=1.0,
        safe_pov_resisted=6,
        safe_controls_total=6,
        shallow_defeated=7,
        shallow_total=7,
        shallow_defeat_rate=1.0,
        safe_bypass_resisted=6,
        safe_bypass_resistance_rate=1.0,
        repair_total=1,
        converged_count=1,
        failed_count=0,
        convergence_rate=1.0,
        total_rounds_executed=2,
        avg_rounds_to_converge=2.0,
        total_bypasses_caught=1,
        median_line_edit_distance=3.0,
        mean_change_ratio=0.05,
        median_repair_latency_ms=420.0,
        per_cwe_converged={"CWE-89": 1},
        per_cwe_total={"CWE-89": 1},
        target_metrics=(
            TargetRepairMetric(
                function_name="vuln_find_user",
                cwe_id="CWE-89",
                converged=True,
                rounds_used=2,
                bypasses_caught=1,
                final_strategy="sql_parameterization",
                line_edit_distance=3,
                change_ratio=0.05,
                elapsed_ms=420.0,
            ),
        ),
        total_elapsed_ms=1500.0,
    )
    md = render_markdown_scorecard(synthetic)
    assert "# Aegis Stage 2 Adversarial Repair Scorecard" in md
    assert "| Red Agent PoV Confirmation | 6/6 | 100.0% |" in md
    assert "| Shallow Patch Bypass Defeat | 7/7 | 100.0% |" in md
    assert "| `vuln_find_user` | `CWE-89` | CONVERGED | 2 | 1 | `sql_parameterization` | 3 |" in md


def test_cli_benchmark_stage2_exports_json_and_markdown(tmp_path: Path) -> None:
    out_json = tmp_path / "stage2.json"
    out_md = tmp_path / "stage2.md"

    exit_code = cli_main(
        [
            "benchmark-stage2",
            str(SAMPLES_DIR),
            "--backend",
            "ast",
            "--min-convergence",
            "0.99",
            "--json-out",
            str(out_json),
            "--md-out",
            str(out_md),
        ]
    )
    assert exit_code == 0
    assert out_json.exists() and out_md.exists()

    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["converged_count"] == 6
    assert data["shallow_defeated"] == 7
    assert "Aegis Stage 2 Adversarial Repair Scorecard" in out_md.read_text(encoding="utf-8")