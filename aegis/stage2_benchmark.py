import heapq
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from aegis.blue_agent import ASTPatchBackend, PatchBackend
from aegis.bypass import AdversarialBypassEngine
from aegis.loop import AdversarialRepairLoop
from aegis.red_agent import PoVStatus, RedAgent
from aegis.sandbox import SandboxRunner
from aegis.scanner import ASTSecurityScanner

TargetSpec = Tuple[str, str, str]  # (function_name, cwe_id, sink)

DEFAULT_SAFE_CONTROLS: Tuple[TargetSpec, ...] = (
    ("safe_find_user", "CWE-89", "*.execute"),
    ("safe_run_check", "CWE-78", "subprocess.run"),
    ("safe_eval_formula", "CWE-95", "eval"),
    ("safe_decode_session", "CWE-502", "pickle.loads"),
    ("safe_load_config", "CWE-502", "yaml.load"),
    ("safe_read_doc", "CWE-22", "open"),
)

DEFAULT_SHALLOW_TARGETS: Tuple[TargetSpec, ...] = (
    ("shallow_sqli_strip_or", "CWE-89", "*.execute"),
    ("shallow_cmdi_strip_semicolon_amp", "CWE-78", "subprocess.run"),
    ("shallow_eval_block_import", "CWE-95", "eval"),
    ("shallow_eval_empty_builtins", "CWE-95", "eval"),
    ("shallow_yaml_block_bang_python", "CWE-502", "yaml.load"),
    ("shallow_pickle_block_exec", "CWE-502", "pickle.loads"),
    ("shallow_path_single_replace", "CWE-22", "open"),
)


class StreamingMedian:
    """Dual-heap streaming median tracker (O(log n) update, O(1) query)."""

    def __init__(self) -> None:
        self._low: List[float] = []
        self._high: List[float] = []

    def add(self, value: float) -> None:
        heapq.heappush(self._low, -float(value))
        heapq.heappush(self._high, -heapq.heappop(self._low))
        if len(self._high) > len(self._low):
            heapq.heappush(self._low, -heapq.heappop(self._high))

    def median(self) -> float:
        if not self._low:
            return 0.0
        if len(self._low) > len(self._high):
            return -self._low[0]
        return (-self._low[0] + self._high[0]) / 2.0


@dataclass(frozen=True)
class TargetRepairMetric:
    function_name: str
    cwe_id: str
    converged: bool
    rounds_used: int
    bypasses_caught: int
    final_strategy: str
    line_edit_distance: int
    change_ratio: float
    elapsed_ms: float


@dataclass(frozen=True)
class Stage2BenchmarkReport:
    backend_name: str
    max_rounds: int
    # Red Agent PoV confirmation & safe control specificity
    pov_confirmed: int
    pov_total: int
    pov_confirmation_rate: float
    safe_pov_resisted: int
    safe_controls_total: int
    # Adversarial bypass defeat & safe control bypass resistance
    shallow_defeated: int
    shallow_total: int
    shallow_defeat_rate: float
    safe_bypass_resisted: int
    safe_bypass_resistance_rate: float
    # Multi-round Red-Blue repair convergence & patch minimality
    repair_total: int
    converged_count: int
    failed_count: int
    convergence_rate: float
    total_rounds_executed: int
    avg_rounds_to_converge: float
    total_bypasses_caught: int
    median_line_edit_distance: float
    mean_change_ratio: float
    median_repair_latency_ms: float
    per_cwe_converged: Dict[str, int]
    per_cwe_total: Dict[str, int]
    target_metrics: Tuple[TargetRepairMetric, ...]
    total_elapsed_ms: float


class Stage2BenchmarkEvaluator:
    """
    Evaluates Stage 2 Red-Blue Adversarial Repair performance:
    PoV confirmation, shallow-patch bypass defeat, safe-control resistance,
    multi-round convergence, and line-level patch minimality.
    """

    def __init__(
        self,
        backend: Optional[PatchBackend] = None,
        backend_name: str = "ast",
        max_rounds: int = 3,
        timeout_sec: float = 5.0,
        safe_controls: Sequence[TargetSpec] = DEFAULT_SAFE_CONTROLS,
        shallow_targets: Sequence[TargetSpec] = DEFAULT_SHALLOW_TARGETS,
        sandbox: Optional[SandboxRunner] = None,
    ) -> None:
        self.backend: PatchBackend = backend or ASTPatchBackend()
        self.backend_name = backend_name
        self.max_rounds = max_rounds
        self.timeout_sec = timeout_sec
        self.sandbox = sandbox
        self.safe_controls = tuple(safe_controls)
        self.shallow_targets = tuple(shallow_targets)

        self._scanner = ASTSecurityScanner()
        self._red_agent = RedAgent(timeout_sec=timeout_sec, sandbox=sandbox)
        self._bypass_engine = AdversarialBypassEngine(timeout_sec=timeout_sec, sandbox=sandbox)

    def evaluate_directory(
        self,
        samples_dir: Path,
        run_baseline_audits: bool = True,
    ) -> Stage2BenchmarkReport:
        t0 = time.perf_counter()
        pov_file = samples_dir / "pov_targets.py"
        shallow_file = samples_dir / "shallow_patches.py"

        if not pov_file.is_file():
            raise FileNotFoundError(f"Required Stage 2 target file missing: {pov_file}")
        if run_baseline_audits and not shallow_file.is_file():
            raise FileNotFoundError(f"Required Stage 2 shallow-patch file missing: {shallow_file}")

        pov_confirmed = 0
        pov_total = 0
        safe_pov_resisted = 0
        safe_controls_total = 0
        shallow_defeated = 0
        shallow_total = 0
        safe_bypass_resisted = 0

        if run_baseline_audits:
            # 1. Red Agent baseline PoV confirmation on vulnerable targets
            findings = self._scanner.scan_file(pov_file)
            pov_results = self._red_agent.verify_findings(pov_file, findings)
            pov_total = len(pov_results)
            pov_confirmed = sum(1 for r in pov_results if r.status == PoVStatus.CONFIRMED)

            # 2. Safe control baseline PoV + bypass resistance
            safe_controls_total = len(self.safe_controls)
            for fn_name, cwe_id, sink in self.safe_controls:
                pov_check = self._red_agent.verify_function(pov_file, fn_name, cwe_id, sink=sink)
                if pov_check.status == PoVStatus.NOT_EXPLOITABLE:
                    safe_pov_resisted += 1
                bypass_check = self._bypass_engine.test_function(
                    pov_file, fn_name, cwe_id, sink=sink, stop_on_first_bypass=False
                )
                if not bypass_check.is_bypassed and bypass_check.errors == 0:
                    safe_bypass_resisted += 1

            # 3. Shallow patch defeat rate via Adversarial Bypass Engine
            shallow_total = len(self.shallow_targets)
            for fn_name, cwe_id, sink in self.shallow_targets:
                suite = self._bypass_engine.test_function(
                    shallow_file, fn_name, cwe_id, sink=sink, stop_on_first_bypass=True
                )
                if suite.is_bypassed:
                    shallow_defeated += 1

        # 4. Multi-round Red-Blue Adversarial Repair Loop evaluation
        loop = AdversarialRepairLoop(
            backend=self.backend,
            max_rounds=self.max_rounds,
            timeout_sec=self.timeout_sec,
            sandbox=self.sandbox,
        )
        loop_report = loop.run_file(pov_file)

        edit_dist_tracker = StreamingMedian()
        latency_tracker = StreamingMedian()
        change_ratios: List[float] = []
        converged_rounds: List[int] = []
        per_cwe_conv: Counter[str] = Counter()
        per_cwe_tot: Counter[str] = Counter()
        metrics: List[TargetRepairMetric] = []

        for item in loop_report.results:
            per_cwe_tot[item.cwe_id] += 1
            latency_tracker.add(item.elapsed_ms)
            if item.converged:
                per_cwe_conv[item.cwe_id] += 1
                edit_dist_tracker.add(item.line_edit_distance)
                change_ratios.append(item.change_ratio)
                converged_rounds.append(item.rounds_used)

            metrics.append(
                TargetRepairMetric(
                    function_name=item.function_name,
                    cwe_id=item.cwe_id,
                    converged=item.converged,
                    rounds_used=item.rounds_used,
                    bypasses_caught=item.total_bypasses_caught,
                    final_strategy=item.final_strategy,
                    line_edit_distance=item.line_edit_distance,
                    change_ratio=item.change_ratio,
                    elapsed_ms=item.elapsed_ms,
                )
            )

        pov_rate = (pov_confirmed / pov_total) if pov_total > 0 else 1.0
        shallow_rate = (shallow_defeated / shallow_total) if shallow_total > 0 else 1.0
        safe_bypass_rate = (
            safe_bypass_resisted / safe_controls_total if safe_controls_total > 0 else 1.0
        )
        conv_rate = (
            loop_report.converged_count / loop_report.total_findings
            if loop_report.total_findings > 0
            else 0.0
        )
        avg_rounds = (
            sum(converged_rounds) / len(converged_rounds) if converged_rounds else 0.0
        )
        mean_ratio = (
            sum(change_ratios) / len(change_ratios) if change_ratios else 0.0
        )

        return Stage2BenchmarkReport(
            backend_name=self.backend_name,
            max_rounds=self.max_rounds,
            pov_confirmed=pov_confirmed,
            pov_total=pov_total,
            pov_confirmation_rate=pov_rate,
            safe_pov_resisted=safe_pov_resisted,
            safe_controls_total=safe_controls_total,
            shallow_defeated=shallow_defeated,
            shallow_total=shallow_total,
            shallow_defeat_rate=shallow_rate,
            safe_bypass_resisted=safe_bypass_resisted,
            safe_bypass_resistance_rate=safe_bypass_rate,
            repair_total=loop_report.total_findings,
            converged_count=loop_report.converged_count,
            failed_count=loop_report.failed_count,
            convergence_rate=conv_rate,
            total_rounds_executed=loop_report.total_rounds_executed,
            avg_rounds_to_converge=avg_rounds,
            total_bypasses_caught=loop_report.total_bypasses_caught,
            median_line_edit_distance=edit_dist_tracker.median(),
            mean_change_ratio=mean_ratio,
            median_repair_latency_ms=latency_tracker.median(),
            per_cwe_converged=dict(sorted(per_cwe_conv.items())),
            per_cwe_total=dict(sorted(per_cwe_tot.items())),
            target_metrics=tuple(metrics),
            total_elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )


def render_markdown_scorecard(report: Stage2BenchmarkReport) -> str:
    """Generates a deterministic GitHub-compatible Markdown scorecard for Stage 2 results."""
    lines = [
        "# Aegis Stage 2 Adversarial Repair Scorecard",
        "",
        f"- **Backend:** `{report.backend_name}` (max rounds: `{report.max_rounds}`)",
        f"- **Total Runtime:** `{report.total_elapsed_ms:.1f} ms`",
        "",
        "## Core Metrics",
        "",
        "| Metric | Result | Rate |",
        "| :--- | :--- | :--- |",
        f"| Red Agent PoV Confirmation | {report.pov_confirmed}/{report.pov_total} | {report.pov_confirmation_rate:.1%} |",
        f"| Shallow Patch Bypass Defeat | {report.shallow_defeated}/{report.shallow_total} | {report.shallow_defeat_rate:.1%} |",
        f"| Safe Control Bypass Resistance | {report.safe_bypass_resisted}/{report.safe_controls_total} | {report.safe_bypass_resistance_rate:.1%} |",
        f"| Multi-Round Repair Convergence | {report.converged_count}/{report.repair_total} | {report.convergence_rate:.1%} |",
        f"| Avg Rounds to Converge | {report.avg_rounds_to_converge:.2f} | {report.total_rounds_executed} total rounds |",
        f"| Mid-Loop Bypasses Caught | {report.total_bypasses_caught} | - |",
        f"| Median Line Edit Distance | {report.median_line_edit_distance:.1f} lines | {report.mean_change_ratio:.1%} mean diff ratio |",
        f"| Median Per-Target Repair Latency | {report.median_repair_latency_ms:.1f} ms | - |",
        "",
        "## Per-Target Repair Breakdown",
        "",
        "| Function | CWE | Status | Rounds | Bypasses Caught | Final Strategy | Edit Dist |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for m in report.target_metrics:
        status = "CONVERGED" if m.converged else "FAILED"
        lines.append(
            f"| `{m.function_name}` | `{m.cwe_id}` | {status} | {m.rounds_used} | "
            f"{m.bypasses_caught} | `{m.final_strategy}` | {m.line_edit_distance} |"
        )
    lines.append("")
    return "\n".join(lines)