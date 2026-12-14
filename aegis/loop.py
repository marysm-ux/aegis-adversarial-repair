import difflib
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

from aegis.blue_agent import BlueAgent, PatchBackend, PatchStatus
from aegis.callgraph import CallGraphBuilder
from aegis.models import VulnerabilityFinding
from aegis.red_agent import PoVStatus
from aegis.sandbox import SandboxRunner
from aegis.scanner import ASTSecurityScanner


@dataclass(frozen=True)
class RoundTrace:
    round_num: int
    strategy: str
    status: PatchStatus
    static_findings_after: int
    pov_after: PoVStatus
    bypasses_found: int
    bypass_mutations_tested: int
    feedback_generated: str
    line_edit_distance: int
    elapsed_ms: float


@dataclass(frozen=True)
class LoopFindingResult:
    rule_id: str
    cwe_id: str
    file_path: str
    function_name: str
    converged: bool
    rounds_used: int
    max_rounds: int
    final_status: PatchStatus
    final_strategy: str
    final_unified_diff: str
    line_edit_distance: int
    change_ratio: float
    asi01_alerts_neutralized: int
    total_bypasses_caught: int
    round_history: Tuple[RoundTrace, ...]
    patched_source: str
    elapsed_ms: float


@dataclass(frozen=True)
class AdversarialLoopReport:
    file_path: str
    max_rounds: int
    total_findings: int
    converged_count: int
    failed_count: int
    unsupported_count: int
    total_rounds_executed: int
    total_bypasses_caught: int
    asi01_alerts_neutralized: int
    combined_unified_diff: str
    final_source: str
    results: Tuple[LoopFindingResult, ...]
    elapsed_ms: float


class AdversarialRepairLoop:
    """
    Stage 2 Multi-Round Red-Blue Convergence Loop:
    Iteratively runs Blue Agent synthesis against Stage 1 static rescan, baseline Red Agent
    PoVs, and Adversarial Bypass Mutations—feeding exact bypass failures into the next round
    until every gate passes or `max_rounds` is exhausted.
    """

    def __init__(
        self,
        backend: Optional[PatchBackend] = None,
        max_rounds: int = 3,
        timeout_sec: float = 5.0,
        sandbox: Optional[SandboxRunner] = None,
    ) -> None:
        if max_rounds < 1:
            raise ValueError("max_rounds must be >= 1")
        self.max_rounds = max_rounds
        self._scanner = ASTSecurityScanner()
        self._blue_agent = BlueAgent(
            backend=backend,
            timeout_sec=timeout_sec,
            enable_bypass_check=True,
            sandbox=sandbox,
        )

    def run_finding(
        self,
        target_file: Path,
        finding: VulnerabilityFinding,
        source_override: Optional[str] = None,
    ) -> LoopFindingResult:
        t0 = time.perf_counter()
        resolved = target_file.resolve()
        base_source = (
            source_override.lstrip("\ufeff")
            if source_override is not None
            else resolved.read_text(encoding="utf-8-sig").lstrip("\ufeff")
        )

        round_history: List[RoundTrace] = []
        feedback_log: List[str] = []
        total_bypasses = 0
        last_res = None

        for round_num in range(1, self.max_rounds + 1):
            cumulative_feedback = (
                "\n".join(f"Round {i}: {msg}" for i, msg in enumerate(feedback_log, start=1))
                if feedback_log
                else None
            )

            res = self._blue_agent.repair_finding(
                target_file=resolved,
                finding=finding,
                source_override=base_source,
                feedback=cumulative_feedback,
            )
            last_res = res
            total_bypasses += res.bypasses_found

            if res.status == PatchStatus.VERIFIED:
                round_history.append(
                    RoundTrace(
                        round_num=round_num,
                        strategy=res.strategy,
                        status=res.status,
                        static_findings_after=res.static_findings_after,
                        pov_after=res.pov_after,
                        bypasses_found=res.bypasses_found,
                        bypass_mutations_tested=res.bypass_mutations_tested,
                        feedback_generated="",
                        line_edit_distance=res.line_edit_distance,
                        elapsed_ms=res.elapsed_ms,
                    )
                )
                break

            if res.status == PatchStatus.UNSUPPORTED:
                round_history.append(
                    RoundTrace(
                        round_num=round_num,
                        strategy=res.strategy,
                        status=res.status,
                        static_findings_after=res.static_findings_after,
                        pov_after=res.pov_after,
                        bypasses_found=res.bypasses_found,
                        bypass_mutations_tested=res.bypass_mutations_tested,
                        feedback_generated=res.rationale,
                        line_edit_distance=res.line_edit_distance,
                        elapsed_ms=res.elapsed_ms,
                    )
                )
                break

            round_feedback = res.error_detail or res.bypass_feedback or (
                f"Patch strategy '{res.strategy}' failed verification."
            )
            feedback_log.append(round_feedback)
            round_history.append(
                RoundTrace(
                    round_num=round_num,
                    strategy=res.strategy,
                    status=res.status,
                    static_findings_after=res.static_findings_after,
                    pov_after=res.pov_after,
                    bypasses_found=res.bypasses_found,
                    bypass_mutations_tested=res.bypass_mutations_tested,
                    feedback_generated=round_feedback,
                    line_edit_distance=res.line_edit_distance,
                    elapsed_ms=res.elapsed_ms,
                )
            )

        assert last_res is not None
        converged = last_res.status == PatchStatus.VERIFIED
        # Only commit verified patches; otherwise preserve original base_source
        committed_source = last_res.patched_source if converged else base_source

        return LoopFindingResult(
            rule_id=finding.rule_id,
            cwe_id=finding.cwe_id,
            file_path=finding.file_path,
            function_name=last_res.function_name,
            converged=converged,
            rounds_used=len(round_history),
            max_rounds=self.max_rounds,
            final_status=last_res.status,
            final_strategy=last_res.strategy,
            final_unified_diff=last_res.unified_diff if converged else "",
            line_edit_distance=last_res.line_edit_distance if converged else 0,
            change_ratio=last_res.change_ratio if converged else 0.0,
            asi01_alerts_neutralized=last_res.asi01_alerts_neutralized,
            total_bypasses_caught=total_bypasses,
            round_history=tuple(round_history),
            patched_source=committed_source,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def run_file(self, target_file: Path) -> AdversarialLoopReport:
        t0 = time.perf_counter()
        resolved = target_file.resolve()
        original_source = resolved.read_text(encoding="utf-8-sig").lstrip("\ufeff")
        initial_findings = self._scanner.scan_source(original_source, rel_path=resolved.name)

        working_source = original_source
        results: List[LoopFindingResult] = []
        processed_keys: Set[Tuple[Optional[str], str]] = set()
        orig_cg = CallGraphBuilder().build_from_source(original_source, filename=resolved.name)

        for initial_finding in initial_findings:
            target_fn = orig_cg.get_enclosing_function(initial_finding.line)
            key = (target_fn, initial_finding.cwe_id)
            if key in processed_keys:
                continue
            processed_keys.add(key)

            live_findings = self._scanner.scan_source(working_source, rel_path=resolved.name)
            live_cg = CallGraphBuilder().build_from_source(working_source, filename=resolved.name)
            matched = next(
                (
                    f
                    for f in live_findings
                    if f.cwe_id == initial_finding.cwe_id
                    and live_cg.get_enclosing_function(f.line) == target_fn
                ),
                initial_finding,
            )

            res = self.run_finding(resolved, matched, source_override=working_source)
            results.append(res)
            if res.converged:
                working_source = res.patched_source

        combined_diff = "".join(
            difflib.unified_diff(
                original_source.splitlines(keepends=True),
                working_source.splitlines(keepends=True),
                fromfile=f"a/{resolved.name}",
                tofile=f"b/{resolved.name}",
                n=2,
            )
        )

        converged_count = sum(1 for r in results if r.converged)
        unsupported_count = sum(1 for r in results if r.final_status == PatchStatus.UNSUPPORTED)
        failed_count = len(results) - converged_count - unsupported_count
        total_rounds = sum(r.rounds_used for r in results)
        total_bypasses = sum(r.total_bypasses_caught for r in results)
        total_asi01 = sum(r.asi01_alerts_neutralized for r in results)

        return AdversarialLoopReport(
            file_path=resolved.name,
            max_rounds=self.max_rounds,
            total_findings=len(results),
            converged_count=converged_count,
            failed_count=failed_count,
            unsupported_count=unsupported_count,
            total_rounds_executed=total_rounds,
            total_bypasses_caught=total_bypasses,
            asi01_alerts_neutralized=total_asi01,
            combined_unified_diff=combined_diff,
            final_source=working_source,
            results=tuple(results),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )