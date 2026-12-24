import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from aegis import __version__
from aegis.benchmark import Stage1BenchmarkEvaluator
from aegis.blue_agent import ASTPatchBackend, BlueAgent, PatchBackend
from aegis.bypass import AdversarialBypassEngine, BypassSuiteReport
from aegis.callgraph import CallGraphBuilder
from aegis.llm_backend import AdversarialDemoBackend, FallbackPatchBackend, LLMPatchBackend
from aegis.loop import AdversarialRepairLoop
from aegis.models import Severity
from aegis.red_agent import PoVStatus, RedAgent
from aegis.sandbox import create_sandbox
from aegis.sarif import write_sarif
from aegis.scanner import ASTSecurityScanner
from aegis.slicer import VulnerableSliceExtractor
from aegis.stage2_benchmark import Stage2BenchmarkEvaluator, render_markdown_scorecard
from aegis.repo_audit import RepoAuditor, render_audit_markdown


def _build_backend(name: str) -> PatchBackend:
    if name == "ast":
        return ASTPatchBackend()
    if name == "demo-adversarial":
        return AdversarialDemoBackend()
    if name == "llm":
        return LLMPatchBackend()
    if name == "llm-fallback":
        return FallbackPatchBackend(primary=LLMPatchBackend(), fallback=ASTPatchBackend())
    raise ValueError(f"Unknown backend: {name}")


def _add_sandbox_args(cmd_parser: argparse.ArgumentParser) -> None:
    cmd_parser.add_argument(
        "--sandbox",
        choices=["subprocess", "docker", "auto"],
        default="subprocess",
        help="Execution sandbox backend (default: subprocess).",
    )
    cmd_parser.add_argument(
        "--sandbox-image",
        type=str,
        default="aegis-sandbox:latest",
        help="Docker image tag for docker/auto sandbox modes (default: aegis-sandbox:latest).",
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Aegis Adversarial Vulnerability Repair Agent — Discovery, PoV, Bypass, Loop & Sandbox CLI",
    )
    parser.add_argument("--version", action="version", version=f"aegis {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Scan a Python file or directory for vulnerabilities.")
    scan_cmd.add_argument("target", type=Path, help="Path to Python file or directory.")
    scan_cmd.add_argument("--sarif", type=Path, default=None, help="Optional SARIF 2.1.0 output file path.")
    scan_cmd.add_argument(
        "--show-trace",
        action="store_true",
        help="Print source-to-sink taint propagation steps for tainted findings.",
    )
    scan_cmd.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Return exit code 1 if any HIGH or CRITICAL finding is detected.",
    )

    slice_cmd = sub.add_parser(
        "slice",
        help="Extract prompt-injection-shielded vulnerable slices and call-graph cycles.",
    )
    slice_cmd.add_argument("target", type=Path, help="Path to a Python file to analyze and slice.")
    slice_cmd.add_argument("--depth", type=int, default=2, help="Max local helper callee depth (default: 2).")
    slice_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path for slices.")

    bench_cmd = sub.add_parser(
        "benchmark",
        help="Evaluate Stage 1 Precision, Recall, F1, and throughput on labeled samples.",
    )
    bench_cmd.add_argument("samples_dir", type=Path, help="Directory containing labeled vulnerable samples.")
    bench_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    bench_cmd.add_argument(
        "--min-f1",
        type=float,
        default=0.95,
        help="Minimum F1 threshold required to exit 0 (default: 0.95).",
    )

    pov_cmd = sub.add_parser(
        "pov",
        help="Run Stage 2 Red Agent Proof-of-Vulnerability (PoV) exploit verification on a Python file.",
    )
    pov_cmd.add_argument("target", type=Path, help="Path to Python file to scan and exploit-verify.")
    pov_cmd.add_argument("--timeout", type=float, default=5.0, help="Per-harness timeout in seconds (default: 5.0).")
    pov_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    pov_cmd.add_argument(
        "--fail-on-confirmed",
        action="store_true",
        help="Return exit code 1 if any vulnerability is confirmed exploitable.",
    )
    _add_sandbox_args(pov_cmd)

    bypass_cmd = sub.add_parser(
        "bypass",
        help="Run Stage 2 Adversarial Bypass Mutation Engine against candidate patches or findings.",
    )
    bypass_cmd.add_argument("target", type=Path, help="Path to Python file to audit with bypass mutations.")
    bypass_cmd.add_argument("--function", type=str, default=None, help="Optional specific function name to test.")
    bypass_cmd.add_argument("--cwe", type=str, default=None, help="CWE ID (required when --function is provided).")
    bypass_cmd.add_argument("--timeout", type=float, default=5.0, help="Per-mutation timeout in seconds (default: 5.0).")
    bypass_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    bypass_cmd.add_argument(
        "--fail-on-bypass",
        action="store_true",
        help="Return exit code 1 if any bypass mutation succeeds.",
    )
    _add_sandbox_args(bypass_cmd)

    repair_cmd = sub.add_parser(
        "repair",
        help="Run single-pass Stage 2 Blue Agent patch synthesis with static, PoV, and bypass verification.",
    )
    repair_cmd.add_argument("target", type=Path, help="Path to Python file to synthesize verified patches for.")
    repair_cmd.add_argument("--timeout", type=float, default=5.0, help="Per-harness timeout in seconds (default: 5.0).")
    repair_cmd.add_argument("--diff-out", type=Path, default=None, help="Optional unified diff (.diff) output path.")
    repair_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    repair_cmd.add_argument(
        "--in-place",
        action="store_true",
        help="Overwrite target file with verified patches (off by default).",
    )
    _add_sandbox_args(repair_cmd)

    loop_cmd = sub.add_parser(
        "loop",
        help="Run Multi-Round Red-Blue Adversarial Convergence Loop with feedback-driven self-healing.",
    )
    loop_cmd.add_argument("target", type=Path, help="Path to Python file to repair iteratively.")
    loop_cmd.add_argument("--max-rounds", type=int, default=3, help="Max Red-Blue repair rounds per finding (default: 3).")
    loop_cmd.add_argument(
        "--backend",
        choices=["ast", "demo-adversarial", "llm", "llm-fallback"],
        default="ast",
        help="Patch backend to drive Blue Agent synthesis (default: ast).",
    )
    loop_cmd.add_argument("--timeout", type=float, default=5.0, help="Per-harness timeout in seconds (default: 5.0).")
    loop_cmd.add_argument("--diff-out", type=Path, default=None, help="Optional unified diff (.diff) output path.")
    loop_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    loop_cmd.add_argument(
        "--in-place",
        action="store_true",
        help="Overwrite target file with converged patches (off by default).",
    )
    _add_sandbox_args(loop_cmd)

    bench2_cmd = sub.add_parser(
        "benchmark-stage2",
        help="Evaluate end-to-end Stage 2 PoV confirmation, bypass defeat, convergence, and patch minimality.",
    )
    bench2_cmd.add_argument("samples_dir", type=Path, help="Directory containing pov_targets.py and shallow_patches.py.")
    bench2_cmd.add_argument(
        "--backend",
        choices=["ast", "demo-adversarial", "llm", "llm-fallback"],
        default="demo-adversarial",
        help="Patch backend for multi-round repair evaluation (default: demo-adversarial).",
    )
    bench2_cmd.add_argument("--max-rounds", type=int, default=3, help="Max repair rounds per target (default: 3).")
    bench2_cmd.add_argument("--timeout", type=float, default=5.0, help="Per-harness timeout in seconds (default: 5.0).")
    bench2_cmd.add_argument(
        "--min-convergence",
        type=float,
        default=0.95,
        help="Minimum convergence rate required to exit 0 (default: 0.95).",
    )
    bench2_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")
    bench2_cmd.add_argument("--md-out", type=Path, default=None, help="Optional Markdown scorecard output path.")
    _add_sandbox_args(bench2_cmd)

    sbx_cmd = sub.add_parser(
        "sandbox",
        help="Inspect and self-test the Stage 3 execution sandbox (subprocess, docker, or auto).",
    )
    sbx_cmd.add_argument(
        "--mode",
        choices=["subprocess", "docker", "auto"],
        default="auto",
        help="Sandbox mode to verify (default: auto).",
    )
    sbx_cmd.add_argument(
        "--image",
        type=str,
        default="aegis-sandbox:latest",
        help="Docker sandbox image tag (default: aegis-sandbox:latest).",
    )
    sbx_cmd.add_argument("--timeout", type=float, default=5.0, help="Self-test timeout in seconds (default: 5.0).")
    sbx_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON report output path.")

    serve_cmd = sub.add_parser(
        "serve",
        help="Launch the Stage 3 FastAPI orchestration microservice with sliding-window rate limiting.",
    )
    serve_cmd.add_argument("--host", type=str, default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    serve_cmd.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    serve_cmd.add_argument("--rate-limit", type=int, default=30, help="Max requests per window per client (default: 30).")
    serve_cmd.add_argument("--window-sec", type=float, default=60.0, help="Rate limit sliding window in seconds (default: 60.0).")
    _add_sandbox_args(serve_cmd)

    audit_cmd = sub.add_parser(
        "audit",
        help="Run Stage 3 repository-scale audit with .aegisignore pruning, inline suppressions, and optional PoV/repair.",
    )
    audit_cmd.add_argument("target", type=Path, help="Repository directory or Python file to audit.")
    audit_cmd.add_argument("--no-ignore", action="store_true", help="Disable .aegisignore rules (still skips .git/venv).")
    audit_cmd.add_argument("--verify-pov", action="store_true", help="Confirm active findings with Stage 2 Red Agent PoVs.")
    audit_cmd.add_argument("--auto-repair", action="store_true", help="Run multi-round Red-Blue repair on active findings.")
    audit_cmd.add_argument(
        "--backend",
        choices=["ast", "demo-adversarial", "llm", "llm-fallback"],
        default="ast",
        help="Patch backend when --auto-repair is enabled (default: ast).",
    )
    audit_cmd.add_argument("--max-rounds", type=int, default=3, help="Max repair rounds per finding (default: 3).")
    audit_cmd.add_argument("--timeout", type=float, default=5.0, help="Per-harness timeout in seconds (default: 5.0).")
    audit_cmd.add_argument("--sarif", type=Path, default=None, help="Optional SARIF 2.1.0 output path.")
    audit_cmd.add_argument("--json-out", type=Path, default=None, help="Optional JSON audit report path.")
    audit_cmd.add_argument("--md-out", type=Path, default=None, help="Optional Markdown executive report path.")
    audit_cmd.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Return exit code 1 if any unsuppressed HIGH/CRITICAL finding exists.",
    )
    _add_sandbox_args(audit_cmd)

    args = parser.parse_args(argv)
    if args.command == "scan":
        if not args.target.exists():
            print(f"Error: target path '{args.target}' does not exist.", file=sys.stderr)
            return 2

        scanner = ASTSecurityScanner()
        findings, files_scanned = scanner.scan_path(args.target)
        tainted_count = sum(1 for f in findings if f.is_tainted)

        print(f"Aegis Scan | Files: {files_scanned} | Findings: {len(findings)} (Taint-Proven: {tainted_count})")
        for f in findings:
            tag = f"TAINT:{len(f.taint_trace)} steps" if f.is_tainted else "STATIC"
            print(f"  [{f.severity.value:<8}] [{tag:<13}] {f.rule_id} ({f.cwe_id}) {f.file_path}:{f.line}:{f.col} -> {f.title}")
            if args.show_trace and f.taint_trace:
                for step in f.taint_trace:
                    print(f"      -> line {step.line}: {step.message}")

        if args.sarif is not None:
            out = write_sarif(findings, args.sarif)
            print(f"SARIF 2.1.0 report written to: {out}")

        if args.fail_on_high and any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings):
            return 1
        return 0

    if args.command == "slice":
        if not args.target.is_file():
            print(f"Error: target '{args.target}' must be an existing Python file.", file=sys.stderr)
            return 2

        scanner = ASTSecurityScanner()
        findings = scanner.scan_file(args.target)
        source = args.target.read_text(encoding="utf-8-sig")

        extractor = VulnerableSliceExtractor(max_callee_depth=args.depth)
        cg, slices = extractor.extract_slices(source, findings, filename=args.target.name)

        total_alerts = sum(len(s.injection_alerts) for s in slices)
        print(
            f"Aegis Slice | File: {args.target.name} | Functions: {len(cg.functions)} | "
            f"Cycles (SCCs): {len(cg.cycles)} | Slices: {len(slices)} | "
            f"Prompt-Injection Alerts Neutralized: {total_alerts}"
        )
        for cycle in cg.cycles:
            print(f"  [CYCLE] {' <-> '.join(cycle)}")
        for sl in slices:
            helpers_str = ", ".join(sl.included_helpers) if sl.included_helpers else "none"
            print(
                f"  [SLICE] {sl.finding_rule_id} ({sl.cwe_id}) fn={sl.enclosing_function or '<module>'} "
                f"helpers=[{helpers_str}] stripped_comments={sl.stripped_comments_count} "
                f"stripped_docstrings={sl.stripped_docstrings_count} alerts={len(sl.injection_alerts)}"
            )
            for alert in sl.injection_alerts:
                print(f"      [ASI01 NEUTRALIZED] line {alert.line} ({alert.location}, {alert.pattern_id}): {alert.excerpt}")

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            payload: Dict[str, Any] = {
                "file": args.target.name,
                "functions": sorted(cg.functions.keys()),
                "cycles": [list(c) for c in cg.cycles],
                "bottom_up_order": list(cg.bottom_up_order),
                "slices": [asdict(s) for s in slices],
            }
            args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            print(f"Sanitized slices written to: {args.json_out}")
        return 0

    if args.command == "benchmark":
        if not args.samples_dir.is_dir():
            print(f"Error: samples directory '{args.samples_dir}' does not exist.", file=sys.stderr)
            return 2

        report = Stage1BenchmarkEvaluator().evaluate_directory(args.samples_dir)
        print(
            f"Aegis Stage 1 Benchmark | Files: {report.files_evaluated} | LOC: {report.total_loc} | "
            f"TP: {report.true_positives} | FP: {report.false_positives} | FN: {report.false_negatives}"
        )
        print(
            f"  Precision: {report.precision:.4f} | Recall: {report.recall:.4f} | "
            f"F1: {report.f1_score:.4f} | Safe Controls Clean: {report.safe_controls_passed}/{report.safe_controls_total}"
        )
        print(
            f"  Latency: {report.total_elapsed_ms:.2f} ms | Throughput: {report.loc_per_sec:,.0f} LOC/sec"
        )
        for fr in report.file_results:
            print(
                f"  - {fr.filename:<28} TP={fr.true_positives} FP={fr.false_positives} FN={fr.false_negatives} "
                f"Safe={fr.safe_controls_passed}/{fr.safe_controls_total} ({fr.elapsed_ms:.2f} ms)"
            )

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")
            print(f"Benchmark report written to: {args.json_out}")

        return 0 if report.f1_score >= args.min_f1 else 1

    if args.command == "sandbox":
        runner = create_sandbox(mode=args.mode, timeout_sec=args.timeout, image=args.image)
        rep = runner.run_self_test()
        status_tag = "PASS" if rep.passed else "FAIL"
        print(
            f"Aegis Sandbox Self-Test [{status_tag}] | Backend: {rep.backend} | "
            f"Docker: {rep.docker_available} | Image: {rep.image_available} | "
            f"Non-Root: {rep.ran_as_non_root} | Net-Blocked: {rep.network_blocked} | "
            f"RO-RootFS: {rep.rootfs_readonly} | WS-Writable: {rep.workspace_writable} ({rep.elapsed_ms:.1f} ms)"
        )
        print(f"  {rep.details}")

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(asdict(rep), indent=2) + "\n", encoding="utf-8")
            print(f"Sandbox self-test report written to: {args.json_out}")

        return 0 if rep.passed else 1

    if args.command == "pov":
        if not args.target.is_file():
            print(f"Error: target '{args.target}' must be an existing Python file.", file=sys.stderr)
            return 2

        sandbox = create_sandbox(args.sandbox, timeout_sec=args.timeout, image=args.sandbox_image)
        findings = ASTSecurityScanner().scan_file(args.target)
        results = RedAgent(timeout_sec=args.timeout, sandbox=sandbox).verify_findings(args.target, findings)
        confirmed = [r for r in results if r.status == PoVStatus.CONFIRMED]

        print(
            f"Aegis Red Agent PoV | File: {args.target.name} | Sandbox: {sandbox.backend_name} | "
            f"Findings: {len(findings)} | Confirmed Exploits: {len(confirmed)}/{len(results)}"
        )
        for r in results:
            print(
                f"  [{r.status.value:<15}] {r.rule_id} ({r.cwe_id}) {r.function_name}() "
                f"({r.elapsed_ms:.1f} ms) -> {r.evidence}"
            )

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            out_data = {
                "file": args.target.name,
                "sandbox": sandbox.backend_name,
                "total_findings": len(findings),
                "confirmed_exploits": len(confirmed),
                "results": [{**asdict(r), "status": r.status.value} for r in results],
            }
            args.json_out.write_text(json.dumps(out_data, indent=2) + "\n", encoding="utf-8")
            print(f"PoV verification report written to: {args.json_out}")

        if args.fail_on_confirmed and confirmed:
            return 1
        return 0

    if args.command == "bypass":
        if not args.target.is_file():
            print(f"Error: target '{args.target}' must be an existing Python file.", file=sys.stderr)
            return 2

        sandbox = create_sandbox(args.sandbox, timeout_sec=args.timeout, image=args.sandbox_image)
        engine = AdversarialBypassEngine(timeout_sec=args.timeout, sandbox=sandbox)
        suite_reports: List[BypassSuiteReport] = []

        if args.function is not None:
            if not args.cwe:
                print("Error: --cwe is required when --function is specified.", file=sys.stderr)
                return 2
            suite_reports.append(engine.test_function(args.target, args.function, args.cwe))
        else:
            source = args.target.read_text(encoding="utf-8-sig")
            cg = CallGraphBuilder().build_from_source(source, filename=args.target.name)
            findings = ASTSecurityScanner().scan_file(args.target)
            seen_targets = set()
            for f in findings:
                fn_name = cg.get_enclosing_function(f.line)
                if fn_name is None or (fn_name, f.cwe_id) in seen_targets:
                    continue
                seen_targets.add((fn_name, f.cwe_id))
                suite_reports.append(
                    engine.test_function(args.target, fn_name, f.cwe_id, sink=f.sink)
                )

        bypassed_count = sum(1 for sr in suite_reports if sr.is_bypassed)
        print(
            f"Aegis Adversarial Bypass | File: {args.target.name} | Sandbox: {sandbox.backend_name} | "
            f"Targets Tested: {len(suite_reports)} | Bypassed: {bypassed_count}/{len(suite_reports)}"
        )
        for sr in suite_reports:
            tag = "BYPASSED" if sr.is_bypassed else "RESISTED"
            print(
                f"  [{tag:<8}] ({sr.cwe_id}) {sr.function_name}() "
                f"hits={sr.bypasses_found}/{sr.total_mutations} ({sr.elapsed_ms:.1f} ms) -> {sr.feedback_for_blue}"
            )

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            out_payload = {
                "file": args.target.name,
                "sandbox": sandbox.backend_name,
                "targets_tested": len(suite_reports),
                "bypassed_targets": bypassed_count,
                "reports": [
                    {
                        **{k: v for k, v in asdict(sr).items() if k != "outcomes"},
                        "outcomes": [
                            {**asdict(o), "status": o.status.value} for o in sr.outcomes
                        ],
                    }
                    for sr in suite_reports
                ],
            }
            args.json_out.write_text(json.dumps(out_payload, indent=2) + "\n", encoding="utf-8")
            print(f"Bypass audit report written to: {args.json_out}")

        if args.fail_on_bypass and bypassed_count > 0:
            return 1
        return 0

    if args.command == "repair":
        if not args.target.is_file():
            print(f"Error: target '{args.target}' must be an existing Python file.", file=sys.stderr)
            return 2

        sandbox = create_sandbox(args.sandbox, timeout_sec=args.timeout, image=args.sandbox_image)
        report = BlueAgent(timeout_sec=args.timeout, sandbox=sandbox).repair_file(args.target)
        print(
            f"Aegis Blue Agent Repair | File: {report.file_path} | Sandbox: {sandbox.backend_name} | "
            f"Verified: {report.verified_patches}/{report.total_findings} | "
            f"Failed: {report.failed_patches} | ASI01 Neutralized: {report.asi01_alerts_neutralized}"
        )
        for r in report.results:
            print(
                f"  [{r.status.value:<19}] {r.rule_id} ({r.cwe_id}) {r.function_name}() "
                f"strategy={r.strategy} edit_dist={r.line_edit_distance} "
                f"static={r.static_findings_before}->{r.static_findings_after} "
                f"pov={r.pov_before.value}->{r.pov_after.value} "
                f"bypass={r.bypasses_found}/{r.bypass_mutations_tested}"
            )

        if args.diff_out is not None:
            args.diff_out.parent.mkdir(parents=True, exist_ok=True)
            args.diff_out.write_text(report.combined_unified_diff, encoding="utf-8")
            print(f"Unified diff written to: {args.diff_out}")

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            serialized = {
                "file_path": report.file_path,
                "sandbox": sandbox.backend_name,
                "total_findings": report.total_findings,
                "verified_patches": report.verified_patches,
                "failed_patches": report.failed_patches,
                "unsupported_patches": report.unsupported_patches,
                "asi01_alerts_neutralized": report.asi01_alerts_neutralized,
                "results": [
                    {
                        **{k: v for k, v in asdict(r).items() if k != "patched_source"},
                        "status": r.status.value,
                        "pov_before": r.pov_before.value,
                        "pov_after": r.pov_after.value,
                    }
                    for r in report.results
                ],
            }
            args.json_out.write_text(json.dumps(serialized, indent=2) + "\n", encoding="utf-8")
            print(f"Repair report written to: {args.json_out}")

        if args.in_place and report.verified_patches > 0:
            args.target.write_text(report.final_source, encoding="utf-8")
            print(f"Applied {report.verified_patches} verified patch(es) in-place to: {args.target}")

        return 0 if report.failed_patches == 0 else 1

    if args.command == "loop":
        if not args.target.is_file():
            print(f"Error: target '{args.target}' must be an existing Python file.", file=sys.stderr)
            return 2

        sandbox = create_sandbox(args.sandbox, timeout_sec=args.timeout, image=args.sandbox_image)
        backend = _build_backend(args.backend)
        loop_report = AdversarialRepairLoop(
            backend=backend,
            max_rounds=args.max_rounds,
            timeout_sec=args.timeout,
            sandbox=sandbox,
        ).run_file(args.target)

        print(
            f"Aegis Adversarial Loop | File: {loop_report.file_path} | Backend: {args.backend} | "
            f"Sandbox: {sandbox.backend_name} | Converged: {loop_report.converged_count}/{loop_report.total_findings} | "
            f"Total Rounds: {loop_report.total_rounds_executed} | Bypasses Caught: {loop_report.total_bypasses_caught}"
        )
        for item in loop_report.results:
            state = "CONVERGED" if item.converged else item.final_status.value
            print(
                f"  [{state:<19}] {item.rule_id} ({item.cwe_id}) {item.function_name}() "
                f"rounds={item.rounds_used}/{item.max_rounds} "
                f"bypasses_caught={item.total_bypasses_caught} "
                f"final_strategy={item.final_strategy}"
            )
            for rt in item.round_history:
                print(
                    f"      Round {rt.round_num}: [{rt.status.value}] strategy={rt.strategy} "
                    f"static={rt.static_findings_after} pov={rt.pov_after.value} "
                    f"bypass={rt.bypasses_found}/{rt.bypass_mutations_tested}"
                )

        if args.diff_out is not None:
            args.diff_out.parent.mkdir(parents=True, exist_ok=True)
            args.diff_out.write_text(loop_report.combined_unified_diff, encoding="utf-8")
            print(f"Unified diff written to: {args.diff_out}")

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            serialized_loop = {
                "file_path": loop_report.file_path,
                "backend": args.backend,
                "sandbox": sandbox.backend_name,
                "max_rounds": loop_report.max_rounds,
                "total_findings": loop_report.total_findings,
                "converged_count": loop_report.converged_count,
                "failed_count": loop_report.failed_count,
                "unsupported_count": loop_report.unsupported_count,
                "total_rounds_executed": loop_report.total_rounds_executed,
                "total_bypasses_caught": loop_report.total_bypasses_caught,
                "asi01_alerts_neutralized": loop_report.asi01_alerts_neutralized,
                "elapsed_ms": loop_report.elapsed_ms,
                "results": [
                    {
                        **{
                            k: v
                            for k, v in asdict(item).items()
                            if k not in {"patched_source", "round_history"}
                        },
                        "final_status": item.final_status.value,
                        "round_history": [
                            {
                                **asdict(rt),
                                "status": rt.status.value,
                                "pov_after": rt.pov_after.value,
                            }
                            for rt in item.round_history
                        ],
                    }
                    for item in loop_report.results
                ],
            }
            args.json_out.write_text(json.dumps(serialized_loop, indent=2) + "\n", encoding="utf-8")
            print(f"Loop report written to: {args.json_out}")

        if args.in_place and loop_report.converged_count > 0:
            args.target.write_text(loop_report.final_source, encoding="utf-8")
            print(f"Applied {loop_report.converged_count} converged patch(es) in-place to: {args.target}")

        return 0 if loop_report.failed_count == 0 else 1

    if args.command == "benchmark-stage2":
        if not args.samples_dir.is_dir():
            print(f"Error: samples directory '{args.samples_dir}' does not exist.", file=sys.stderr)
            return 2

        sandbox = create_sandbox(args.sandbox, timeout_sec=args.timeout, image=args.sandbox_image)
        backend = _build_backend(args.backend)
        evaluator = Stage2BenchmarkEvaluator(
            backend=backend,
            backend_name=args.backend,
            max_rounds=args.max_rounds,
            timeout_sec=args.timeout,
            sandbox=sandbox,
        )
        s2 = evaluator.evaluate_directory(args.samples_dir)
        print(
            f"Aegis Stage 2 Benchmark | Backend: {s2.backend_name} | Sandbox: {sandbox.backend_name} | "
            f"PoV Confirmed: {s2.pov_confirmed}/{s2.pov_total} ({s2.pov_confirmation_rate:.1%}) | "
            f"Shallow Defeated: {s2.shallow_defeated}/{s2.shallow_total} ({s2.shallow_defeat_rate:.1%})"
        )
        print(
            f"  Safe Bypass Resistance: {s2.safe_bypass_resisted}/{s2.safe_controls_total} "
            f"({s2.safe_bypass_resistance_rate:.1%}) | "
            f"Repair Convergence: {s2.converged_count}/{s2.repair_total} ({s2.convergence_rate:.1%})"
        )
        print(
            f"  Avg Rounds: {s2.avg_rounds_to_converge:.2f} | Bypasses Caught: {s2.total_bypasses_caught} | "
            f"Median Edit Dist: {s2.median_line_edit_distance:.1f} lines | "
            f"Median Latency: {s2.median_repair_latency_ms:.1f} ms"
        )

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(asdict(s2), indent=2) + "\n", encoding="utf-8")
            print(f"Stage 2 JSON report written to: {args.json_out}")

        if args.md_out is not None:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(render_markdown_scorecard(s2), encoding="utf-8")
            print(f"Stage 2 Markdown scorecard written to: {args.md_out}")

        gate_ok = (
            s2.convergence_rate >= args.min_convergence
            and s2.pov_confirmation_rate >= 1.0
            and s2.shallow_defeat_rate >= 1.0
            and s2.safe_bypass_resistance_rate >= 1.0
        )
        return 0 if gate_ok else 1

    if args.command == "serve":
        import uvicorn
        from aegis.api import create_app

        api_app = create_app(
            rate_limit_requests=args.rate_limit,
            rate_limit_window_sec=args.window_sec,
            default_sandbox_mode=args.sandbox,
            sandbox_image=args.sandbox_image,
        )
        uvicorn.run(api_app, host=args.host, port=args.port)
        return 0

    if args.command == "audit":
        if not args.target.exists():
            print(f"Error: audit target '{args.target}' does not exist.", file=sys.stderr)
            return 2

        sandbox = create_sandbox(args.sandbox, timeout_sec=args.timeout, image=args.sandbox_image)
        backend = _build_backend(args.backend)
        auditor = RepoAuditor(
            respect_ignore=(not args.no_ignore),
            verify_pov=args.verify_pov,
            auto_repair=args.auto_repair,
            backend=backend,
            max_rounds=args.max_rounds,
            timeout_sec=args.timeout,
            sandbox=sandbox,
        )
        rep = auditor.audit_path(args.target)
        print(
            f"Aegis Repo Audit | Target: {args.target} | Files: {rep.files_scanned} "
            f"(Ignored: {rep.files_ignored}, Parse Errors: {rep.parse_error_count}) | "
            f"LOC: {rep.total_loc:,} ({rep.loc_per_sec:,.0f} LOC/s)"
        )
        print(
            f"  Active Findings: {rep.total_findings} (Taint-Proven: {rep.taint_proven_findings}, "
            f"High/Crit: {rep.high_or_critical_findings}) | Suppressed: {rep.suppressed_count} | "
            f"PoV Confirmed: {rep.confirmed_exploits} | Repaired: {rep.repaired_count}"
        )

        if args.sarif is not None:
            out = write_sarif(list(rep.findings), args.sarif)
            print(f"SARIF 2.1.0 report written to: {out}")

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            serialized = {
                **{k: v for k, v in asdict(rep).items() if k != "findings"},
                "findings": [
                    {
                        **asdict(f),
                        "severity": f.severity.value,
                    }
                    for f in rep.findings
                ],
            }
            args.json_out.write_text(json.dumps(serialized, indent=2) + "\n", encoding="utf-8")
            print(f"Audit JSON report written to: {args.json_out}")

        if args.md_out is not None:
            args.md_out.parent.mkdir(parents=True, exist_ok=True)
            args.md_out.write_text(render_audit_markdown(rep), encoding="utf-8")
            print(f"Audit Markdown report written to: {args.md_out}")

        if args.fail_on_high and rep.high_or_critical_findings > 0:
            return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())