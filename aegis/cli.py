import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from aegis.models import Severity
from aegis.sarif import write_sarif
from aegis.scanner import ASTSecurityScanner
from aegis.slicer import VulnerableSliceExtractor


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Aegis Adversarial Vulnerability Repair Agent — AST, Taint, Call Graph & Slicer",
    )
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

    return 0


if __name__ == "__main__":
    raise SystemExit(main())