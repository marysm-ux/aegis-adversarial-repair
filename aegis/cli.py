import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from aegis.models import Severity
from aegis.sarif import write_sarif
from aegis.scanner import ASTSecurityScanner


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Aegis Adversarial Vulnerability Repair Agent — AST & Taint Security Scanner",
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

    return 0


if __name__ == "__main__":
    raise SystemExit(main())