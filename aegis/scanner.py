import ast
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from aegis.models import Severity, VulnerabilityFinding
from aegis.taint import IntraproceduralTaintAnalyzer

SKIP_DIRS = {".git", "venv", ".venv", "__pycache__", ".pytest_cache", "node_modules", "build", "dist"}

SECRET_VAR_KEYWORDS = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "private_key",
)

PLACEHOLDER_TOKENS = (
    "changeme",
    "example",
    "placeholder",
    "dummy",
    "sample",
    "your_",
    "replace_",
    "xxxx",
    "test_only",
)


def _looks_like_real_secret(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 8:
        return False
    lowered = cleaned.lower()
    if lowered.startswith(("$", "env:", "http://", "https://")):
        return False
    return not any(token in lowered for token in PLACEHOLDER_TOKENS)


class _SecretAssignmentVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: Sequence[str], rel_path: str) -> None:
        self.source_lines = source_lines
        self.rel_path = rel_path
        self.findings: List[VulnerabilityFinding] = []

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if _looks_like_real_secret(node.value.value):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        lowered = target.id.lower()
                        if any(kw in lowered for kw in SECRET_VAR_KEYWORDS):
                            line = getattr(node, "lineno", 1)
                            col = getattr(node, "col_offset", 0) + 1
                            end_line = getattr(node, "end_lineno", line) or line
                            snippet = (
                                self.source_lines[line - 1].strip()
                                if 0 <= line - 1 < len(self.source_lines)
                                else ""
                            )
                            sink = f"assign:{target.id}"
                            fp = VulnerabilityFinding.compute_fingerprint("AEGIS-006", self.rel_path, sink, snippet)
                            self.findings.append(
                                VulnerabilityFinding(
                                    rule_id="AEGIS-006",
                                    cwe_id="CWE-798",
                                    title="Hardcoded Credential or Secret",
                                    severity=Severity.MEDIUM,
                                    file_path=self.rel_path,
                                    line=line,
                                    col=col,
                                    end_line=end_line,
                                    sink=sink,
                                    code_snippet=snippet,
                                    description=f"Variable '{target.id}' appears to store a hardcoded secret literal in source code.",
                                    remediation="Load credentials from environment variables or a dedicated secrets manager.",
                                    fingerprint=fp,
                                    is_tainted=False,
                                    taint_trace=(),
                                )
                            )
        self.generic_visit(node)


class ASTSecurityScanner:
    """Combines intraprocedural source-to-sink taint analysis with AST secret scanning."""

    def scan_source(self, source: str, rel_path: str = "<memory>") -> List[VulnerabilityFinding]:
        clean_source = source.lstrip("\ufeff")
        tree = ast.parse(clean_source, filename=rel_path)
        lines = clean_source.splitlines()

        taint_analyzer = IntraproceduralTaintAnalyzer(lines, rel_path=rel_path)
        secret_visitor = _SecretAssignmentVisitor(lines, rel_path=rel_path)
        secret_visitor.visit(tree)

        combined = taint_analyzer.analyze(tree) + secret_visitor.findings
        return sorted(combined, key=lambda f: (f.file_path, f.line, f.col, f.rule_id))

    def scan_file(self, file_path: Path, root_dir: Optional[Path] = None) -> List[VulnerabilityFinding]:
        resolved = file_path.resolve()
        base = root_dir.resolve() if root_dir is not None else resolved.parent
        try:
            rel_path = resolved.relative_to(base).as_posix()
        except ValueError:
            rel_path = resolved.name

        source = resolved.read_text(encoding="utf-8-sig")
        return self.scan_source(source, rel_path=rel_path)

    def scan_path(self, target: Path) -> Tuple[List[VulnerabilityFinding], int]:
        """Scans a single Python file or recursively scans a directory. Returns (findings, files_scanned)."""
        resolved = target.resolve()
        if resolved.is_file():
            return self.scan_file(resolved, root_dir=resolved.parent), 1

        all_findings: List[VulnerabilityFinding] = []
        files_scanned = 0
        for py_file in sorted(resolved.rglob("*.py")):
            if any(part in SKIP_DIRS for part in py_file.parts):
                continue
            files_scanned += 1
            all_findings.extend(self.scan_file(py_file, root_dir=resolved))

        all_findings.sort(key=lambda f: (f.file_path, f.line, f.col, f.rule_id))
        return all_findings, files_scanned