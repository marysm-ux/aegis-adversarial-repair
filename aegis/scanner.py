import ast
from pathlib import Path
from typing import List, Optional, Tuple

from aegis.models import VulnerabilityFinding
from aegis.secrets import SecretScanner
from aegis.taint import InterproceduralTaintAnalyzer

SKIP_DIRS = {".git", "venv", ".venv", "__pycache__", ".pytest_cache", "node_modules", "build", "dist"}


class ASTSecurityScanner:
    """Combines interprocedural taint analysis with Aho-Corasick + Shannon entropy secret scanning."""

    def __init__(self) -> None:
        self._secret_scanner = SecretScanner()

    def scan_source(self, source: str, rel_path: str = "<memory>") -> List[VulnerabilityFinding]:
        clean_source = source.lstrip("\ufeff")
        tree = ast.parse(clean_source, filename=rel_path)
        lines = clean_source.splitlines()

        taint_analyzer = InterproceduralTaintAnalyzer(lines, rel_path=rel_path)
        taint_findings = taint_analyzer.analyze(tree)
        secret_findings = self._secret_scanner.scan_ast(tree, lines, rel_path=rel_path)

        combined = taint_findings + secret_findings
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