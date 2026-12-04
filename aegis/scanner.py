import ast
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from aegis.models import Severity, VulnerabilityFinding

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


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """Returns True when an expression builds a string dynamically (f-string, %, .format, or +)."""
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return True
    return False


def _looks_like_real_secret(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 8:
        return False
    lowered = cleaned.lower()
    if lowered.startswith(("$", "env:", "http://", "https://")):
        return False
    return not any(token in lowered for token in PLACEHOLDER_TOKENS)


class _SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: Sequence[str], rel_path: str) -> None:
        self.source_lines = source_lines
        self.rel_path = rel_path
        self.imports: Dict[str, str] = {}
        self.findings: List[VulnerabilityFinding] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound_name = alias.asname or alias.name
            self.imports[bound_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            bound_name = alias.asname or alias.name
            self.imports[bound_name] = f"{module}.{alias.name}" if module else alias.name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        resolved = self._resolve_call_name(node.func)
        attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else None

        # AEGIS-001 (CWE-89): SQL Injection via dynamic query construction
        if attr_name in {"execute", "executemany"} and node.args and _is_dynamic_string_expr(node.args[0]):
            self._record(
                node=node,
                rule_id="AEGIS-001",
                cwe_id="CWE-89",
                title="SQL Injection via Dynamic Query Construction",
                severity=Severity.CRITICAL,
                sink=f"*.{attr_name}",
                description="SQL query string is dynamically constructed using formatting or concatenation inside a database execute sink.",
                remediation="Use parameterized queries with bound placeholders (e.g., cursor.execute('SELECT ... WHERE id = ?', (user_id,))).",
            )

        # AEGIS-002 (CWE-78): OS Command Injection
        if resolved in {"os.system", "os.popen"}:
            self._record(
                node=node,
                rule_id="AEGIS-002",
                cwe_id="CWE-78",
                title="OS Command Injection via Shell Execution",
                severity=Severity.CRITICAL,
                sink=resolved,
                description=f"Invocation of '{resolved}' passes commands through a system shell, enabling shell metacharacter injection.",
                remediation="Replace with subprocess.run([...], shell=False, check=True) using an explicit argument list.",
            )
        elif resolved in {
            "subprocess.run",
            "subprocess.Popen",
            "subprocess.call",
            "subprocess.check_call",
            "subprocess.check_output",
        } and self._has_shell_true(node):
            self._record(
                node=node,
                rule_id="AEGIS-002",
                cwe_id="CWE-78",
                title="OS Command Injection via subprocess shell=True",
                severity=Severity.CRITICAL,
                sink=f"{resolved}(shell=True)",
                description=f"'{resolved}' invoked with shell=True executes input inside a shell interpreter.",
                remediation="Pass command tokens as a list with shell=False.",
            )

        # AEGIS-003 (CWE-95): Arbitrary Code Injection via eval/exec
        if resolved in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self._record(
                node=node,
                rule_id="AEGIS-003",
                cwe_id="CWE-95",
                title="Arbitrary Code Execution via eval/exec",
                severity=Severity.CRITICAL,
                sink=resolved,
                description=f"Calling '{resolved}' evaluates arbitrary Python code at runtime.",
                remediation="Replace eval() with ast.literal_eval() for data parsing or remove dynamic code execution.",
            )

        # AEGIS-004 (CWE-502): Unsafe Deserialization
        if resolved in {"pickle.loads", "pickle.load", "_pickle.loads", "_pickle.load", "marshal.loads"}:
            self._record(
                node=node,
                rule_id="AEGIS-004",
                cwe_id="CWE-502",
                title="Unsafe Deserialization (pickle/marshal)",
                severity=Severity.HIGH,
                sink=resolved,
                description=f"'{resolved}' can execute arbitrary code when deserializing untrusted byte streams.",
                remediation="Use safe data serialization formats such as JSON with explicit schema validation.",
            )
        elif resolved == "yaml.load" and not self._uses_safe_yaml_loader(node):
            self._record(
                node=node,
                rule_id="AEGIS-004",
                cwe_id="CWE-502",
                title="Unsafe YAML Deserialization",
                severity=Severity.HIGH,
                sink="yaml.load",
                description="yaml.load() without SafeLoader/CSafeLoader allows arbitrary Python object instantiation.",
                remediation="Replace with yaml.safe_load() or pass Loader=yaml.SafeLoader.",
            )

        # AEGIS-005 (CWE-22): Dynamic Path Construction in File Open
        if resolved in {"open", "builtins.open", "io.open"} and node.args and _is_dynamic_string_expr(node.args[0]):
            self._record(
                node=node,
                rule_id="AEGIS-005",
                cwe_id="CWE-22",
                title="Potential Path Traversal in Dynamic File Open",
                severity=Severity.HIGH,
                sink=resolved,
                description="File path passed to open() is built dynamically without verified base-directory containment.",
                remediation="Resolve paths with Path.resolve() and verify target.is_relative_to(base_dir) before opening.",
            )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            raw_secret = node.value.value
            if _looks_like_real_secret(raw_secret):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        lowered = target.id.lower()
                        if any(kw in lowered for kw in SECRET_VAR_KEYWORDS):
                            self._record(
                                node=node,
                                rule_id="AEGIS-006",
                                cwe_id="CWE-798",
                                title="Hardcoded Credential or Secret",
                                severity=Severity.MEDIUM,
                                sink=f"assign:{target.id}",
                                description=f"Variable '{target.id}' appears to store a hardcoded secret literal in source code.",
                                remediation="Load credentials from environment variables or a dedicated secrets manager.",
                            )
        self.generic_visit(node)

    def _resolve_call_name(self, func: ast.AST) -> str:
        parts: List[str] = []
        curr: Optional[ast.AST] = func
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if isinstance(curr, ast.Name):
            root = self.imports.get(curr.id, curr.id)
            parts.append(root)
            return ".".join(reversed(parts))
        return ""

    def _has_shell_true(self, node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
        return False

    def _uses_safe_yaml_loader(self, node: ast.Call) -> bool:
        loader_node: Optional[ast.AST] = None
        if len(node.args) >= 2:
            loader_node = node.args[1]
        for kw in node.keywords:
            if kw.arg == "Loader":
                loader_node = kw.value
                break
        if loader_node is None:
            return False
        loader_name = self._resolve_call_name(loader_node)
        return loader_name.endswith(("SafeLoader", "CSafeLoader", "BaseLoader"))

    def _record(
        self,
        node: ast.AST,
        rule_id: str,
        cwe_id: str,
        title: str,
        severity: Severity,
        sink: str,
        description: str,
        remediation: str,
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        end_line = getattr(node, "end_lineno", line) or line
        snippet = self.source_lines[line - 1].strip() if 0 <= line - 1 < len(self.source_lines) else ""
        fingerprint = VulnerabilityFinding.compute_fingerprint(rule_id, self.rel_path, sink, snippet)
        self.findings.append(
            VulnerabilityFinding(
                rule_id=rule_id,
                cwe_id=cwe_id,
                title=title,
                severity=severity,
                file_path=self.rel_path,
                line=line,
                col=col,
                end_line=end_line,
                sink=sink,
                code_snippet=snippet,
                description=description,
                remediation=remediation,
                fingerprint=fingerprint,
            )
        )


class ASTSecurityScanner:
    """Deterministic Python AST vulnerability scanner for Stage 1 discovery."""

    def scan_source(self, source: str, rel_path: str = "<memory>") -> List[VulnerabilityFinding]:
        tree = ast.parse(source, filename=rel_path)
        visitor = _SecurityASTVisitor(source.splitlines(), rel_path=rel_path)
        visitor.visit(tree)
        return sorted(visitor.findings, key=lambda f: (f.file_path, f.line, f.col, f.rule_id))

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