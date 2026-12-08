import ast
import math
from collections import Counter, deque
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from aegis.models import Severity, VulnerabilityFinding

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

DEFAULT_SECRET_SIGNATURES: Tuple[str, ...] = (
    "aegis_sk_",
    "aegis_pat_",
    "vault_tok_",
    "bearer_prod_",
    "internal_jwt_",
    "svc_secret_",
)


class _ACNode:
    __slots__ = ("children", "fail", "outputs")

    def __init__(self) -> None:
        self.children: Dict[str, "_ACNode"] = {}
        self.fail: Optional["_ACNode"] = None
        self.outputs: List[str] = []


class AhoCorasickMatcher:
    """Linear-time O(n + m + z) multi-pattern signature matcher."""

    def __init__(self, patterns: Iterable[str]) -> None:
        self.root = _ACNode()
        self._build(patterns)

    def _build(self, patterns: Iterable[str]) -> None:
        seen: Set[str] = set()
        for pat in patterns:
            if not pat or pat in seen:
                continue
            seen.add(pat)
            node = self.root
            for ch in pat:
                nxt = node.children.get(ch)
                if nxt is None:
                    nxt = _ACNode()
                    node.children[ch] = nxt
                node = nxt
            node.outputs.append(pat)

        queue: deque[_ACNode] = deque()
        for child in self.root.children.values():
            child.fail = self.root
            queue.append(child)

        while queue:
            curr = queue.popleft()
            for ch, child in curr.children.items():
                fail_state = curr.fail
                while fail_state is not None and ch not in fail_state.children:
                    fail_state = fail_state.fail
                child.fail = fail_state.children[ch] if fail_state is not None else self.root
                if child.fail.outputs:
                    child.outputs.extend(child.fail.outputs)
                queue.append(child)

    def search(self, text: str) -> List[Tuple[int, str]]:
        matches: List[Tuple[int, str]] = []
        node: Optional[_ACNode] = self.root
        for idx, ch in enumerate(text):
            while node is not None and ch not in node.children:
                node = node.fail
            node = node.children[ch] if node is not None else self.root
            if node.outputs:
                for pat in node.outputs:
                    matches.append((idx - len(pat) + 1, pat))
        return matches


def shannon_entropy(text: str) -> float:
    """Computes Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_placeholder_or_env(value: str) -> bool:
    lowered = value.strip().lower()
    if lowered.startswith(("$", "env:", "http://", "https://")):
        return True
    return any(token in lowered for token in PLACEHOLDER_TOKENS)


def _looks_like_keyword_secret(value: str) -> bool:
    cleaned = value.strip()
    if len(cleaned) < 8:
        return False
    return not _is_placeholder_or_env(cleaned)


def _has_mixed_char_classes(value: str) -> bool:
    has_lower = any(ch.islower() for ch in value)
    has_upper = any(ch.isupper() for ch in value)
    has_digit = any(ch.isdigit() for ch in value)
    return has_lower and has_upper and has_digit


def _is_high_entropy_token(
    value: str, min_length: int = 20, min_entropy: float = 4.2
) -> Tuple[bool, float]:
    cleaned = value.strip()
    if len(cleaned) < min_length:
        return False, 0.0
    if any(ch.isspace() for ch in cleaned):
        return False, 0.0
    if "/" in cleaned or "\\" in cleaned:
        return False, 0.0
    if _is_placeholder_or_env(cleaned):
        return False, 0.0
    if not _has_mixed_char_classes(cleaned):
        return False, 0.0

    ent = shannon_entropy(cleaned)
    return ent >= min_entropy, ent


def _collect_docstring_ids(tree: ast.AST) -> Set[int]:
    doc_ids: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                doc_ids.add(id(node.body[0].value))
    return doc_ids


class SecretAndEntropyVisitor(ast.NodeVisitor):
    """
    Three-signal CWE-798 detector combining:
    1. Keyword-based secret variable assignments
    2. Aho-Corasick multi-pattern token prefix signatures
    3. Shannon entropy screening for unlabeled opaque tokens
    """

    def __init__(
        self,
        source_lines: Sequence[str],
        rel_path: str,
        matcher: AhoCorasickMatcher,
        docstring_ids: Set[int],
    ) -> None:
        self.source_lines = source_lines
        self.rel_path = rel_path
        self.matcher = matcher
        self.docstring_ids = docstring_ids
        self.findings: List[VulnerabilityFinding] = []
        self._reported_lines: Set[int] = set()

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if self._check_named_assignment(node, target.id, val):
                        break
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if (
            isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            self._check_named_assignment(node, node.target.id, node.value.value)
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if id(node) in self.docstring_ids or not isinstance(node.value, str):
            return
        line = getattr(node, "lineno", 1)
        if line in self._reported_lines:
            return

        val = node.value
        if _is_placeholder_or_env(val):
            return

        sig_matches = self.matcher.search(val)
        if sig_matches:
            prefix = sig_matches[0][1]
            self._record(
                node=node,
                sink=f"signature:{prefix}",
                description=f"Inline string literal matches credential prefix signature '{prefix}'.",
            )
            return

        is_high, ent = _is_high_entropy_token(val)
        if is_high:
            self._record(
                node=node,
                sink="entropy:inline",
                description=f"High-entropy opaque string literal detected ({ent:.2f} bits/char), likely a hardcoded credential.",
            )

    def _check_named_assignment(self, node: ast.AST, var_name: str, val: str) -> bool:
        line = getattr(node, "lineno", 1)
        if line in self._reported_lines:
            return False

        lowered_name = var_name.lower()
        if any(kw in lowered_name for kw in SECRET_VAR_KEYWORDS) and _looks_like_keyword_secret(val):
            self._record(
                node=node,
                sink=f"assign:{var_name}",
                description=f"Variable '{var_name}' appears to store a hardcoded secret literal in source code.",
            )
            return True

        if not _is_placeholder_or_env(val):
            sig_matches = self.matcher.search(val)
            if sig_matches:
                prefix = sig_matches[0][1]
                self._record(
                    node=node,
                    sink=f"signature:{var_name}",
                    description=f"Variable '{var_name}' holds a string matching credential prefix signature '{prefix}'.",
                )
                return True

            is_high, ent = _is_high_entropy_token(val)
            if is_high:
                self._record(
                    node=node,
                    sink=f"entropy:{var_name}",
                    description=f"Variable '{var_name}' holds a high-entropy token ({ent:.2f} bits/char), likely a hardcoded secret.",
                )
                return True

        return False

    def _record(self, node: ast.AST, sink: str, description: str) -> None:
        line = getattr(node, "lineno", 1)
        if line in self._reported_lines:
            return
        self._reported_lines.add(line)

        col = getattr(node, "col_offset", 0) + 1
        end_line = getattr(node, "end_lineno", line) or line
        snippet = self.source_lines[line - 1].strip() if 0 <= line - 1 < len(self.source_lines) else ""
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
                description=description,
                remediation="Load credentials from environment variables or a dedicated secrets manager.",
                fingerprint=fp,
                is_tainted=False,
                taint_trace=(),
            )
        )


class SecretScanner:
    """Orchestrates Aho-Corasick signature + Shannon entropy CWE-798 scanning."""

    def __init__(self, extra_signatures: Sequence[str] = ()) -> None:
        patterns = list(DEFAULT_SECRET_SIGNATURES) + list(extra_signatures)
        self.matcher = AhoCorasickMatcher(patterns)

    def scan_ast(
        self, tree: ast.Module, source_lines: Sequence[str], rel_path: str
    ) -> List[VulnerabilityFinding]:
        doc_ids = _collect_docstring_ids(tree)
        visitor = SecretAndEntropyVisitor(source_lines, rel_path, self.matcher, doc_ids)
        visitor.visit(tree)
        return visitor.findings