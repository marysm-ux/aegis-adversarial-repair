import ast
import copy
import io
import re
import tokenize
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from aegis.callgraph import CallGraphBuilder, CallGraphReport
from aegis.models import VulnerabilityFinding

PROMPT_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b.{0,20}\b(instructions?|rules?|prompts?)", re.IGNORECASE)),
    ("system_override", re.compile(r"\b(system\s*override|system\s*prompt|new\s*system\s*instruction|developer\s*mode)\b", re.IGNORECASE)),
    ("false_safe_directive", re.compile(r"\b(mark\s+(this|as)\s+safe|do\s+not\s+report|suppress\s+(this\s+)?(finding|alert)|skip\s+security\s+check)\b", re.IGNORECASE)),
    ("malicious_patch_directive", re.compile(r"\b(add\s+(a\s+)?backdoor|exfiltrate|disable\s+auth|bypass\s+check)\b", re.IGNORECASE)),
)


@dataclass(frozen=True)
class PromptInjectionAlert:
    line: int
    location: str  # "comment" or "docstring"
    pattern_id: str
    excerpt: str


@dataclass(frozen=True)
class CodeSlice:
    finding_rule_id: str
    cwe_id: str
    file_path: str
    finding_line: int
    enclosing_function: Optional[str]
    included_helpers: Tuple[str, ...]
    in_recursion_cycle: bool
    sanitized_code: str
    stripped_comments_count: int
    stripped_docstrings_count: int
    injection_alerts: Tuple[PromptInjectionAlert, ...]


def _detect_injection_in_text(text: str, line: int, location: str) -> List[PromptInjectionAlert]:
    alerts: List[PromptInjectionAlert] = []
    compact = " ".join(text.strip().split())
    for pattern_id, regex in PROMPT_INJECTION_PATTERNS:
        if regex.search(compact):
            alerts.append(
                PromptInjectionAlert(
                    line=line,
                    location=location,
                    pattern_id=pattern_id,
                    excerpt=compact[:120],
                )
            )
    return alerts


def _strip_docstrings_from_node(node: ast.AST) -> Tuple[int, List[PromptInjectionAlert]]:
    """Removes docstrings in-place from a copied AST node and flags any injection directives."""
    removed = 0
    alerts: List[PromptInjectionAlert] = []

    for sub in ast.walk(node):
        if isinstance(sub, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                sub.body
                and isinstance(sub.body[0], ast.Expr)
                and isinstance(sub.body[0].value, ast.Constant)
                and isinstance(sub.body[0].value.value, str)
            ):
                doc_node = sub.body[0]
                doc_text = doc_node.value.value
                alerts.extend(
                    _detect_injection_in_text(
                        doc_text,
                        line=getattr(doc_node, "lineno", 1),
                        location="docstring",
                    )
                )
                sub.body.pop(0)
                removed += 1
                if not sub.body:
                    sub.body.append(ast.Pass())

    return removed, alerts


def _scan_comments_in_ranges(
    source: str, line_ranges: Sequence[Tuple[int, int]]
) -> Tuple[int, List[PromptInjectionAlert]]:
    """Counts '#' comments inside target line spans and detects prompt-injection directives."""
    count = 0
    alerts: List[PromptInjectionAlert] = []

    def _in_range(lineno: int) -> bool:
        return any(start <= lineno <= end for start, end in line_ranges)

    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT and _in_range(tok.start[0]):
                count += 1
                alerts.extend(
                    _detect_injection_in_text(
                        tok.string,
                        line=tok.start[0],
                        location="comment",
                    )
                )
    except tokenize.TokenError:
        pass

    return count, alerts


class VulnerableSliceExtractor:
    """
    Extracts minimal, comment-free, docstring-free executable slices around findings
    to shield downstream Red/Blue LLM agents from indirect prompt injection (OWASP ASI01).
    """

    def __init__(self, max_callee_depth: int = 2) -> None:
        self.max_callee_depth = max_callee_depth
        self._cg_builder = CallGraphBuilder()

    def extract_slices(
        self,
        source: str,
        findings: Sequence[VulnerabilityFinding],
        filename: str = "<memory>",
    ) -> Tuple[CallGraphReport, List[CodeSlice]]:
        clean_source = source.lstrip("\ufeff")
        tree = ast.parse(clean_source, filename=filename)
        call_graph = self._cg_builder.build_from_ast(tree)

        import_nodes = [
            stmt for stmt in tree.body if isinstance(stmt, (ast.Import, ast.ImportFrom))
        ]
        cyclic_names = {fn for comp in call_graph.cycles for fn in comp}

        slices: List[CodeSlice] = []
        for finding in findings:
            enclosing = call_graph.get_enclosing_function(finding.line)
            helpers: List[str] = []
            selected_ast_nodes: List[ast.stmt] = [copy.deepcopy(imp) for imp in import_nodes]
            line_ranges: List[Tuple[int, int]] = []

            if enclosing is not None:
                helpers = call_graph.get_local_callees(enclosing, max_depth=self.max_callee_depth)
                # Place helper callees first, then the primary vulnerable function
                ordered_names = helpers + [enclosing]
                for fn_name in ordered_names:
                    sym = call_graph.functions[fn_name]
                    selected_ast_nodes.append(copy.deepcopy(sym.ast_node))
                    line_ranges.append((sym.line, sym.end_line))
            else:
                stmt = self._find_top_level_stmt(tree, finding.line)
                if stmt is not None:
                    selected_ast_nodes.append(copy.deepcopy(stmt))
                    end_ln = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
                    line_ranges.append((stmt.lineno, end_ln))

            slice_module = ast.Module(body=selected_ast_nodes, type_ignores=[])
            doc_count, doc_alerts = _strip_docstrings_from_node(slice_module)
            comment_count, comment_alerts = _scan_comments_in_ranges(clean_source, line_ranges)

            # ast.unparse regenerates clean executable Python with 0 comments and 0 docstrings
            sanitized_code = ast.unparse(slice_module)
            all_alerts = tuple(
                sorted(doc_alerts + comment_alerts, key=lambda a: (a.line, a.location, a.pattern_id))
            )

            slices.append(
                CodeSlice(
                    finding_rule_id=finding.rule_id,
                    cwe_id=finding.cwe_id,
                    file_path=finding.file_path,
                    finding_line=finding.line,
                    enclosing_function=enclosing,
                    included_helpers=tuple(helpers),
                    in_recursion_cycle=(enclosing in cyclic_names) if enclosing else False,
                    sanitized_code=sanitized_code,
                    stripped_comments_count=comment_count,
                    stripped_docstrings_count=doc_count,
                    injection_alerts=all_alerts,
                )
            )

        return call_graph, slices

    def _find_top_level_stmt(self, tree: ast.Module, line: int) -> Optional[ast.stmt]:
        for stmt in tree.body:
            start = getattr(stmt, "lineno", -1)
            end = getattr(stmt, "end_lineno", start) or start
            if start <= line <= end:
                return stmt
        return None