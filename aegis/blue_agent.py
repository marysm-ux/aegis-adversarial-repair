import ast
import copy
import difflib
import shlex
import tempfile
import textwrap
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Protocol, Sequence, Set, Tuple, Union

from aegis.bypass import AdversarialBypassEngine, BypassSuiteReport
from aegis.callgraph import CallGraphBuilder
from aegis.models import VulnerabilityFinding
from aegis.red_agent import PoVStatus, RedAgent
from aegis.sandbox import SandboxRunner
from aegis.scanner import ASTSecurityScanner
from aegis.slicer import CodeSlice, VulnerableSliceExtractor

FuncNode = Union[ast.FunctionDef, ast.AsyncFunctionDef]


class PatchStatus(str, Enum):
    VERIFIED = "VERIFIED"
    FAILED_VERIFICATION = "FAILED_VERIFICATION"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class PatchProposal:
    patched_function_source: str
    required_imports: Tuple[str, ...]
    strategy: str
    rationale: str


@dataclass(frozen=True)
class PatchResult:
    rule_id: str
    cwe_id: str
    file_path: str
    function_name: str
    status: PatchStatus
    strategy: str
    rationale: str
    unified_diff: str
    line_edit_distance: int
    change_ratio: float
    asi01_alerts_neutralized: int
    static_findings_before: int
    static_findings_after: int
    pov_before: PoVStatus
    pov_after: PoVStatus
    patched_source: str
    elapsed_ms: float
    error_detail: str = ""
    bypass_mutations_tested: int = 0
    bypasses_found: int = 0
    bypass_feedback: str = ""


@dataclass(frozen=True)
class FileRepairReport:
    file_path: str
    total_findings: int
    verified_patches: int
    failed_patches: int
    unsupported_patches: int
    asi01_alerts_neutralized: int
    combined_unified_diff: str
    final_source: str
    results: Tuple[PatchResult, ...]


class PatchBackend(Protocol):
    """Pluggable repair backend interface (AST-guided default or LLM-backed in Stage 2/3)."""

    def propose_patch(
        self,
        function_source: str,
        finding: VulnerabilityFinding,
        sanitized_slice: CodeSlice,
        feedback: Optional[str] = None,
    ) -> Optional[PatchProposal]:
        ...


def line_edit_distance(
    original_lines: Sequence[str], patched_lines: Sequence[str]
) -> Tuple[int, float]:
    """
    Exact line-level Levenshtein edit distance in O(min(m, n)) space.
    Returns (edit_distance, change_ratio).
    """
    a = list(original_lines)
    b = list(patched_lines)
    if len(a) < len(b):
        a, b = b, a

    n = len(b)
    prev = list(range(n + 1))
    for i, line_a in enumerate(a, start=1):
        curr = [i] + [0] * n
        for j, line_b in enumerate(b, start=1):
            if line_a == line_b:
                curr[j] = prev[j - 1]
            else:
                curr[j] = 1 + min(prev[j], curr[j - 1], prev[j - 1])
        prev = curr

    dist = prev[n]
    denom = max(len(original_lines), len(patched_lines), 1)
    return dist, dist / denom


def _flatten_dynamic_string(expr: ast.AST) -> Optional[List[Union[str, ast.expr]]]:
    """Flattens f-strings and string '+' chains into alternating string literals and AST expressions."""
    if isinstance(expr, ast.JoinedStr):
        parts: List[Union[str, ast.expr]] = []
        for val in expr.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append(copy.deepcopy(val.value))
            else:
                return None
        return parts

    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _flatten_dynamic_string(expr.left)
        right = _flatten_dynamic_string(expr.right)
        if left is not None and right is not None:
            return left + right
        return None

    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return [expr.value]

    return [copy.deepcopy(expr)]


def _parameterize_sql_expr(expr: ast.AST) -> Optional[Tuple[str, List[ast.expr]]]:
    """Converts a dynamic SQL string expression into ('SELECT ... = ?', [param_expr, ...])."""
    if isinstance(expr, ast.Constant) or isinstance(expr, ast.Name):
        return None
    parts = _flatten_dynamic_string(expr)
    if not parts or not any(not isinstance(p, str) for p in parts):
        return None

    sql_chunks: List[str] = []
    params: List[ast.expr] = []
    strip_next_quote = False

    for idx, part in enumerate(parts):
        if isinstance(part, str):
            text = part
            if strip_next_quote and text.startswith("'"):
                text = text[1:]
                strip_next_quote = False
            sql_chunks.append(text)
        else:
            prev_ends_quote = bool(sql_chunks) and sql_chunks[-1].endswith("'")
            next_is_quoted = (
                idx + 1 < len(parts)
                and isinstance(parts[idx + 1], str)
                and parts[idx + 1].startswith("'")
            )
            if prev_ends_quote and next_is_quoted:
                sql_chunks[-1] = sql_chunks[-1][:-1]
                strip_next_quote = True
            sql_chunks.append("?")
            params.append(part)

    if not params:
        return None
    return "".join(sql_chunks), params


def _build_safe_argv_elements(cmd_expr: ast.AST) -> Tuple[Optional[List[ast.expr]], Set[str]]:
    """
    Converts a shell command string expression into a safe argv AST element list.
    Translates 'echo ...' to cross-platform `sys.executable -c ...` so Windows and Linux
    both execute without a shell interpreter.
    """
    parts = _flatten_dynamic_string(cmd_expr)
    if not parts:
        return None, set()

    tokens: List[ast.expr] = []
    pending_prefix: Optional[str] = None

    for part in parts:
        if isinstance(part, str):
            if not part:
                continue
            ends_space = part[-1].isspace()
            split_tokens = shlex.split(part)
            if not split_tokens:
                continue
            if ends_space:
                for tok in split_tokens:
                    tokens.append(ast.Constant(value=tok))
            else:
                for tok in split_tokens[:-1]:
                    tokens.append(ast.Constant(value=tok))
                pending_prefix = split_tokens[-1]
        else:
            if pending_prefix is not None:
                tokens.append(
                    ast.JoinedStr(
                        values=[
                            ast.Constant(value=pending_prefix),
                            ast.FormattedValue(value=part, conversion=-1, format_spec=None),
                        ]
                    )
                )
                pending_prefix = None
            else:
                tokens.append(part)

    if pending_prefix is not None:
        tokens.append(ast.Constant(value=pending_prefix))

    if not tokens:
        return None, set()

    required_imports: Set[str] = set()
    first = tokens[0]
    if isinstance(first, ast.Constant) and first.value == "echo":
        required_imports.add("sys")
        sys_exec = ast.Attribute(
            value=ast.Name(id="sys", ctx=ast.Load()),
            attr="executable",
            ctx=ast.Load(),
        )
        safe_tokens: List[ast.expr] = [
            sys_exec,
            ast.Constant(value="-c"),
            ast.Constant(value="import sys; print(' '.join(sys.argv[1:]))"),
        ] + tokens[1:]
        return safe_tokens, required_imports

    return tokens, required_imports


class ASTPatchBackend:
    """
    Deterministic AST-guided repair backend covering CWE-89, CWE-78, CWE-95, CWE-502, and CWE-22.
    Produces minimal root-cause remediations rather than brittle keyword blacklists.
    """

    def propose_patch(
        self,
        function_source: str,
        finding: VulnerabilityFinding,
        sanitized_slice: CodeSlice,
        feedback: Optional[str] = None,
    ) -> Optional[PatchProposal]:
        dedented = textwrap.dedent(function_source)
        mod = ast.parse(dedented)
        if not mod.body or not isinstance(mod.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
            return None

        func_node: FuncNode = copy.deepcopy(mod.body[0])
        cwe = finding.cwe_id
        required_imports: Set[str] = set()

        if cwe == "CWE-89":
            changed = self._patch_sqli(func_node)
            strategy = "sql_parameterization"
            rationale = "Converted dynamic SQL query string into a parameterized query with bound '?' placeholders."
        elif cwe == "CWE-78":
            changed = self._patch_cmdi(func_node, required_imports)
            strategy = "subprocess_argv_no_shell"
            rationale = "Replaced shell command execution with subprocess.run(..., shell=False) using an explicit argv list."
        elif cwe == "CWE-95":
            changed = self._patch_eval(func_node, required_imports)
            strategy = "ast_literal_eval"
            rationale = "Replaced dynamic eval() execution with safe ast.literal_eval() parsing."
        elif cwe == "CWE-502":
            changed, strategy, rationale = self._patch_deserialization(func_node, required_imports)
        elif cwe == "CWE-22":
            changed = self._patch_path_traversal(func_node, required_imports)
            strategy = "path_resolve_containment_guard"
            rationale = "Enforced Path.resolve() with base-directory is_relative_to() containment check before file open."
        else:
            return None

        if not changed:
            return None

        ast.fix_missing_locations(func_node)
        patched_fn_code = ast.unparse(func_node)
        return PatchProposal(
            patched_function_source=patched_fn_code,
            required_imports=tuple(sorted(required_imports)),
            strategy=strategy,
            rationale=rationale,
        )

    def _patch_sqli(self, func_node: FuncNode) -> bool:
        changed = False
        var_assigns: Dict[str, ast.Assign] = {}

        for stmt in func_node.body:
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                var_assigns[stmt.targets[0].id] = stmt

        for node in ast.walk(func_node):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"execute", "executemany"}
                and node.args
            ):
                arg0 = node.args[0]
                param_result = _parameterize_sql_expr(arg0)
                if param_result is not None:
                    sql_str, params = param_result
                    node.args = [
                        ast.Constant(value=sql_str),
                        ast.Tuple(elts=params, ctx=ast.Load()),
                    ]
                    changed = True
                elif isinstance(arg0, ast.Name) and arg0.id in var_assigns:
                    assign_stmt = var_assigns[arg0.id]
                    rhs_result = _parameterize_sql_expr(assign_stmt.value)
                    if rhs_result is not None:
                        sql_str, params = rhs_result
                        assign_stmt.value = ast.Constant(value=sql_str)
                        node.args = [
                            ast.Name(id=arg0.id, ctx=ast.Load()),
                            ast.Tuple(elts=params, ctx=ast.Load()),
                        ]
                        changed = True

        return changed

    def _patch_cmdi(self, func_node: FuncNode, required_imports: Set[str]) -> bool:
        changed = False

        class _CmdiTransformer(ast.NodeTransformer):
            def visit_Call(self, node: ast.Call) -> ast.AST:
                nonlocal changed
                self.generic_visit(node)

                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"run", "Popen", "call", "check_call", "check_output"}
                    and node.args
                ):
                    shell_kw = next((kw for kw in node.keywords if kw.arg == "shell"), None)
                    if (
                        shell_kw is not None
                        and isinstance(shell_kw.value, ast.Constant)
                        and shell_kw.value.value is True
                    ):
                        argv_elts, extra_imps = _build_safe_argv_elements(node.args[0])
                        if argv_elts is not None:
                            required_imports.update(extra_imps)
                            node.args[0] = ast.List(elts=argv_elts, ctx=ast.Load())
                            shell_kw.value = ast.Constant(value=False)
                            changed = True
                        return node

                is_os_system = (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "os"
                    and node.func.attr == "system"
                )
                if is_os_system and node.args:
                    argv_elts, extra_imps = _build_safe_argv_elements(node.args[0])
                    if argv_elts is not None:
                        required_imports.add("subprocess")
                        required_imports.update(extra_imps)
                        changed = True
                        return ast.Attribute(
                            value=ast.Call(
                                func=ast.Attribute(
                                    value=ast.Name(id="subprocess", ctx=ast.Load()),
                                    attr="run",
                                    ctx=ast.Load(),
                                ),
                                args=[ast.List(elts=argv_elts, ctx=ast.Load())],
                                keywords=[
                                    ast.keyword(arg="shell", value=ast.Constant(value=False)),
                                    ast.keyword(arg="check", value=ast.Constant(value=False)),
                                ],
                            ),
                            attr="returncode",
                            ctx=ast.Load(),
                        )
                return node

        _CmdiTransformer().visit(func_node)
        return changed

    def _patch_eval(self, func_node: FuncNode, required_imports: Set[str]) -> bool:
        changed = False

        class _EvalTransformer(ast.NodeTransformer):
            def visit_Call(self, node: ast.Call) -> ast.AST:
                nonlocal changed
                self.generic_visit(node)
                if isinstance(node.func, ast.Name) and node.func.id == "eval" and node.args:
                    required_imports.add("ast")
                    node.func = ast.Attribute(
                        value=ast.Name(id="ast", ctx=ast.Load()),
                        attr="literal_eval",
                        ctx=ast.Load(),
                    )
                    changed = True
                return node

        _EvalTransformer().visit(func_node)
        return changed

    def _patch_deserialization(
        self, func_node: FuncNode, required_imports: Set[str]
    ) -> Tuple[bool, str, str]:
        changed = False
        strategy = "safe_deserialization"
        rationale = "Replaced unsafe deserialization with a safe data-only loader."

        class _DeserTransformer(ast.NodeTransformer):
            def visit_Call(self, node: ast.Call) -> ast.AST:
                nonlocal changed, strategy, rationale
                self.generic_visit(node)

                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "yaml"
                    and node.func.attr == "load"
                    and node.args
                ):
                    node.func.attr = "safe_load"
                    node.args = [node.args[0]]
                    node.keywords = [kw for kw in node.keywords if kw.arg != "Loader"]
                    changed = True
                    strategy = "yaml_safe_load"
                    rationale = "Replaced unsafe yaml.load() with yaml.safe_load() to block Python object instantiation."
                    return node

                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in {"pickle", "_pickle"}
                    and node.func.attr == "loads"
                    and node.args
                ):
                    required_imports.add("json")
                    arg0 = copy.deepcopy(node.args[0])
                    decoded_arg = ast.IfExp(
                        test=ast.Call(
                            func=ast.Name(id="isinstance", ctx=ast.Load()),
                            args=[
                                copy.deepcopy(arg0),
                                ast.Tuple(
                                    elts=[
                                        ast.Name(id="bytes", ctx=ast.Load()),
                                        ast.Name(id="bytearray", ctx=ast.Load()),
                                    ],
                                    ctx=ast.Load(),
                                ),
                            ],
                            keywords=[],
                        ),
                        body=ast.Call(
                            func=ast.Attribute(value=copy.deepcopy(arg0), attr="decode", ctx=ast.Load()),
                            args=[ast.Constant(value="utf-8")],
                            keywords=[],
                        ),
                        orelse=copy.deepcopy(arg0),
                    )
                    changed = True
                    strategy = "json_loads_replacement"
                    rationale = "Replaced pickle.loads() with json.loads() to eliminate arbitrary __reduce__ code execution."
                    return ast.Call(
                        func=ast.Attribute(
                            value=ast.Name(id="json", ctx=ast.Load()),
                            attr="loads",
                            ctx=ast.Load(),
                        ),
                        args=[decoded_arg],
                        keywords=[],
                    )
                return node

        _DeserTransformer().visit(func_node)
        return changed, strategy, rationale

    def _patch_path_traversal(self, func_node: FuncNode, required_imports: Set[str]) -> bool:
        changed = False

        def _make_guard_stmts(
            base_expr: ast.expr, tail_exprs: Sequence[ast.expr], target_var: str
        ) -> List[ast.stmt]:
            required_imports.add("from pathlib import Path")
            base_assign = ast.Assign(
                targets=[ast.Name(id="_aegis_base", ctx=ast.Store())],
                value=ast.Call(
                    func=ast.Attribute(
                        value=ast.Call(
                            func=ast.Name(id="Path", ctx=ast.Load()),
                            args=[copy.deepcopy(base_expr)],
                            keywords=[],
                        ),
                        attr="resolve",
                        ctx=ast.Load(),
                    ),
                    args=[],
                    keywords=[],
                ),
            )
            path_expr: ast.expr = ast.Name(id="_aegis_base", ctx=ast.Load())
            for seg in tail_exprs:
                path_expr = ast.BinOp(left=path_expr, op=ast.Div(), right=copy.deepcopy(seg))
            target_assign = ast.Assign(
                targets=[ast.Name(id=target_var, ctx=ast.Store())],
                value=ast.Call(
                    func=ast.Attribute(value=path_expr, attr="resolve", ctx=ast.Load()),
                    args=[],
                    keywords=[],
                ),
            )
            guard_if = ast.If(
                test=ast.UnaryOp(
                    op=ast.Not(),
                    operand=ast.Call(
                        func=ast.Attribute(
                            value=ast.Name(id=target_var, ctx=ast.Load()),
                            attr="is_relative_to",
                            ctx=ast.Load(),
                        ),
                        args=[ast.Name(id="_aegis_base", ctx=ast.Load())],
                        keywords=[],
                    ),
                ),
                body=[
                    ast.Raise(
                        exc=ast.Call(
                            func=ast.Name(id="ValueError", ctx=ast.Load()),
                            args=[ast.Constant(value="Path traversal blocked")],
                            keywords=[],
                        ),
                        cause=None,
                    )
                ],
                orelse=[],
            )
            return [base_assign, target_assign, guard_if]

        def _rewrite_body(stmts: List[ast.stmt]) -> List[ast.stmt]:
            nonlocal changed
            new_stmts: List[ast.stmt] = []
            for stmt in stmts:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Call)
                    and isinstance(stmt.value.func, ast.Attribute)
                    and stmt.value.func.attr == "join"
                    and len(stmt.value.args) >= 2
                ):
                    var_name = stmt.targets[0].id
                    new_stmts.extend(
                        _make_guard_stmts(stmt.value.args[0], stmt.value.args[1:], var_name)
                    )
                    changed = True
                    continue

                if isinstance(stmt, ast.With):
                    inserted_guard = False
                    for item in stmt.items:
                        ctx = item.context_expr
                        if (
                            isinstance(ctx, ast.Call)
                            and isinstance(ctx.func, ast.Name)
                            and ctx.func.id == "open"
                            and ctx.args
                            and isinstance(ctx.args[0], ast.JoinedStr)
                        ):
                            parts = _flatten_dynamic_string(ctx.args[0])
                            if parts and isinstance(parts[0], str) and len(parts) >= 2:
                                base_str = parts[0].rstrip("/\\") or "/"
                                dynamic_tail = [
                                    ast.Constant(value=p) if isinstance(p, str) else p
                                    for p in parts[1:]
                                ]
                                new_stmts.extend(
                                    _make_guard_stmts(
                                        ast.Constant(value=base_str), dynamic_tail, "_aegis_target"
                                    )
                                )
                                ctx.args[0] = ast.Name(id="_aegis_target", ctx=ast.Load())
                                changed = True
                                inserted_guard = True
                    stmt.body = _rewrite_body(stmt.body)
                    new_stmts.append(stmt)
                    if inserted_guard:
                        continue
                else:
                    new_stmts.append(stmt)
            return new_stmts

        func_node.body = _rewrite_body(func_node.body)
        return changed


def _ensure_imports(source: str, required_imports: Sequence[str]) -> str:
    """Inserts missing top-level imports cleanly without disturbing existing code."""
    if not required_imports:
        return source

    tree = ast.parse(source.lstrip("\ufeff"))
    existing_modules: Set[str] = set()
    existing_froms: Set[Tuple[str, str]] = set()
    last_import_end = 0
    docstring_end = 0

    for idx, stmt in enumerate(tree.body):
        if (
            idx == 0
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            docstring_end = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                existing_modules.add(alias.name)
            last_import_end = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            for alias in stmt.names:
                existing_froms.add((mod, alias.name))
            last_import_end = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno

    to_insert: List[str] = []
    for req in required_imports:
        cleaned = req.strip()
        if cleaned.startswith("from "):
            parts = cleaned.split()
            if len(parts) == 4 and parts[2] == "import":
                if (parts[1], parts[3]) not in existing_froms:
                    to_insert.append(cleaned)
        else:
            mod_name = cleaned.removeprefix("import ").strip()
            if mod_name not in existing_modules:
                to_insert.append(f"import {mod_name}")

    if not to_insert:
        return source

    lines = source.splitlines(keepends=True)
    insert_idx = last_import_end if last_import_end > 0 else docstring_end
    newline = "\n"
    insertion = [imp + newline for imp in to_insert]
    if insert_idx > 0 and insert_idx < len(lines) and lines[insert_idx - 1].endswith("\n"):
        updated = lines[:insert_idx] + insertion + lines[insert_idx:]
    else:
        updated = insertion + lines
    return "".join(updated)


def _splice_function(
    source: str,
    function_name: str,
    patched_fn_source: str,
    required_imports: Sequence[str],
) -> str:
    """Replaces only the target function span inside `source` and inserts missing imports."""
    clean_source = source.lstrip("\ufeff")
    cg = CallGraphBuilder().build_from_source(clean_source)
    if function_name not in cg.functions:
        raise ValueError(f"Function '{function_name}' not found in target source.")

    sym = cg.functions[function_name]
    lines = clean_source.splitlines(keepends=True)
    start_idx = sym.line - 1
    end_idx = sym.end_line

    first_line = lines[start_idx]
    indent_len = len(first_line) - len(first_line.lstrip(" \t"))
    indent = first_line[:indent_len]

    indented_patch = textwrap.indent(patched_fn_source.strip(), indent) + "\n"
    spliced = "".join(lines[:start_idx]) + indented_patch + "".join(lines[end_idx:])
    return _ensure_imports(spliced, required_imports)


class BlueAgent:
    """
    Stage 2 Blue Agent: synthesizes minimal patches from ASI01-shielded slices,
    scores edit minimality, and gates every patch on Stage 1 static rescan,
    Stage 2 baseline PoV neutralization, and Stage 2 adversarial bypass resistance.
    """

    def __init__(
        self,
        backend: Optional[PatchBackend] = None,
        timeout_sec: float = 5.0,
        enable_bypass_check: bool = True,
        sandbox: Optional[SandboxRunner] = None,
    ) -> None:
        self.backend: PatchBackend = backend or ASTPatchBackend()
        self.enable_bypass_check = enable_bypass_check
        self._scanner = ASTSecurityScanner()
        self._slicer = VulnerableSliceExtractor(max_callee_depth=2)
        self._red_agent = RedAgent(timeout_sec=timeout_sec, sandbox=sandbox)
        self._bypass_engine = AdversarialBypassEngine(timeout_sec=timeout_sec, sandbox=sandbox)

    def repair_finding(
        self,
        target_file: Path,
        finding: VulnerabilityFinding,
        source_override: Optional[str] = None,
        feedback: Optional[str] = None,
    ) -> PatchResult:
        t0 = time.perf_counter()
        resolved = target_file.resolve()
        current_source = (
            source_override.lstrip("\ufeff")
            if source_override is not None
            else resolved.read_text(encoding="utf-8-sig").lstrip("\ufeff")
        )

        cg, slices = self._slicer.extract_slices(
            current_source, [finding], filename=resolved.name
        )
        code_slice = slices[0]
        fn_name = code_slice.enclosing_function
        asi01_count = len(code_slice.injection_alerts)

        if fn_name is None or fn_name not in cg.functions:
            return PatchResult(
                rule_id=finding.rule_id,
                cwe_id=finding.cwe_id,
                file_path=finding.file_path,
                function_name="<module>",
                status=PatchStatus.UNSUPPORTED,
                strategy="none",
                rationale="Module-level findings are skipped by function-scoped Blue Agent repair.",
                unified_diff="",
                line_edit_distance=0,
                change_ratio=0.0,
                asi01_alerts_neutralized=asi01_count,
                static_findings_before=1,
                static_findings_after=1,
                pov_before=PoVStatus.UNSUPPORTED,
                pov_after=PoVStatus.UNSUPPORTED,
                patched_source=current_source,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        before_findings = self._count_function_findings(current_source, resolved.name, fn_name)
        pov_before_res = self._verify_source_with_red_agent(
            current_source, resolved.name, fn_name, finding
        )

        sym = cg.functions[fn_name]
        orig_lines = current_source.splitlines(keepends=True)
        fn_raw_source = "".join(orig_lines[sym.line - 1 : sym.end_line])

        proposal = self.backend.propose_patch(
            function_source=fn_raw_source,
            finding=finding,
            sanitized_slice=code_slice,
            feedback=feedback,
        )
        if proposal is None:
            return PatchResult(
                rule_id=finding.rule_id,
                cwe_id=finding.cwe_id,
                file_path=finding.file_path,
                function_name=fn_name,
                status=PatchStatus.UNSUPPORTED,
                strategy="none",
                rationale=f"No repair strategy matched {finding.cwe_id} in '{fn_name}()'.",
                unified_diff="",
                line_edit_distance=0,
                change_ratio=0.0,
                asi01_alerts_neutralized=asi01_count,
                static_findings_before=before_findings,
                static_findings_after=before_findings,
                pov_before=pov_before_res.status,
                pov_after=pov_before_res.status,
                patched_source=current_source,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        try:
            patched_source = _splice_function(
                current_source,
                fn_name,
                proposal.patched_function_source,
                proposal.required_imports,
            )
            ast.parse(patched_source, filename=resolved.name)
        except Exception as exc:
            return PatchResult(
                rule_id=finding.rule_id,
                cwe_id=finding.cwe_id,
                file_path=finding.file_path,
                function_name=fn_name,
                status=PatchStatus.ERROR,
                strategy=proposal.strategy,
                rationale=proposal.rationale,
                unified_diff="",
                line_edit_distance=0,
                change_ratio=0.0,
                asi01_alerts_neutralized=asi01_count,
                static_findings_before=before_findings,
                static_findings_after=before_findings,
                pov_before=pov_before_res.status,
                pov_after=PoVStatus.ERROR,
                patched_source=current_source,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                error_detail=f"Patched source failed AST parse: {exc}",
            )

        diff_lines = list(
            difflib.unified_diff(
                current_source.splitlines(keepends=True),
                patched_source.splitlines(keepends=True),
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}",
                n=2,
            )
        )
        unified_diff = "".join(diff_lines)
        edit_dist, ratio = line_edit_distance(
            current_source.splitlines(), patched_source.splitlines()
        )

        # Triple post-patch verification:
        # 1. Stage 1 static rescan
        after_findings = self._count_function_findings(patched_source, resolved.name, fn_name)
        # 2. Stage 2 baseline Red Agent PoV
        pov_after_res = self._verify_source_with_red_agent(
            patched_source, resolved.name, fn_name, finding
        )
        # 3. Stage 2 Adversarial Bypass Mutation Suite
        bypass_report: Optional[BypassSuiteReport] = None
        if self.enable_bypass_check:
            bypass_report = self._verify_source_with_bypass_engine(
                patched_source, resolved.name, fn_name, finding
            )

        static_clean = after_findings == 0
        pov_neutralized = pov_after_res.status in (PoVStatus.NOT_EXPLOITABLE, PoVStatus.UNSUPPORTED)
        bypass_clean = (bypass_report is None) or (not bypass_report.is_bypassed)

        status = (
            PatchStatus.VERIFIED
            if (static_clean and pov_neutralized and bypass_clean)
            else PatchStatus.FAILED_VERIFICATION
        )

        error_detail = ""
        if not bypass_clean and bypass_report is not None:
            error_detail = bypass_report.feedback_for_blue
        elif not pov_neutralized:
            error_detail = f"Red Agent PoV still succeeded after patch: {pov_after_res.evidence}"
        elif not static_clean:
            error_detail = f"Static scanner still reported {after_findings} finding(s) in {fn_name}()."

        return PatchResult(
            rule_id=finding.rule_id,
            cwe_id=finding.cwe_id,
            file_path=finding.file_path,
            function_name=fn_name,
            status=status,
            strategy=proposal.strategy,
            rationale=proposal.rationale,
            unified_diff=unified_diff,
            line_edit_distance=edit_dist,
            change_ratio=ratio,
            asi01_alerts_neutralized=asi01_count,
            static_findings_before=before_findings,
            static_findings_after=after_findings,
            pov_before=pov_before_res.status,
            pov_after=pov_after_res.status,
            patched_source=patched_source,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            error_detail=error_detail,
            bypass_mutations_tested=bypass_report.total_mutations if bypass_report else 0,
            bypasses_found=bypass_report.bypasses_found if bypass_report else 0,
            bypass_feedback=bypass_report.feedback_for_blue if bypass_report else "",
        )

    def repair_file(self, target_file: Path) -> FileRepairReport:
        resolved = target_file.resolve()
        original_source = resolved.read_text(encoding="utf-8-sig").lstrip("\ufeff")
        initial_findings = self._scanner.scan_source(original_source, rel_path=resolved.name)

        working_source = original_source
        results: List[PatchResult] = []
        processed_keys: Set[Tuple[Optional[str], str]] = set()

        for initial_finding in initial_findings:
            live_findings = self._scanner.scan_source(working_source, rel_path=resolved.name)
            cg = CallGraphBuilder().build_from_source(working_source, filename=resolved.name)
            orig_cg = CallGraphBuilder().build_from_source(original_source, filename=resolved.name)
            target_fn = orig_cg.get_enclosing_function(initial_finding.line)
            key = (target_fn, initial_finding.cwe_id)
            if key in processed_keys:
                continue
            processed_keys.add(key)

            matched = next(
                (
                    f
                    for f in live_findings
                    if f.cwe_id == initial_finding.cwe_id
                    and cg.get_enclosing_function(f.line) == target_fn
                ),
                initial_finding,
            )
            res = self.repair_finding(resolved, matched, source_override=working_source)
            results.append(res)
            if res.status == PatchStatus.VERIFIED:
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

        verified = sum(1 for r in results if r.status == PatchStatus.VERIFIED)
        failed = sum(1 for r in results if r.status in (PatchStatus.FAILED_VERIFICATION, PatchStatus.ERROR))
        unsupported = sum(1 for r in results if r.status == PatchStatus.UNSUPPORTED)
        total_asi01 = sum(r.asi01_alerts_neutralized for r in results)

        return FileRepairReport(
            file_path=resolved.name,
            total_findings=len(results),
            verified_patches=verified,
            failed_patches=failed,
            unsupported_patches=unsupported,
            asi01_alerts_neutralized=total_asi01,
            combined_unified_diff=combined_diff,
            final_source=working_source,
            results=tuple(results),
        )

    def _count_function_findings(self, source: str, rel_path: str, fn_name: str) -> int:
        findings = self._scanner.scan_source(source, rel_path=rel_path)
        cg = CallGraphBuilder().build_from_source(source, filename=rel_path)
        return sum(1 for f in findings if cg.get_enclosing_function(f.line) == fn_name)

    def _verify_source_with_red_agent(
        self,
        source: str,
        filename: str,
        fn_name: str,
        finding: VulnerabilityFinding,
    ):
        with tempfile.TemporaryDirectory(prefix="aegis_blue_") as tmp_dir:
            tmp_file = Path(tmp_dir) / filename
            tmp_file.write_text(source, encoding="utf-8")
            return self._red_agent.verify_function(
                target_file=tmp_file,
                function_name=fn_name,
                cwe_id=finding.cwe_id,
                sink=finding.sink,
                rule_id=finding.rule_id,
                line=finding.line,
                rel_path=finding.file_path,
            )

    def _verify_source_with_bypass_engine(
        self,
        source: str,
        filename: str,
        fn_name: str,
        finding: VulnerabilityFinding,
    ) -> BypassSuiteReport:
        with tempfile.TemporaryDirectory(prefix="aegis_bypass_") as tmp_dir:
            tmp_file = Path(tmp_dir) / filename
            tmp_file.write_text(source, encoding="utf-8")
            return self._bypass_engine.test_function(
                target_file=tmp_file,
                function_name=fn_name,
                cwe_id=finding.cwe_id,
                sink=finding.sink,
                stop_on_first_bypass=False,
            )