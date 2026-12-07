import ast
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from aegis.callgraph import CallGraphBuilder
from aegis.models import Severity, TaintStep, VulnerabilityFinding

UNIVERSAL_SANITIZERS = frozenset({"int", "float", "bool", "len", "uuid.UUID"})

CWE_SANITIZER_CALLS: Dict[str, FrozenSet[str]] = {
    "shlex.quote": frozenset({"CWE-78"}),
    "os.path.basename": frozenset({"CWE-22"}),
    "posixpath.basename": frozenset({"CWE-22"}),
    "ntpath.basename": frozenset({"CWE-22"}),
}

TAINT_SOURCE_CALLS = frozenset(
    {
        "input",
        "builtins.input",
        "os.getenv",
        "os.environ.get",
        "request.args.get",
        "request.form.get",
        "request.headers.get",
        "request.cookies.get",
        "request.get_json",
    }
)

TAINT_SOURCE_SUBSCRIPT_ROOTS = frozenset(
    {
        "sys.argv",
        "os.environ",
        "request.args",
        "request.form",
        "request.headers",
        "request.cookies",
        "request.json",
    }
)

SUBPROCESS_SINKS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }
)

PICKLE_SINKS = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "_pickle.loads",
        "_pickle.load",
        "marshal.loads",
    }
)


@dataclass(frozen=True)
class SinkContract:
    rule_id: str
    cwe_id: str
    title: str
    severity: Severity
    sink: str
    description: str
    remediation: str
    line: int


@dataclass(frozen=True)
class FunctionSummary:
    qualname: str
    param_names: Tuple[str, ...]
    return_param_sanitizers: Dict[int, FrozenSet[str]] = field(default_factory=dict)
    returns_external_source: Optional[str] = None
    external_return_sanitizers: FrozenSet[str] = frozenset()
    sink_params: Dict[int, Tuple[SinkContract, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class TaintState:
    source: str
    trace: Tuple[TaintStep, ...]
    sanitized_for: FrozenSet[str] = frozenset()
    origin_params: FrozenSet[int] = frozenset()
    has_external: bool = False

    def is_tainted_for(self, cwe_id: str) -> bool:
        return "ALL" not in self.sanitized_for and cwe_id not in self.sanitized_for

    def sanitize(self, cwes: FrozenSet[str], step: Optional[TaintStep] = None) -> "TaintState":
        new_trace = self.trace + (step,) if step is not None else self.trace
        return TaintState(
            source=self.source,
            trace=new_trace,
            sanitized_for=self.sanitized_for | cwes,
            origin_params=self.origin_params,
            has_external=self.has_external,
        )


def _merge_envs(env_a: Dict[str, TaintState], env_b: Dict[str, TaintState]) -> Dict[str, TaintState]:
    """
    Sound branch-join:
    - Taint on either branch remains tainted after merge.
    - Only sanitizers applied on BOTH branches survive.
    """
    merged: Dict[str, TaintState] = {}
    for var in set(env_a) | set(env_b):
        in_a = var in env_a
        in_b = var in env_b
        if in_a and in_b:
            sa, sb = env_a[var], env_b[var]
            merged[var] = TaintState(
                source=sa.source,
                trace=sa.trace,
                sanitized_for=sa.sanitized_for & sb.sanitized_for,
                origin_params=sa.origin_params | sb.origin_params,
                has_external=sa.has_external or sb.has_external,
            )
        elif in_a:
            merged[var] = env_a[var]
        else:
            merged[var] = env_b[var]
    return merged


def _block_always_exits(stmts: Sequence[ast.stmt]) -> bool:
    return any(isinstance(stmt, (ast.Return, ast.Raise)) for stmt in stmts)


def _extract_param_names(func: ast.AST, is_method: bool) -> Tuple[str, ...]:
    assert isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef))
    all_args = list(func.args.posonlyargs) + list(func.args.args) + list(func.args.kwonlyargs)
    if func.args.vararg is not None:
        all_args.append(func.args.vararg)
    if func.args.kwarg is not None:
        all_args.append(func.args.kwarg)
    names: List[str] = []
    for idx, arg in enumerate(all_args):
        if is_method and idx == 0 and arg.arg in {"self", "cls"}:
            continue
        names.append(arg.arg)
    return tuple(names)


def _bind_call_args(call: ast.Call, param_names: Tuple[str, ...]) -> Dict[int, ast.AST]:
    bound: Dict[int, ast.AST] = {}
    for idx, arg in enumerate(call.args):
        if idx < len(param_names):
            bound[idx] = arg
    name_to_idx = {name: idx for idx, name in enumerate(param_names)}
    for kw in call.keywords:
        if kw.arg is not None and kw.arg in name_to_idx:
            bound[name_to_idx[kw.arg]] = kw.value
    return bound


class InterproceduralTaintAnalyzer:
    """
    Two-phase interprocedural taint engine:
    1. Computes per-function taint/sanitizer/sink summaries bottom-up over Tarjan SCCs.
    2. Propagates cross-function sources, sanitizers, and wrapper sinks during final scan.
    """

    def __init__(self, source_lines: Sequence[str], rel_path: str) -> None:
        self.source_lines = source_lines
        self.rel_path = rel_path
        self.imports: Dict[str, str] = {}
        self.summaries: Dict[str, FunctionSummary] = {}
        self.findings: List[VulnerabilityFinding] = []

        self._record_findings: bool = True
        self._current_class: Optional[str] = None
        self._return_samples: List[List[TaintState]] = []
        self._collected_sink_params: Dict[int, List[SinkContract]] = {}

    def analyze(self, tree: ast.Module) -> List[VulnerabilityFinding]:
        self._collect_imports(tree)
        self._build_summaries(tree)

        self.findings = []
        self._record_findings = True
        self._current_class = None
        self._analyze_block(tree.body, {})
        return self.findings

    def _build_summaries(self, tree: ast.Module) -> None:
        cg = CallGraphBuilder().build_from_ast(tree)
        self.summaries = {}

        # Bottom-up traversal over Tarjan SCCs (callees summarized before callers)
        for scc in cg.sccs:
            is_cyclic = len(scc) > 1 or (len(scc) == 1 and scc[0] in cg.edges.get(scc[0], ()))
            max_passes = 3 if is_cyclic else 1

            for _ in range(max_passes):
                changed = False
                for qualname in scc:
                    sym = cg.functions[qualname]
                    class_name = qualname.split(".", 1)[0] if "." in qualname else None
                    new_summary = self._summarize_function(qualname, sym.ast_node, class_name)
                    if self.summaries.get(qualname) != new_summary:
                        self.summaries[qualname] = new_summary
                        changed = True
                if not changed:
                    break

    def _summarize_function(
        self,
        qualname: str,
        func: ast.AST,
        class_name: Optional[str],
    ) -> FunctionSummary:
        assert isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef))
        is_method = class_name is not None
        param_names = _extract_param_names(func, is_method=is_method)

        env: Dict[str, TaintState] = {}
        for idx, pname in enumerate(param_names):
            step = TaintStep(
                line=func.lineno,
                col=func.col_offset + 1,
                message=f"Taint source: parameter '{pname}' in {qualname}()",
            )
            env[pname] = TaintState(
                source=f"param:{pname}",
                trace=(step,),
                origin_params=frozenset({idx}),
                has_external=False,
            )

        self._record_findings = False
        self._current_class = class_name
        self._return_samples = []
        self._collected_sink_params = {}
        self._analyze_block(func.body, env)

        param_san: Dict[int, FrozenSet[str]] = {}
        ext_source: Optional[str] = None
        ext_san: FrozenSet[str] = frozenset()

        for sample_states in self._return_samples:
            for st in sample_states:
                for p_idx in st.origin_params:
                    if p_idx not in param_san:
                        param_san[p_idx] = st.sanitized_for
                    else:
                        param_san[p_idx] = param_san[p_idx] & st.sanitized_for
                if st.has_external:
                    if ext_source is None:
                        ext_source = st.source
                        ext_san = st.sanitized_for
                    else:
                        ext_san = ext_san & st.sanitized_for

        dedup_sinks: Dict[int, Tuple[SinkContract, ...]] = {}
        for p_idx, contracts in self._collected_sink_params.items():
            seen = set()
            ordered: List[SinkContract] = []
            for c in contracts:
                key = (c.rule_id, c.cwe_id, c.sink)
                if key not in seen:
                    seen.add(key)
                    ordered.append(c)
            dedup_sinks[p_idx] = tuple(ordered)

        return FunctionSummary(
            qualname=qualname,
            param_names=param_names,
            return_param_sanitizers=param_san,
            returns_external_source=ext_source,
            external_return_sanitizers=ext_san,
            sink_params=dedup_sinks,
        )

    def _collect_imports(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.imports[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    bound = alias.asname or alias.name
                    self.imports[bound] = f"{module}.{alias.name}" if module else alias.name

    def _analyze_function(
        self,
        func: ast.AST,
        enclosing_env: Dict[str, TaintState],
        class_name: Optional[str] = None,
    ) -> None:
        assert isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef))
        is_method = class_name is not None
        param_names = _extract_param_names(func, is_method=is_method)
        env: Dict[str, TaintState] = dict(enclosing_env)

        for idx, pname in enumerate(param_names):
            step = TaintStep(
                line=func.lineno,
                col=func.col_offset + 1,
                message=f"Taint source: parameter '{pname}' in {func.name}()",
            )
            env[pname] = TaintState(
                source=f"param:{pname}",
                trace=(step,),
                origin_params=frozenset({idx}),
                has_external=False,
            )

        prev_class = self._current_class
        self._current_class = class_name
        try:
            self._analyze_block(func.body, env)
        finally:
            self._current_class = prev_class

    def _analyze_block(self, stmts: Sequence[ast.stmt], env: Dict[str, TaintState]) -> Dict[str, TaintState]:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if self._record_findings:
                    self._analyze_function(stmt, env, class_name=None)
            elif isinstance(stmt, ast.ClassDef):
                if self._record_findings:
                    for item in stmt.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self._analyze_function(item, env, class_name=stmt.name)
            elif isinstance(stmt, ast.Assign):
                self._scan_expr_sinks(stmt.value, env)
                rhs_states = self._eval_expr_taint(stmt.value, env)
                for target in stmt.targets:
                    self._bind_target(target, stmt.value, rhs_states, env, stmt)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    self._scan_expr_sinks(stmt.value, env)
                    rhs_states = self._eval_expr_taint(stmt.value, env)
                    self._bind_target(stmt.target, stmt.value, rhs_states, env, stmt)
            elif isinstance(stmt, ast.AugAssign):
                self._scan_expr_sinks(stmt.value, env)
                if isinstance(stmt.target, ast.Name):
                    combined = []
                    if stmt.target.id in env:
                        combined.append(env[stmt.target.id])
                    combined.extend(self._eval_expr_taint(stmt.value, env))
                    self._assign_name(stmt.target.id, combined, env, stmt)
            elif isinstance(stmt, ast.Expr):
                self._scan_expr_sinks(stmt.value, env)
            elif isinstance(stmt, ast.Return):
                self._scan_expr_sinks(stmt.value, env)
                if not self._record_findings and stmt.value is not None:
                    self._return_samples.append(self._eval_expr_taint(stmt.value, env))
            elif isinstance(stmt, ast.Raise):
                self._scan_expr_sinks(stmt.exc, env)
            elif isinstance(stmt, ast.Assert):
                self._scan_expr_sinks(stmt.test, env)
            elif isinstance(stmt, ast.If):
                self._scan_expr_sinks(stmt.test, env)
                body_env = dict(env)
                else_env = dict(env)

                guard = self._extract_path_guard(stmt.test)
                if guard is not None:
                    var_name, is_negated = guard
                    guard_step = TaintStep(
                        line=stmt.lineno,
                        col=stmt.col_offset + 1,
                        message=f"Path containment guard: {var_name}.is_relative_to(...)",
                    )
                    if not is_negated and var_name in body_env:
                        body_env[var_name] = body_env[var_name].sanitize(frozenset({"CWE-22"}), guard_step)
                    elif is_negated and var_name in else_env:
                        else_env[var_name] = else_env[var_name].sanitize(frozenset({"CWE-22"}), guard_step)

                body_out = self._analyze_block(stmt.body, body_env)
                else_out = self._analyze_block(stmt.orelse, else_env)

                body_exits = _block_always_exits(stmt.body)
                else_exits = _block_always_exits(stmt.orelse)
                if body_exits and not else_exits:
                    env.clear()
                    env.update(else_out)
                elif else_exits and not body_exits:
                    env.clear()
                    env.update(body_out)
                else:
                    merged = _merge_envs(body_out, else_out)
                    env.clear()
                    env.update(merged)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self._scan_expr_sinks(item.context_expr, env)
                    if item.optional_vars is not None:
                        states = self._eval_expr_taint(item.context_expr, env)
                        self._bind_target(item.optional_vars, item.context_expr, states, env, stmt)
                self._analyze_block(stmt.body, env)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                self._scan_expr_sinks(stmt.iter, env)
                iter_states = self._eval_expr_taint(stmt.iter, env)
                loop_env = dict(env)
                self._bind_target(stmt.target, stmt.iter, iter_states, loop_env, stmt)
                loop_out = self._analyze_block(stmt.body, loop_env)
                merged = _merge_envs(env, loop_out)
                env.clear()
                env.update(merged)
            elif isinstance(stmt, ast.While):
                self._scan_expr_sinks(stmt.test, env)
                loop_out = self._analyze_block(stmt.body, dict(env))
                merged = _merge_envs(env, loop_out)
                env.clear()
                env.update(merged)
            elif isinstance(stmt, ast.Try):
                try_out = self._analyze_block(stmt.body, dict(env))
                merged = dict(try_out)
                for handler in stmt.handlers:
                    h_out = self._analyze_block(handler.body, dict(env))
                    merged = _merge_envs(merged, h_out)
                if stmt.orelse:
                    merged = self._analyze_block(stmt.orelse, merged)
                if stmt.finalbody:
                    merged = self._analyze_block(stmt.finalbody, merged)
                env.clear()
                env.update(merged)
        return env

    def _extract_path_guard(self, test: ast.AST) -> Optional[Tuple[str, bool]]:
        is_negated = False
        expr = test
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            is_negated = True
            expr = expr.operand
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "is_relative_to"
            and isinstance(expr.func.value, ast.Name)
        ):
            return expr.func.value.id, is_negated
        return None

    def _bind_target(
        self,
        target: ast.AST,
        rhs_expr: ast.AST,
        rhs_states: List[TaintState],
        env: Dict[str, TaintState],
        stmt: ast.AST,
    ) -> None:
        if isinstance(target, ast.Name):
            self._assign_name(target.id, rhs_states, env, stmt)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(rhs_expr, (ast.Tuple, ast.List)) and len(target.elts) == len(rhs_expr.elts):
                for elt_target, elt_val in zip(target.elts, rhs_expr.elts):
                    elt_states = self._eval_expr_taint(elt_val, env)
                    self._bind_target(elt_target, elt_val, elt_states, env, stmt)
            else:
                for elt_target in target.elts:
                    self._bind_target(elt_target, rhs_expr, rhs_states, env, stmt)

    def _assign_name(
        self,
        var_name: str,
        states: List[TaintState],
        env: Dict[str, TaintState],
        stmt: ast.AST,
    ) -> None:
        if not states:
            env.pop(var_name, None)
            return
        combined_sanitized = states[0].sanitized_for
        combined_origins: FrozenSet[int] = states[0].origin_params
        has_ext = states[0].has_external
        chosen = states[0]

        for s in states[1:]:
            combined_sanitized = combined_sanitized & s.sanitized_for
            combined_origins = combined_origins | s.origin_params
            has_ext = has_ext or s.has_external
            if len(s.sanitized_for) < len(chosen.sanitized_for):
                chosen = s

        step = TaintStep(
            line=getattr(stmt, "lineno", 1),
            col=getattr(stmt, "col_offset", 0) + 1,
            message=f"Propagated to variable '{var_name}'",
        )
        env[var_name] = TaintState(
            source=chosen.source,
            trace=chosen.trace + (step,),
            sanitized_for=combined_sanitized,
            origin_params=combined_origins,
            has_external=has_ext,
        )

    def _resolve_local_callee(self, func_expr: ast.AST) -> Optional[str]:
        if isinstance(func_expr, ast.Name) and func_expr.id in self.summaries:
            return func_expr.id
        if isinstance(func_expr, ast.Attribute) and isinstance(func_expr.value, ast.Name):
            owner = func_expr.value.id
            attr = func_expr.attr
            if owner in {"self", "cls"} and self._current_class is not None:
                cand = f"{self._current_class}.{attr}"
                if cand in self.summaries:
                    return cand
            cand = f"{owner}.{attr}"
            if cand in self.summaries:
                return cand
        return None

    def _eval_expr_taint(self, expr: Optional[ast.AST], env: Dict[str, TaintState]) -> List[TaintState]:
        if expr is None or isinstance(expr, ast.Constant):
            return []
        if isinstance(expr, ast.Name):
            return [env[expr.id]] if expr.id in env else []

        if isinstance(expr, ast.Subscript):
            root_name = self._resolve_name(expr.value)
            if root_name in TAINT_SOURCE_SUBSCRIPT_ROOTS:
                step = TaintStep(
                    line=expr.lineno,
                    col=expr.col_offset + 1,
                    message=f"Taint source: {root_name}[...]",
                )
                return [TaintState(source=root_name, trace=(step,), has_external=True)]
            return self._eval_expr_taint(expr.value, env) + self._eval_expr_taint(expr.slice, env)

        if isinstance(expr, ast.Attribute):
            inner = self._eval_expr_taint(expr.value, env)
            if expr.attr == "name" and inner:
                step = TaintStep(
                    line=expr.lineno,
                    col=expr.col_offset + 1,
                    message="Sanitized for CWE-22 via Path.name",
                )
                return [s.sanitize(frozenset({"CWE-22"}), step) for s in inner]
            return inner

        if isinstance(expr, ast.Call):
            resolved = self._resolve_name(expr.func)

            # 1. Direct external taint sources
            if resolved in TAINT_SOURCE_CALLS:
                step = TaintStep(
                    line=expr.lineno,
                    col=expr.col_offset + 1,
                    message=f"Taint source: {resolved}()",
                )
                return [TaintState(source=resolved, trace=(step,), has_external=True)]

            # 2. Interprocedural local function summary lookup
            local_callee = self._resolve_local_callee(expr.func)
            if local_callee is not None:
                summary = self.summaries[local_callee]
                bound_args = _bind_call_args(expr, summary.param_names)
                out_states: List[TaintState] = []

                if summary.returns_external_source is not None:
                    ext_step = TaintStep(
                        line=expr.lineno,
                        col=expr.col_offset + 1,
                        message=(
                            f"Taint source: interprocedural return from {local_callee}() "
                            f"({summary.returns_external_source})"
                        ),
                    )
                    out_states.append(
                        TaintState(
                            source=summary.returns_external_source,
                            trace=(ext_step,),
                            sanitized_for=summary.external_return_sanitizers,
                            origin_params=frozenset(),
                            has_external=True,
                        )
                    )

                for p_idx, extra_san in summary.return_param_sanitizers.items():
                    arg_node = bound_args.get(p_idx)
                    if arg_node is None:
                        continue
                    for st in self._eval_expr_taint(arg_node, env):
                        if extra_san:
                            msg = f"Sanitized for {', '.join(sorted(extra_san))} via helper {local_callee}()"
                        else:
                            msg = f"Interprocedural return from helper {local_callee}()"
                        step = TaintStep(line=expr.lineno, col=expr.col_offset + 1, message=msg)
                        out_states.append(
                            TaintState(
                                source=st.source,
                                trace=st.trace + (step,),
                                sanitized_for=st.sanitized_for | extra_san,
                                origin_params=st.origin_params,
                                has_external=st.has_external,
                            )
                        )
                return out_states

            # 3. External/stdlib call propagation & built-in sanitizers
            inner_states: List[TaintState] = []
            if isinstance(expr.func, ast.Attribute):
                inner_states.extend(self._eval_expr_taint(expr.func.value, env))
            for arg in expr.args:
                inner_states.extend(self._eval_expr_taint(arg, env))
            for kw in expr.keywords:
                inner_states.extend(self._eval_expr_taint(kw.value, env))

            if resolved in UNIVERSAL_SANITIZERS and inner_states:
                step = TaintStep(
                    line=expr.lineno,
                    col=expr.col_offset + 1,
                    message=f"Sanitized via safe cast {resolved}()",
                )
                return [s.sanitize(frozenset({"ALL"}), step) for s in inner_states]

            if resolved in CWE_SANITIZER_CALLS and inner_states:
                cwes = CWE_SANITIZER_CALLS[resolved]
                step = TaintStep(
                    line=expr.lineno,
                    col=expr.col_offset + 1,
                    message=f"Sanitized for {', '.join(sorted(cwes))} via {resolved}()",
                )
                return [s.sanitize(cwes, step) for s in inner_states]

            return inner_states

        if isinstance(expr, ast.JoinedStr):
            states: List[TaintState] = []
            for value in expr.values:
                if isinstance(value, ast.FormattedValue):
                    states.extend(self._eval_expr_taint(value.value, env))
            return states

        if isinstance(expr, ast.BinOp):
            return self._eval_expr_taint(expr.left, env) + self._eval_expr_taint(expr.right, env)

        if isinstance(expr, ast.UnaryOp):
            return self._eval_expr_taint(expr.operand, env)

        if isinstance(expr, ast.IfExp):
            return self._eval_expr_taint(expr.body, env) + self._eval_expr_taint(expr.orelse, env)

        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            states = []
            for elt in expr.elts:
                states.extend(self._eval_expr_taint(elt, env))
            return states

        if isinstance(expr, ast.Dict):
            states = []
            for k, v in zip(expr.keys, expr.values):
                states.extend(self._eval_expr_taint(k, env))
                states.extend(self._eval_expr_taint(v, env))
            return states

        return []

    def _scan_expr_sinks(self, expr: Optional[ast.AST], env: Dict[str, TaintState]) -> None:
        if expr is None:
            return
        if isinstance(expr, ast.Call):
            self._check_call_sink(expr, env)
        for child in ast.iter_child_nodes(expr):
            self._scan_expr_sinks(child, env)

    def _check_call_sink(self, node: ast.Call, env: Dict[str, TaintState]) -> None:
        # Interprocedural wrapper sink propagation
        local_callee = self._resolve_local_callee(node.func)
        if local_callee is not None:
            summary = self.summaries[local_callee]
            if summary.sink_params:
                bound_args = _bind_call_args(node, summary.param_names)
                for p_idx, contracts in summary.sink_params.items():
                    arg_node = bound_args.get(p_idx)
                    if arg_node is None:
                        continue
                    for contract in contracts:
                        self._evaluate_sink(
                            node=node,
                            arg_node=arg_node,
                            env=env,
                            rule_id=contract.rule_id,
                            cwe_id=contract.cwe_id,
                            title=f"{contract.title} (via {local_callee})",
                            severity=contract.severity,
                            sink=f"{local_callee}->{contract.sink}",
                            description=f"Tainted argument flows into wrapper '{local_callee}()' reaching {contract.cwe_id} sink '{contract.sink}'.",
                            remediation=contract.remediation,
                            flag_when_untainted=False,
                        )
            return

        resolved = self._resolve_name(node.func)
        attr_name = node.func.attr if isinstance(node.func, ast.Attribute) else None

        # AEGIS-001 (CWE-89): SQL Injection
        if attr_name in {"execute", "executemany"} and node.args:
            self._evaluate_sink(
                node=node,
                arg_node=node.args[0],
                env=env,
                rule_id="AEGIS-001",
                cwe_id="CWE-89",
                title="SQL Injection via Tainted Query Construction",
                severity=Severity.CRITICAL,
                sink=f"*.{attr_name}",
                description="Tainted input reaches a SQL execution sink without parameterization.",
                remediation="Use parameterized queries with bound placeholders (e.g., cursor.execute('SELECT ... WHERE id = ?', (user_id,))).",
                flag_when_untainted=False,
            )

        # AEGIS-002 (CWE-78): OS Command Injection
        if resolved in {"os.system", "os.popen"} and node.args:
            self._evaluate_sink(
                node=node,
                arg_node=node.args[0],
                env=env,
                rule_id="AEGIS-002",
                cwe_id="CWE-78",
                title="OS Command Injection via Shell Execution",
                severity=Severity.CRITICAL,
                sink=resolved,
                description=f"Invocation of '{resolved}' passes commands through a system shell, enabling command injection.",
                remediation="Replace with subprocess.run([...], shell=False, check=True) using an explicit argument list.",
                flag_when_untainted=True,
            )
        elif resolved in SUBPROCESS_SINKS and self._has_shell_true(node):
            arg0 = node.args[0] if node.args else None
            self._evaluate_sink(
                node=node,
                arg_node=arg0,
                env=env,
                rule_id="AEGIS-002",
                cwe_id="CWE-78",
                title="OS Command Injection via subprocess shell=True",
                severity=Severity.CRITICAL,
                sink=f"{resolved}(shell=True)",
                description=f"'{resolved}' invoked with shell=True executes input inside a shell interpreter.",
                remediation="Pass command tokens as a list with shell=False.",
                flag_when_untainted=True,
            )

        # AEGIS-003 (CWE-95): Arbitrary Code Injection via eval/exec
        if resolved in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            arg0 = node.args[0] if node.args else None
            self._evaluate_sink(
                node=node,
                arg_node=arg0,
                env=env,
                rule_id="AEGIS-003",
                cwe_id="CWE-95",
                title="Arbitrary Code Execution via eval/exec",
                severity=Severity.CRITICAL,
                sink=resolved,
                description=f"Calling '{resolved}' evaluates arbitrary Python code at runtime.",
                remediation="Replace eval() with ast.literal_eval() for data parsing or remove dynamic code execution.",
                flag_when_untainted=True,
            )

        # AEGIS-004 (CWE-502): Unsafe Deserialization
        if resolved in PICKLE_SINKS:
            arg0 = node.args[0] if node.args else None
            self._evaluate_sink(
                node=node,
                arg_node=arg0,
                env=env,
                rule_id="AEGIS-004",
                cwe_id="CWE-502",
                title="Unsafe Deserialization (pickle/marshal)",
                severity=Severity.HIGH,
                sink=resolved,
                description=f"'{resolved}' can execute arbitrary code when deserializing untrusted byte streams.",
                remediation="Use safe data serialization formats such as JSON with explicit schema validation.",
                flag_when_untainted=True,
            )
        elif resolved == "yaml.load" and not self._uses_safe_yaml_loader(node):
            arg0 = node.args[0] if node.args else None
            self._evaluate_sink(
                node=node,
                arg_node=arg0,
                env=env,
                rule_id="AEGIS-004",
                cwe_id="CWE-502",
                title="Unsafe YAML Deserialization",
                severity=Severity.HIGH,
                sink="yaml.load",
                description="yaml.load() without SafeLoader/CSafeLoader allows arbitrary Python object instantiation.",
                remediation="Replace with yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                flag_when_untainted=True,
            )

        # AEGIS-005 (CWE-22): Path Traversal in File Open
        if resolved in {"open", "builtins.open", "io.open"} and node.args:
            self._evaluate_sink(
                node=node,
                arg_node=node.args[0],
                env=env,
                rule_id="AEGIS-005",
                cwe_id="CWE-22",
                title="Path Traversal via Tainted File Open",
                severity=Severity.HIGH,
                sink=resolved,
                description="Tainted path flows into open() without verified base-directory containment.",
                remediation="Resolve paths with Path.resolve() and verify target.is_relative_to(base_dir) before opening.",
                flag_when_untainted=False,
            )

    def _evaluate_sink(
        self,
        node: ast.Call,
        arg_node: Optional[ast.AST],
        env: Dict[str, TaintState],
        rule_id: str,
        cwe_id: str,
        title: str,
        severity: Severity,
        sink: str,
        description: str,
        remediation: str,
        flag_when_untainted: bool,
    ) -> None:
        states = self._eval_expr_taint(arg_node, env) if arg_node is not None else []
        active = [s for s in states if s.is_tainted_for(cwe_id)]
        was_sanitized = bool(states) and not active

        if was_sanitized:
            return

        if not self._record_findings:
            if active:
                contract = SinkContract(
                    rule_id=rule_id,
                    cwe_id=cwe_id,
                    title=title,
                    severity=severity,
                    sink=sink,
                    description=description,
                    remediation=remediation,
                    line=node.lineno,
                )
                for st in active:
                    for p_idx in st.origin_params:
                        self._collected_sink_params.setdefault(p_idx, []).append(contract)
            return

        if active:
            sink_step = TaintStep(
                line=node.lineno,
                col=node.col_offset + 1,
                message=f"Tainted data reaches {cwe_id} sink '{sink}'",
            )
            trace = active[0].trace + (sink_step,)
            self._record(
                node=node,
                rule_id=rule_id,
                cwe_id=cwe_id,
                title=title,
                severity=severity,
                sink=sink,
                description=description,
                remediation=remediation,
                is_tainted=True,
                taint_trace=trace,
            )
        elif flag_when_untainted:
            self._record(
                node=node,
                rule_id=rule_id,
                cwe_id=cwe_id,
                title=title,
                severity=severity,
                sink=sink,
                description=description,
                remediation=remediation,
                is_tainted=False,
                taint_trace=(),
            )

    def _resolve_name(self, node: ast.AST) -> str:
        parts: List[str] = []
        curr: Optional[ast.AST] = node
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
        loader_node: Optional[ast.AST] = node.args[1] if len(node.args) >= 2 else None
        for kw in node.keywords:
            if kw.arg == "Loader":
                loader_node = kw.value
                break
        if loader_node is None:
            return False
        return self._resolve_name(loader_node).endswith(("SafeLoader", "CSafeLoader", "BaseLoader"))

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
        is_tainted: bool,
        taint_trace: Tuple[TaintStep, ...],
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
                is_tainted=is_tainted,
                taint_trace=taint_trace,
            )
        )


# Backward-compatible alias
IntraproceduralTaintAnalyzer = InterproceduralTaintAnalyzer