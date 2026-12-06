import ast
from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union

FuncNode = Union[ast.FunctionDef, ast.AsyncFunctionDef]


@dataclass(frozen=True)
class FunctionSymbol:
    name: str
    line: int
    end_line: int
    callees: Tuple[str, ...]
    ast_node: FuncNode


@dataclass(frozen=True)
class CallGraphReport:
    functions: Dict[str, FunctionSymbol]
    edges: Dict[str, Tuple[str, ...]]
    sccs: Tuple[Tuple[str, ...], ...]
    cycles: Tuple[Tuple[str, ...], ...]
    bottom_up_order: Tuple[str, ...]

    def get_enclosing_function(self, line: int) -> Optional[str]:
        """Returns the innermost function covering `line`, or None if module-level."""
        candidates = [
            fn for fn in self.functions.values() if fn.line <= line <= fn.end_line
        ]
        if not candidates:
            return None
        # Narrowest line span wins for nested functions
        best = min(candidates, key=lambda fn: (fn.end_line - fn.line, fn.line))
        return best.name

    def get_local_callees(self, root_func: str, max_depth: int = 2) -> List[str]:
        """BFS over local call graph returning reachable helper callees up to `max_depth`."""
        if root_func not in self.functions or max_depth <= 0:
            return []

        visited: Set[str] = {root_func}
        ordered: List[str] = []
        queue: deque[Tuple[str, int]] = deque([(root_func, 0)])

        while queue:
            curr, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for callee in self.edges.get(curr, ()):
                if callee in self.functions and callee not in visited:
                    visited.add(callee)
                    ordered.append(callee)
                    queue.append((callee, depth + 1))
        return ordered


def compute_tarjan_sccs(adj: Dict[str, Sequence[str]]) -> List[List[str]]:
    """
    Deterministic iterative Tarjan's SCC over string-keyed directed graphs.
    Returns SCCs in reverse topological order (callees before callers).
    """
    nodes = sorted(adj.keys())
    index_counter = 0
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    on_stack: Set[str] = set()
    tarjan_stack: List[str] = []
    sccs: List[List[str]] = []

    for start in nodes:
        if start in indices:
            continue

        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)
        call_stack: List[Tuple[str, int]] = [(start, 0)]

        while call_stack:
            u, edge_idx = call_stack[-1]
            neighbors = adj.get(u, ())
            if edge_idx < len(neighbors):
                call_stack[-1] = (u, edge_idx + 1)
                v = neighbors[edge_idx]
                if v not in adj:
                    continue
                if v not in indices:
                    indices[v] = lowlink[v] = index_counter
                    index_counter += 1
                    tarjan_stack.append(v)
                    on_stack.add(v)
                    call_stack.append((v, 0))
                elif v in on_stack:
                    if indices[v] < lowlink[u]:
                        lowlink[u] = indices[v]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[u] < lowlink[parent]:
                        lowlink[parent] = lowlink[u]
                if lowlink[u] == indices[u]:
                    comp: List[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == u:
                            break
                    sccs.append(sorted(comp))

    return sccs


class CallGraphBuilder:
    """Builds a local Python call graph and runs Tarjan's SCC cycle analysis."""

    def build_from_source(self, source: str, filename: str = "<memory>") -> CallGraphReport:
        clean_source = source.lstrip("\ufeff")
        tree = ast.parse(clean_source, filename=filename)
        return self.build_from_ast(tree)

    def build_from_ast(self, tree: ast.Module) -> CallGraphReport:
        defined: Dict[str, Tuple[FuncNode, Optional[str]]] = {}

        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defined[stmt.name] = (stmt, None)
            elif isinstance(stmt, ast.ClassDef):
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qualname = f"{stmt.name}.{item.name}"
                        defined[qualname] = (item, stmt.name)

        adj: Dict[str, Tuple[str, ...]] = {}
        symbols: Dict[str, FunctionSymbol] = {}

        for qualname, (func_node, class_name) in sorted(defined.items()):
            callees: Set[str] = set()
            for child in ast.walk(func_node):
                if not isinstance(child, ast.Call):
                    continue
                target = self._resolve_local_target(child.func, class_name, defined)
                if target is not None:
                    callees.add(target)

            sorted_callees = tuple(sorted(callees))
            adj[qualname] = sorted_callees
            symbols[qualname] = FunctionSymbol(
                name=qualname,
                line=func_node.lineno,
                end_line=getattr(func_node, "end_lineno", func_node.lineno) or func_node.lineno,
                callees=sorted_callees,
                ast_node=func_node,
            )

        raw_sccs = compute_tarjan_sccs(adj)
        sccs = tuple(tuple(c) for c in raw_sccs)
        cycles = tuple(
            comp
            for comp in sccs
            if len(comp) > 1 or (len(comp) == 1 and comp[0] in adj.get(comp[0], ()))
        )
        bottom_up = tuple(fn for comp in sccs for fn in comp)

        return CallGraphReport(
            functions=symbols,
            edges=adj,
            sccs=sccs,
            cycles=cycles,
            bottom_up_order=bottom_up,
        )

    def _resolve_local_target(
        self,
        func_expr: ast.AST,
        current_class: Optional[str],
        defined: Dict[str, Tuple[FuncNode, Optional[str]]],
    ) -> Optional[str]:
        if isinstance(func_expr, ast.Name):
            if func_expr.id in defined:
                return func_expr.id
            return None

        if isinstance(func_expr, ast.Attribute) and isinstance(func_expr.value, ast.Name):
            owner = func_expr.value.id
            attr = func_expr.attr
            if owner in {"self", "cls"} and current_class is not None:
                candidate = f"{current_class}.{attr}"
                if candidate in defined:
                    return candidate
            candidate = f"{owner}.{attr}"
            if candidate in defined:
                return candidate
        return None