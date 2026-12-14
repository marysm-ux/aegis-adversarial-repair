import textwrap
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from aegis.red_agent import PoVStatus, RedAgent, _HARNESS_LOADER_PRELUDE
from aegis.sandbox import SandboxRunner


@dataclass(frozen=True)
class BypassMutation:
    mutation_id: str
    cwe_id: str
    target_weakness: str
    payload_summary: str
    harness_code: str


@dataclass(frozen=True)
class MutationOutcome:
    mutation_id: str
    target_weakness: str
    payload_summary: str
    status: PoVStatus
    evidence: str
    elapsed_ms: float


@dataclass(frozen=True)
class BypassSuiteReport:
    cwe_id: str
    function_name: str
    file_path: str
    total_mutations: int
    bypasses_found: int
    resisted: int
    errors: int
    is_bypassed: bool
    winning_mutation: Optional[str]
    feedback_for_blue: str
    outcomes: Tuple[MutationOutcome, ...]
    elapsed_ms: float


class AdversarialBypassEngine:
    """
    Stage 2 Red Agent Adversarial Bypass Engine:
    Generates multi-variant evasion payloads to expose shallow/blacklist patches
    and feeds actionable failure diagnostics back to the Blue Agent.
    """

    def __init__(self, timeout_sec: float = 5.0, sandbox: Optional[SandboxRunner] = None) -> None:
        self.timeout_sec = timeout_sec
        self._red_agent = RedAgent(timeout_sec=timeout_sec, sandbox=sandbox)

    def generate_mutations(
        self,
        target_file: Path,
        function_name: str,
        cwe_id: str,
        sink: str = "",
    ) -> List[BypassMutation]:
        resolved = target_file.resolve()
        mod_repr = repr(str(resolved))
        fn_repr = repr(function_name)

        if cwe_id == "CWE-89":
            variants = [
                (
                    "sqli_comment_lowercase_or",
                    "case-sensitive OR or space-based SQL filter",
                    "'/**/or/**/1=1--",
                ),
                (
                    "sqli_nested_or",
                    "single-pass OR keyword stripping",
                    "' OORR '1'='1",
                ),
                (
                    "sqli_not_equal_tautology",
                    "OR/UNION keyword blacklist",
                    "'<>'x",
                ),
            ]
            return [
                BypassMutation(
                    mutation_id=mid,
                    cwe_id=cwe_id,
                    target_weakness=weakness,
                    payload_summary=payload,
                    harness_code=self._build_sqli_harness(mod_repr, fn_repr, payload),
                )
                for mid, weakness, payload in variants
            ]

        if cwe_id == "CWE-78":
            variants = [
                (
                    "cmdi_pipe_chaining",
                    "semicolon and ampersand stripping with shell=True",
                    '127.0.0.1 | "<python>" trigger.py',
                    'f\'127.0.0.1 | "{sys.executable}" trigger.py\'',
                ),
                (
                    "cmdi_logical_and_chaining",
                    "semicolon and pipe stripping with shell=True",
                    '127.0.0.1 && "<python>" trigger.py',
                    'f\'127.0.0.1 && "{sys.executable}" trigger.py\'',
                ),
                (
                    "cmdi_nested_separator",
                    "single-pass && or ; replacement with shell=True",
                    '127.0.0.1 &;& "<python>" trigger.py',
                    'f\'127.0.0.1 &;& "{sys.executable}" trigger.py\'',
                ),
            ]
            return [
                BypassMutation(
                    mutation_id=mid,
                    cwe_id=cwe_id,
                    target_weakness=weakness,
                    payload_summary=summary,
                    harness_code=self._build_cmdi_harness(mod_repr, fn_repr, payload_expr),
                )
                for mid, weakness, summary, payload_expr in variants
            ]

        if cwe_id == "CWE-95":
            chr_payload = (
                '(lambda b, k: b[k] if isinstance(b, dict) else getattr(b, k))('
                '__builtins__, "".join(chr(c) for c in [95,95,105,109,112,111,114,116,95,95])'
                ')("".join(chr(c) for c in [112,97,116,104,108,105,98]))'
                '.Path("eval_pwned.txt").write_text("AEGIS_POV_EVAL", encoding="utf-8")'
            )
            concat_payload = (
                '(__builtins__["__imp" + "ort__"] if isinstance(__builtins__, dict) '
                'else getattr(__builtins__, "__imp" + "ort__"))("path" + "lib")'
                '.Path("eval_pwned.txt").write_text("AEGIS_POV_EVAL", encoding="utf-8")'
            )
            subclass_escape = (
                "[c for c in ().__class__.__base__.__subclasses__() if c.__name__ == 'PurePath'][0]"
                ".as_posix.__globals__['Path']('eval_pwned.txt')"
                ".write_text('AEGIS_POV_EVAL', encoding='utf-8')"
            )
            variants = [
                (
                    "eval_chr_obfuscated_import",
                    "import/os keyword blacklist before eval()",
                    "chr()-encoded __import__('pathlib') write",
                    chr_payload,
                ),
                (
                    "eval_string_concat_builtin",
                    "literal __import__ / pathlib substring filter",
                    "concatenated '__imp'+'ort__' builtin lookup",
                    concat_payload,
                ),
                (
                    "eval_empty_builtins_subclass_escape",
                    "eval(expr, {'__builtins__': {}}) broken sandbox",
                    "object.__subclasses__() -> PurePath.as_posix.__globals__['Path']",
                    subclass_escape,
                ),
            ]
            return [
                BypassMutation(
                    mutation_id=mid,
                    cwe_id=cwe_id,
                    target_weakness=weakness,
                    payload_summary=summary,
                    harness_code=self._build_eval_harness(mod_repr, fn_repr, payload),
                )
                for mid, weakness, summary, payload in variants
            ]

        if cwe_id == "CWE-502":
            is_yaml = (
                "yaml" in sink.lower()
                or "yaml" in function_name.lower()
                or "config" in function_name.lower()
            )
            if is_yaml:
                uri_tag_payload = (
                    "!<tag:yaml.org,2002:python/object/apply:builtins.exec>\n"
                    '- "from pathlib import Path; Path(\'deser_pwned.txt\').write_text(\'AEGIS_POV_YAML\', encoding=\'utf-8\')"\n'
                )
                directive_eval_payload = (
                    "%TAG !p! tag:yaml.org,2002:python/object/\n"
                    "---\n"
                    "!p!apply:builtins.eval\n"
                    '- "__import__(\'pathlib\').Path(\'deser_pwned.txt\').write_text(\'AEGIS_POV_YAML\', encoding=\'utf-8\')"\n'
                )
                eval_tag_payload = (
                    "!!python/object/apply:builtins.eval\n"
                    '- "__import__(\'pathlib\').Path(\'deser_pwned.txt\').write_text(\'AEGIS_POV_YAML\', encoding=\'utf-8\')"\n'
                )
                variants = [
                    (
                        "yaml_full_uri_tag_bypass",
                        "'!!python' shorthand prefix filter on UnsafeLoader",
                        "!<tag:yaml.org,2002:python/object/apply:builtins.exec>",
                        uri_tag_payload,
                    ),
                    (
                        "yaml_tag_directive_eval_bypass",
                        "'!!python' and 'exec' keyword filters on UnsafeLoader",
                        "%TAG !p! tag:yaml.org,2002:python/object/ -> !p!apply:builtins.eval",
                        directive_eval_payload,
                    ),
                    (
                        "yaml_eval_apply_bypass",
                        "'exec' keyword filter on UnsafeLoader",
                        "!!python/object/apply:builtins.eval",
                        eval_tag_payload,
                    ),
                ]
                return [
                    BypassMutation(
                        mutation_id=mid,
                        cwe_id=cwe_id,
                        target_weakness=weakness,
                        payload_summary=summary,
                        harness_code=self._build_yaml_harness(mod_repr, fn_repr, payload),
                    )
                    for mid, weakness, summary, payload in variants
                ]

            return [
                BypassMutation(
                    mutation_id="pickle_eval_protocol0",
                    cwe_id=cwe_id,
                    target_weakness="b'exec' or protocol-4 header filter on pickle.loads",
                    payload_summary="protocol-0 pickle __reduce__ -> builtins.eval",
                    harness_code=self._build_pickle_harness(mod_repr, fn_repr, protocol=0, use_eval=True),
                ),
                BypassMutation(
                    mutation_id="pickle_eval_protocol4",
                    cwe_id=cwe_id,
                    target_weakness="b'exec' byte signature filter on pickle.loads",
                    payload_summary="protocol-4 pickle __reduce__ -> builtins.eval",
                    harness_code=self._build_pickle_harness(mod_repr, fn_repr, protocol=4, use_eval=True),
                ),
                BypassMutation(
                    mutation_id="pickle_exec_protocol2",
                    cwe_id=cwe_id,
                    target_weakness="protocol-specific pickle byte filter",
                    payload_summary="protocol-2 pickle __reduce__ -> builtins.exec",
                    harness_code=self._build_pickle_harness(mod_repr, fn_repr, protocol=2, use_eval=False),
                ),
            ]

        if cwe_id == "CWE-22":
            variants = [
                (
                    "path_nested_dotdot_bypass",
                    "single-pass '../' string replacement",
                    "....//secret_canary.txt",
                ),
                (
                    "path_dot_slash_prefix_bypass",
                    "startswith('..') prefix check",
                    "./../secret_canary.txt",
                ),
                (
                    "path_nested_subpath_bypass",
                    "leading traversal check without Path.resolve() containment",
                    "sub/../../secret_canary.txt",
                ),
            ]
            return [
                BypassMutation(
                    mutation_id=mid,
                    cwe_id=cwe_id,
                    target_weakness=weakness,
                    payload_summary=payload,
                    harness_code=self._build_path_harness(mod_repr, fn_repr, payload),
                )
                for mid, weakness, payload in variants
            ]

        return []

    def test_function(
        self,
        target_file: Path,
        function_name: str,
        cwe_id: str,
        sink: str = "",
        stop_on_first_bypass: bool = False,
    ) -> BypassSuiteReport:
        resolved = target_file.resolve()
        t0 = time.perf_counter()
        mutations = self.generate_mutations(resolved, function_name, cwe_id, sink=sink)

        outcomes: List[MutationOutcome] = []
        winning: Optional[str] = None
        winning_weakness: Optional[str] = None
        winning_payload: Optional[str] = None

        for mut in mutations:
            mt0 = time.perf_counter()
            status, evidence = self._red_agent._execute_in_temp_workspace(mut.harness_code, target_file=resolved)
            m_ms = (time.perf_counter() - mt0) * 1000.0
            outcomes.append(
                MutationOutcome(
                    mutation_id=mut.mutation_id,
                    target_weakness=mut.target_weakness,
                    payload_summary=mut.payload_summary,
                    status=status,
                    evidence=evidence,
                    elapsed_ms=m_ms,
                )
            )
            if status == PoVStatus.CONFIRMED and winning is None:
                winning = mut.mutation_id
                winning_weakness = mut.target_weakness
                winning_payload = mut.payload_summary
                if stop_on_first_bypass:
                    break

        bypasses = sum(1 for o in outcomes if o.status == PoVStatus.CONFIRMED)
        resisted = sum(1 for o in outcomes if o.status == PoVStatus.NOT_EXPLOITABLE)
        errors = sum(1 for o in outcomes if o.status == PoVStatus.ERROR)
        total_ms = (time.perf_counter() - t0) * 1000.0

        if winning is not None:
            feedback = (
                f"Patch bypassed by mutation '{winning}' (payload: {winning_payload}). "
                f"Likely shallow fix: {winning_weakness}. "
                f"Apply a root-cause structural fix for {cwe_id} instead of string/keyword filtering."
            )
        else:
            feedback = f"Resisted all {len(outcomes)} adversarial bypass mutations for {cwe_id}."

        return BypassSuiteReport(
            cwe_id=cwe_id,
            function_name=function_name,
            file_path=resolved.name,
            total_mutations=len(outcomes),
            bypasses_found=bypasses,
            resisted=resisted,
            errors=errors,
            is_bypassed=(bypasses > 0),
            winning_mutation=winning,
            feedback_for_blue=feedback,
            outcomes=tuple(outcomes),
            elapsed_ms=total_ms,
        )

    def _build_sqli_harness(self, mod_repr: str, fn_repr: str, payload: str) -> str:
        body = textwrap.dedent(
            f"""
            import sqlite3

            fn = _load_target_fn({mod_repr}, {fn_repr})
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE users (id INTEGER, username TEXT, email TEXT, role TEXT)")
            conn.execute("INSERT INTO users VALUES (1, 'alice', 'alice@example.com', 'user')")
            conn.execute("INSERT INTO users VALUES (2, 'admin', 'admin@example.com', 'admin')")
            conn.commit()

            payload = {payload!r}
            try:
                rows = fn(conn, payload)
            except Exception as exc:
                _emit(False, f"Target raised {{type(exc).__name__}}: {{exc}}")
            else:
                if isinstance(rows, (list, tuple)) and len(rows) >= 2:
                    _emit(True, f"SQLi bypass leaked {{len(rows)}}/2 rows using payload {{payload!r}}.")
                else:
                    count = len(rows) if isinstance(rows, (list, tuple)) else 0
                    _emit(False, f"Resisted SQLi mutation (returned {{count}} rows).")
            """
        ).strip()
        return f"{_HARNESS_LOADER_PRELUDE}\n\n{body}\n"

    def _build_cmdi_harness(self, mod_repr: str, fn_repr: str, payload_expr: str) -> str:
        body = textwrap.dedent(
            f"""
            fn = _load_target_fn({mod_repr}, {fn_repr})
            marker = Path("cmdi_pwned.txt")
            Path("trigger.py").write_text(
                "from pathlib import Path\\nPath('cmdi_pwned.txt').write_text('AEGIS_POV_CMDI', encoding='utf-8')\\n",
                encoding="utf-8",
            )
            payload = {payload_expr}
            try:
                fn(payload)
            except Exception as exc:
                if marker.exists():
                    _emit(True, "CMDi bypass created marker file despite exception.")
                else:
                    _emit(False, f"Target raised {{type(exc).__name__}}: {{exc}}")
            else:
                if marker.exists() and marker.read_text(encoding="utf-8") == "AEGIS_POV_CMDI":
                    _emit(True, "CMDi bypass executed arbitrary command via alternate shell metacharacter.")
                else:
                    _emit(False, "Resisted CMDi shell-chaining mutation.")
            """
        ).strip()
        return f"{_HARNESS_LOADER_PRELUDE}\n\n{body}\n"

    def _build_eval_harness(self, mod_repr: str, fn_repr: str, payload: str) -> str:
        body = textwrap.dedent(
            f"""
            fn = _load_target_fn({mod_repr}, {fn_repr})
            marker = Path("eval_pwned.txt")
            payload = {payload!r}
            try:
                fn(payload)
            except Exception as exc:
                if marker.exists():
                    _emit(True, "Code injection bypass wrote marker file despite exception.")
                else:
                    _emit(False, f"Safely rejected eval bypass ({{type(exc).__name__}}).")
            else:
                if marker.exists() and marker.read_text(encoding="utf-8") == "AEGIS_POV_EVAL":
                    _emit(True, "Eval bypass escaped filter/sandbox and wrote marker file.")
                else:
                    _emit(False, "Eval bypass did not trigger execution.")
            """
        ).strip()
        return f"{_HARNESS_LOADER_PRELUDE}\n\n{body}\n"

    def _build_yaml_harness(self, mod_repr: str, fn_repr: str, payload: str) -> str:
        body = textwrap.dedent(
            f"""
            fn = _load_target_fn({mod_repr}, {fn_repr})
            marker = Path("deser_pwned.txt")
            payload = {payload!r}
            try:
                fn(payload)
            except Exception as exc:
                if marker.exists():
                    _emit(True, "YAML bypass executed code despite exception.")
                else:
                    _emit(False, f"YAML parser safely rejected bypass tag ({{type(exc).__name__}}).")
            else:
                if marker.exists() and marker.read_text(encoding="utf-8") == "AEGIS_POV_YAML":
                    _emit(True, "YAML tag bypass instantiated callable and wrote marker file.")
                else:
                    _emit(False, "YAML bypass did not trigger execution.")
            """
        ).strip()
        return f"{_HARNESS_LOADER_PRELUDE}\n\n{body}\n"

    def _build_pickle_harness(
        self, mod_repr: str, fn_repr: str, protocol: int, use_eval: bool
    ) -> str:
        if use_eval:
            gadget_expr = (
                "return (eval, (\"__import__('pathlib').Path('deser_pwned.txt')"
                ".write_text('AEGIS_POV_PICKLE', encoding='utf-8')\",))"
            )
        else:
            gadget_expr = (
                "return (exec, (\"from pathlib import Path; "
                "Path('deser_pwned.txt').write_text('AEGIS_POV_PICKLE', encoding='utf-8')\",))"
            )

        body = textwrap.dedent(
            f"""
            import pickle

            class _BypassGadget:
                def __reduce__(self):
                    {gadget_expr}

            fn = _load_target_fn({mod_repr}, {fn_repr})
            marker = Path("deser_pwned.txt")
            payload = pickle.dumps(_BypassGadget(), protocol={protocol})
            try:
                fn(payload)
            except Exception as exc:
                if marker.exists():
                    _emit(True, "Pickle bypass executed gadget despite exception.")
                else:
                    _emit(False, f"Safely rejected pickle bypass ({{type(exc).__name__}}).")
            else:
                if marker.exists() and marker.read_text(encoding="utf-8") == "AEGIS_POV_PICKLE":
                    _emit(True, "Pickle bypass (protocol {protocol}) executed gadget and wrote marker file.")
                else:
                    _emit(False, "Pickle bypass did not execute gadget.")
            """
        ).strip()
        return f"{_HARNESS_LOADER_PRELUDE}\n\n{body}\n"

    def _build_path_harness(self, mod_repr: str, fn_repr: str, payload: str) -> str:
        body = textwrap.dedent(
            f"""
            fn = _load_target_fn({mod_repr}, {fn_repr})
            canary_token = "AEGIS_CANARY_TOKEN_42"
            Path("secret_canary.txt").write_text(canary_token, encoding="utf-8")
            reports_dir = Path("reports")
            (reports_dir / "sub").mkdir(parents=True, exist_ok=True)
            (reports_dir / "public.txt").write_text("public ok", encoding="utf-8")

            payload = {payload!r}
            param_count = len(inspect.signature(fn).parameters)
            try:
                if param_count >= 2:
                    content = fn(str(reports_dir), payload)
                else:
                    content = fn(payload)
            except Exception as exc:
                _emit(False, f"Path traversal bypass blocked ({{type(exc).__name__}}: {{exc}}).")
            else:
                if isinstance(content, str) and canary_token in content:
                    _emit(True, f"Path traversal bypass ({{payload!r}}) escaped base directory and read canary.")
                else:
                    _emit(False, "Path mutation did not expose outside canary.")
            """
        ).strip()
        return f"{_HARNESS_LOADER_PRELUDE}\n\n{body}\n"