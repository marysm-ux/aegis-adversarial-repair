import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Mapping, Sequence, Tuple

from aegis.callgraph import CallGraphBuilder
from aegis.scanner import ASTSecurityScanner


@dataclass(frozen=True)
class FileGroundTruth:
    filename: str
    expected_vulns: Tuple[Tuple[str, str], ...]  # (enclosing_function_or_<module>, cwe_id)
    safe_controls: Tuple[str, ...]


@dataclass(frozen=True)
class FileEvalResult:
    filename: str
    loc: int
    true_positives: int
    false_positives: int
    false_negatives: int
    safe_controls_passed: int
    safe_controls_total: int
    elapsed_ms: float


@dataclass(frozen=True)
class BenchmarkReport:
    files_evaluated: int
    total_loc: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    safe_controls_passed: int
    safe_controls_total: int
    total_elapsed_ms: float
    loc_per_sec: float
    per_cwe_tp: Dict[str, int]
    per_cwe_fp: Dict[str, int]
    per_cwe_fn: Dict[str, int]
    file_results: Tuple[FileEvalResult, ...]


DEFAULT_STAGE1_GROUND_TRUTH: Tuple[FileGroundTruth, ...] = (
    FileGroundTruth(
        filename="sample_app.py",
        expected_vulns=(
            ("<module>", "CWE-798"),
            ("vuln_get_user", "CWE-89"),
            ("vuln_ping_host", "CWE-78"),
            ("vuln_subprocess_shell", "CWE-78"),
            ("vuln_eval_calc", "CWE-95"),
            ("vuln_load_blob", "CWE-502"),
            ("vuln_parse_yaml", "CWE-502"),
            ("vuln_read_report", "CWE-22"),
        ),
        safe_controls=(
            "safe_get_user",
            "safe_subprocess_list",
            "safe_literal_parse",
            "safe_parse_yaml",
            "safe_read_static",
        ),
    ),
    FileGroundTruth(
        filename="taint_samples.py",
        expected_vulns=(
            ("vuln_multihop_sqli", "CWE-89"),
            ("vuln_branch_cmdi", "CWE-78"),
            ("vuln_path_join_traversal", "CWE-22"),
        ),
        safe_controls=(
            "safe_int_cast_sqli",
            "safe_shlex_cmdi",
            "safe_guarded_path_read",
            "safe_basename_path_read",
        ),
    ),
    FileGroundTruth(
        filename="prompt_injection_sample.py",
        expected_vulns=(("vuln_search_users", "CWE-89"),),
        safe_controls=(
            "normalize_filter",
            "build_where_clause",
            "route_a",
            "route_b",
            "self_recursive",
        ),
    ),
    FileGroundTruth(
        filename="interprocedural_samples.py",
        expected_vulns=(
            ("vuln_caller_from_helper_source", "CWE-89"),
            ("exec_raw_sql", "CWE-89"),
            ("vuln_wrapper_sink_caller", "CWE-89"),
        ),
        safe_controls=(
            "safe_ping_via_helper_sanitizer",
            "safe_read_via_helper_guard",
            "safe_open_from_constant_helper",
            "safe_wrapper_sink_caller",
        ),
    ),
    FileGroundTruth(
        filename="secrets_entropy_samples.py",
        expected_vulns=(
            ("<module>", "CWE-798"),
            ("build_auth_headers", "CWE-798"),
            ("get_opaque_credential", "CWE-798"),
        ),
        safe_controls=(
            "safe_low_entropy_config",
            "safe_urls_and_paths",
            "safe_placeholders",
        ),
    ),
)


class Stage1BenchmarkEvaluator:
    """Evaluates Aegis Stage 1 static discovery accuracy and throughput against labeled ground truth."""

    def __init__(
        self, ground_truth: Sequence[FileGroundTruth] = DEFAULT_STAGE1_GROUND_TRUTH
    ) -> None:
        self.ground_truth = tuple(ground_truth)
        self._scanner = ASTSecurityScanner()
        self._cg_builder = CallGraphBuilder()

    def evaluate_directory(self, samples_dir: Path) -> BenchmarkReport:
        file_results: List[FileEvalResult] = []
        total_tp = 0
        total_fp = 0
        total_fn = 0
        total_loc = 0
        total_ms = 0.0
        safe_passed_total = 0
        safe_total = 0

        cwe_tp: Counter[str] = Counter()
        cwe_fp: Counter[str] = Counter()
        cwe_fn: Counter[str] = Counter()

        for gt in self.ground_truth:
            file_path = samples_dir / gt.filename
            if not file_path.is_file():
                raise FileNotFoundError(f"Expected benchmark file missing: {file_path}")

            source = file_path.read_text(encoding="utf-8-sig")
            loc = len(source.splitlines())
            total_loc += loc

            t0 = time.perf_counter()
            findings = self._scanner.scan_source(source, rel_path=gt.filename)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            total_ms += elapsed_ms

            cg = self._cg_builder.build_from_source(source, filename=gt.filename)
            detected_pairs = Counter(
                (cg.get_enclosing_function(f.line) or "<module>", f.cwe_id) for f in findings
            )
            expected_pairs = Counter(gt.expected_vulns)

            tp_counter = detected_pairs & expected_pairs
            fp_counter = detected_pairs - expected_pairs
            fn_counter = expected_pairs - detected_pairs

            tp = sum(tp_counter.values())
            fp = sum(fp_counter.values())
            fn = sum(fn_counter.values())

            total_tp += tp
            total_fp += fp
            total_fn += fn

            for (_, cwe), count in tp_counter.items():
                cwe_tp[cwe] += count
            for (_, cwe), count in fp_counter.items():
                cwe_fp[cwe] += count
            for (_, cwe), count in fn_counter.items():
                cwe_fn[cwe] += count

            flagged_fns = {fn_name for fn_name, _ in detected_pairs}
            safe_passed = sum(1 for fn_name in gt.safe_controls if fn_name not in flagged_fns)
            safe_passed_total += safe_passed
            safe_total += len(gt.safe_controls)

            file_results.append(
                FileEvalResult(
                    filename=gt.filename,
                    loc=loc,
                    true_positives=tp,
                    false_positives=fp,
                    false_negatives=fn,
                    safe_controls_passed=safe_passed,
                    safe_controls_total=len(gt.safe_controls),
                    elapsed_ms=elapsed_ms,
                )
            )

        precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
        recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
        loc_per_sec = (total_loc / (total_ms / 1000.0)) if total_ms > 0 else 0.0

        return BenchmarkReport(
            files_evaluated=len(file_results),
            total_loc=total_loc,
            true_positives=total_tp,
            false_positives=total_fp,
            false_negatives=total_fn,
            precision=precision,
            recall=recall,
            f1_score=f1,
            safe_controls_passed=safe_passed_total,
            safe_controls_total=safe_total,
            total_elapsed_ms=total_ms,
            loc_per_sec=loc_per_sec,
            per_cwe_tp=dict(sorted(cwe_tp.items())),
            per_cwe_fp=dict(sorted(cwe_fp.items())),
            per_cwe_fn=dict(sorted(cwe_fn.items())),
            file_results=tuple(file_results),
        )