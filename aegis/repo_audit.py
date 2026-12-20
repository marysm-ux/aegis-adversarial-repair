import ast
import fnmatch
import os
import re
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from aegis.blue_agent import ASTPatchBackend, PatchBackend, PatchStatus
from aegis.callgraph import CallGraphBuilder
from aegis.loop import AdversarialRepairLoop
from aegis.models import Severity, VulnerabilityFinding
from aegis.red_agent import PoVStatus, RedAgent
from aegis.sandbox import SandboxRunner
from aegis.scanner import ASTSecurityScanner

DEFAULT_IGNORE_PATTERNS: Tuple[str, ...] = (
    ".git/",
    ".hg/",
    ".svn/",
    "venv/",
    ".venv/",
    "__pycache__/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    "node_modules/",
    "build/",
    "dist/",
    ".tox/",
    "*.egg-info/",
)

_INLINE_IGNORE_RE = re.compile(
    r"#\s*aegis\s*:\s*ignore(?:\s*\[([^\]]+)\])?",
    flags=re.IGNORECASE,
)


class _SegmentTrieNode:
    __slots__ = ("exact", "wildcards", "globstar", "is_terminal", "match_subtrees")

    def __init__(self) -> None:
        self.exact: Dict[str, "_SegmentTrieNode"] = {}
        self.wildcards: List[Tuple[str, "_SegmentTrieNode"]] = []
        self.globstar: Optional["_SegmentTrieNode"] = None
        self.is_terminal: bool = False
        self.match_subtrees: bool = False


class PathPatternTrie:
    """
    Segment-level wildcard Trie for fast `.aegisignore` directory and file pruning.
    Supports exact segments, `*`/`?` globs, trailing `/` directory rules, and `**` recursion.
    """

    def __init__(self, patterns: Sequence[str] = ()) -> None:
        self._root = _SegmentTrieNode()
        self.pattern_count = 0
        for raw in patterns:
            self.add_pattern(raw)

    def add_pattern(self, raw_pattern: str) -> None:
        line = raw_pattern.strip()
        if not line or line.startswith("#"):
            return

        line = line.replace("\\", "/")
        is_dir_rule = line.endswith("/")
        cleaned = line.strip("/")
        if not cleaned:
            return

        segments = [seg for seg in cleaned.split("/") if seg and seg != "."]
        if not segments:
            return

        # Bare patterns without a slash (e.g. `*.pyc` or `legacy.py`) match at any depth
        if "/" not in cleaned and segments[0] != "**":
            self._insert_segments(["**"] + segments, match_subtrees=is_dir_rule)
        else:
            self._insert_segments(segments, match_subtrees=is_dir_rule)
        self.pattern_count += 1

    def _insert_segments(self, segments: Sequence[str], match_subtrees: bool) -> None:
        node = self._root
        for seg in segments:
            if seg == "**":
                if node.globstar is None:
                    node.globstar = _SegmentTrieNode()
                node = node.globstar
            elif any(ch in seg for ch in ("*", "?", "[")):
                existing = next((child for pat, child in node.wildcards if pat == seg), None)
                if existing is None:
                    existing = _SegmentTrieNode()
                    node.wildcards.append((seg, existing))
                node = existing
            else:
                nxt = node.exact.get(seg)
                if nxt is None:
                    nxt = _SegmentTrieNode()
                    node.exact[seg] = nxt
                node = nxt
        node.is_terminal = True
        if match_subtrees:
            node.match_subtrees = True

    def matches(self, rel_posix_path: str) -> bool:
        cleaned = rel_posix_path.replace("\\", "/").strip("/")
        if not cleaned:
            return False
        segments = [s for s in cleaned.split("/") if s and s != "."]
        n = len(segments)
        memo: Dict[Tuple[int, int], bool] = {}

        def dfs(node: _SegmentTrieNode, idx: int) -> bool:
            key = (id(node), idx)
            if key in memo:
                return memo[key]

            if node.is_terminal and (idx == n or node.match_subtrees):
                memo[key] = True
                return True

            # Globstar `**` matches 0 segments or consumes 1 segment and stays on `**`
            if node.globstar is not None:
                if dfs(node.globstar, idx):
                    memo[key] = True
                    return True
                if idx < n and dfs(node.globstar, idx + 1):
                    memo[key] = True
                    return True
                if idx < n and dfs(node, idx + 1):
                    # Allow chaining when current node itself has a globstar transition
                    pass

            if idx >= n:
                memo[key] = False
                return False

            seg = segments[idx]
            exact_child = node.exact.get(seg)
            if exact_child is not None and dfs(exact_child, idx + 1):
                memo[key] = True
                return True

            for pat, child in node.wildcards:
                if fnmatch.fnmatchcase(seg, pat) and dfs(child, idx + 1):
                    memo[key] = True
                    return True

            # If this node IS a globstar target, keep consuming segments while checking children
            memo[key] = False
            return False

        # Enhance globstar recursion: `**` may consume any number of segments before matching children
        def dfs_with_globstar(node: _SegmentTrieNode, idx: int) -> bool:
            key = (id(node), idx)
            if key in memo:
                return memo[key]

            if node.is_terminal and (idx == n or node.match_subtrees):
                memo[key] = True
                return True

            if node.globstar is not None:
                gs = node.globstar
                for skip in range(idx, n + 1):
                    if dfs_with_globstar(gs, skip):
                        memo[key] = True
                        return True

            if idx >= n:
                memo[key] = False
                return False

            seg = segments[idx]
            exact_child = node.exact.get(seg)
            if exact_child is not None and dfs_with_globstar(exact_child, idx + 1):
                memo[key] = True
                return True

            for pat, child in node.wildcards:
                if fnmatch.fnmatchcase(seg, pat) and dfs_with_globstar(child, idx + 1):
                    memo[key] = True
                    return True

            memo[key] = False
            return False

        return dfs_with_globstar(self._root, 0)


def load_ignore_patterns(repo_root: Path, respect_ignore: bool = True) -> List[str]:
    patterns: List[str] = list(DEFAULT_IGNORE_PATTERNS)
    if not respect_ignore:
        return patterns
    ignore_file = repo_root / ".aegisignore"
    if ignore_file.is_file():
        for raw_line in ignore_file.read_text(encoding="utf-8-sig").splitlines():
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#"):
                patterns.append(stripped)
    return patterns


def check_inline_suppression(
    source_lines: Sequence[str], finding: VulnerabilityFinding
) -> Optional[str]:
    """
    Checks whether any line in [finding.line, finding.end_line] contains an explicit
    `# aegis: ignore` or `# aegis: ignore[RULE_ID, CWE-ID]` suppression directive.
    """
    start = max(1, finding.line)
    end = min(len(source_lines), max(finding.line, finding.end_line))
    for lineno in range(start, end + 1):
        line_text = source_lines[lineno - 1]
        match = _INLINE_IGNORE_RE.search(line_text)
        if not match:
            continue
        bracketed = match.group(1)
        if bracketed is None or not bracketed.strip():
            return f"line {lineno}: # aegis: ignore (blanket)"
        tokens = {tok.strip().upper() for tok in bracketed.split(",") if tok.strip()}
        if finding.rule_id.upper() in tokens or finding.cwe_id.upper() in tokens:
            return f"line {lineno}: # aegis: ignore[{bracketed.strip()}]"
    return None


@dataclass(frozen=True)
class SuppressedFinding:
    file_path: str
    line: int
    rule_id: str
    cwe_id: str
    directive: str


@dataclass(frozen=True)
class FileParseError:
    file_path: str
    error: str


@dataclass(frozen=True)
class FileAuditSummary:
    file_path: str
    loc: int
    active_findings: int
    taint_proven: int
    suppressed_findings: int
    pov_confirmed: int
    repaired_count: int
    repair_failed_count: int


@dataclass(frozen=True)
class RepoAuditReport:
    repo_root: str
    respect_ignore: bool
    ignore_patterns_loaded: int
    files_scanned: int
    files_ignored: int
    total_loc: int
    total_findings: int
    taint_proven_findings: int
    high_or_critical_findings: int
    suppressed_count: int
    parse_error_count: int
    pov_verified: bool
    confirmed_exploits: int
    auto_repair_enabled: bool
    repaired_count: int
    repair_failed_count: int
    findings_by_cwe: Dict[str, int]
    findings_by_severity: Dict[str, int]
    file_summaries: Tuple[FileAuditSummary, ...]
    suppressed_findings: Tuple[SuppressedFinding, ...]
    parse_errors: Tuple[FileParseError, ...]
    findings: Tuple[VulnerabilityFinding, ...]
    elapsed_ms: float
    loc_per_sec: float


class RepoAuditor:
    """
    Stage 3 Repository-Scale Auditor:
    Walks multi-file Python repositories with `.aegisignore` wildcard-trie pruning,
    fault-tolerant syntax/encoding recovery, inline suppression transparency,
    optional Red Agent PoV confirmation, and optional multi-round Blue Agent repair.
    """

    def __init__(
        self,
        respect_ignore: bool = True,
        verify_pov: bool = False,
        auto_repair: bool = False,
        backend: Optional[PatchBackend] = None,
        max_rounds: int = 3,
        timeout_sec: float = 5.0,
        sandbox: Optional[SandboxRunner] = None,
    ) -> None:
        self.respect_ignore = respect_ignore
        self.verify_pov = verify_pov
        self.auto_repair = auto_repair
        self.backend: PatchBackend = backend or ASTPatchBackend()
        self.max_rounds = max_rounds
        self.timeout_sec = timeout_sec
        self.sandbox = sandbox

        self._scanner = ASTSecurityScanner()
        self._red_agent = RedAgent(timeout_sec=timeout_sec, sandbox=sandbox)
        self._loop = AdversarialRepairLoop(
            backend=self.backend,
            max_rounds=max_rounds,
            timeout_sec=timeout_sec,
            sandbox=sandbox,
        )

    def audit_path(self, target_path: Path) -> RepoAuditReport:
        t0 = time.perf_counter()
        resolved = target_path.resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"Audit target does not exist: {resolved}")

        repo_root = resolved if resolved.is_dir() else resolved.parent
        patterns = load_ignore_patterns(repo_root, respect_ignore=self.respect_ignore)
        ignore_trie = PathPatternTrie(patterns)

        files_to_scan: List[Path] = []
        files_ignored = 0

        if resolved.is_file():
            files_to_scan.append(resolved)
        else:
            for dirpath, dirnames, filenames in os.walk(resolved):
                cur_dir = Path(dirpath)
                kept_dirs: List[str] = []
                for dname in sorted(dirnames):
                    rel_dir = (cur_dir / dname).relative_to(repo_root).as_posix()
                    if ignore_trie.matches(rel_dir):
                        files_ignored += sum(
                            1 for p in (cur_dir / dname).rglob("*.py") if p.is_file()
                        )
                    else:
                        kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    if not fname.endswith(".py"):
                        continue
                    fpath = cur_dir / fname
                    rel_file = fpath.relative_to(repo_root).as_posix()
                    if ignore_trie.matches(rel_file):
                        files_ignored += 1
                    else:
                        files_to_scan.append(fpath)

        all_findings: List[VulnerabilityFinding] = []
        all_suppressed: List[SuppressedFinding] = []
        parse_errors: List[FileParseError] = []
        file_summaries: List[FileAuditSummary] = []

        total_loc = 0
        total_confirmed = 0
        total_repaired = 0
        total_repair_failed = 0

        for fpath in files_to_scan:
            rel_posix = fpath.relative_to(repo_root).as_posix()
            try:
                raw_source = fpath.read_text(encoding="utf-8-sig").lstrip("\ufeff")
            except (UnicodeDecodeError, OSError) as exc:
                parse_errors.append(FileParseError(file_path=rel_posix, error=str(exc)))
                continue

            try:
                ast.parse(raw_source, filename=rel_posix)
            except SyntaxError as exc:
                parse_errors.append(
                    FileParseError(
                        file_path=rel_posix,
                        error=f"SyntaxError at line {exc.lineno}: {exc.msg}",
                    )
                )
                continue

            source_lines = raw_source.splitlines()
            loc = len(source_lines)
            total_loc += loc

            raw_findings = self._scanner.scan_source(raw_source, rel_path=rel_posix)
            active: List[VulnerabilityFinding] = []
            file_suppressed = 0

            for finding in raw_findings:
                directive = check_inline_suppression(source_lines, finding)
                if directive is not None:
                    file_suppressed += 1
                    all_suppressed.append(
                        SuppressedFinding(
                            file_path=rel_posix,
                            line=finding.line,
                            rule_id=finding.rule_id,
                            cwe_id=finding.cwe_id,
                            directive=directive,
                        )
                    )
                else:
                    active.append(finding)

            all_findings.extend(active)

            file_pov_confirmed = 0
            if self.verify_pov and active:
                pov_results = self._red_agent.verify_findings(fpath, active)
                file_pov_confirmed = sum(
                    1 for r in pov_results if r.status == PoVStatus.CONFIRMED
                )
                total_confirmed += file_pov_confirmed

            file_repaired = 0
            file_repair_failed = 0
            if self.auto_repair and active:
                file_repaired, file_repair_failed = self._repair_active_findings(
                    fpath, raw_source, rel_posix, active
                )
                total_repaired += file_repaired
                total_repair_failed += file_repair_failed

            file_summaries.append(
                FileAuditSummary(
                    file_path=rel_posix,
                    loc=loc,
                    active_findings=len(active),
                    taint_proven=sum(1 for f in active if f.is_tainted),
                    suppressed_findings=file_suppressed,
                    pov_confirmed=file_pov_confirmed,
                    repaired_count=file_repaired,
                    repair_failed_count=file_repair_failed,
                )
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        elapsed_sec = max(elapsed_ms / 1000.0, 1e-6)
        cwe_counts = Counter(f.cwe_id for f in all_findings)
        sev_counts = Counter(f.severity.value for f in all_findings)
        high_crit = sum(
            1 for f in all_findings if f.severity in (Severity.HIGH, Severity.CRITICAL)
        )

        return RepoAuditReport(
            repo_root=str(resolved),
            respect_ignore=self.respect_ignore,
            ignore_patterns_loaded=ignore_trie.pattern_count,
            files_scanned=len(file_summaries),
            files_ignored=files_ignored,
            total_loc=total_loc,
            total_findings=len(all_findings),
            taint_proven_findings=sum(1 for f in all_findings if f.is_tainted),
            high_or_critical_findings=high_crit,
            suppressed_count=len(all_suppressed),
            parse_error_count=len(parse_errors),
            pov_verified=self.verify_pov,
            confirmed_exploits=total_confirmed,
            auto_repair_enabled=self.auto_repair,
            repaired_count=total_repaired,
            repair_failed_count=total_repair_failed,
            findings_by_cwe=dict(sorted(cwe_counts.items())),
            findings_by_severity=dict(sorted(sev_counts.items())),
            file_summaries=tuple(file_summaries),
            suppressed_findings=tuple(all_suppressed),
            parse_errors=tuple(parse_errors),
            findings=tuple(all_findings),
            elapsed_ms=round(elapsed_ms, 2),
            loc_per_sec=round(total_loc / elapsed_sec, 1),
        )

    def _repair_active_findings(
        self,
        file_path: Path,
        original_source: str,
        rel_posix: str,
        active_findings: Sequence[VulnerabilityFinding],
    ) -> Tuple[int, int]:
        working_source = original_source
        orig_cg = CallGraphBuilder().build_from_source(original_source, filename=rel_posix)
        processed: Set[Tuple[Optional[str], str]] = set()
        repaired = 0
        failed = 0

        for initial in active_findings:
            target_fn = orig_cg.get_enclosing_function(initial.line)
            key = (target_fn, initial.cwe_id)
            if key in processed:
                continue
            processed.add(key)

            live_findings = self._scanner.scan_source(working_source, rel_path=rel_posix)
            live_cg = CallGraphBuilder().build_from_source(working_source, filename=rel_posix)
            matched = next(
                (
                    f
                    for f in live_findings
                    if f.cwe_id == initial.cwe_id
                    and live_cg.get_enclosing_function(f.line) == target_fn
                ),
                initial,
            )
            res = self._loop.run_finding(file_path, matched, source_override=working_source)
            if res.converged:
                repaired += 1
                working_source = res.patched_source
            elif res.final_status != PatchStatus.UNSUPPORTED:
                failed += 1

        return repaired, failed


def render_audit_markdown(report: RepoAuditReport) -> str:
    """Renders an executive Markdown security audit report for PRs or repo reviews."""
    lines = [
        "# Aegis Repository Security Audit Report",
        "",
        f"- **Target:** `{Path(report.repo_root).name}`",
        f"- **Files Scanned:** `{report.files_scanned}` (`{report.files_ignored}` ignored via `.aegisignore`/defaults, `{report.parse_error_count}` parse errors)",
        f"- **Total LOC:** `{report.total_loc:,}` (`{report.loc_per_sec:,.0f} LOC/sec` in `{report.elapsed_ms:.1f} ms`)",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| :--- | :--- |",
        f"| Active Findings | {report.total_findings} |",
        f"| Taint-Proven Findings | {report.taint_proven_findings} |",
        f"| High / Critical Findings | {report.high_or_critical_findings} |",
        f"| Inline-Suppressed Findings | {report.suppressed_count} |",
        f"| Red Agent Confirmed Exploits | {report.confirmed_exploits if report.pov_verified else 'not run'} |",
        f"| Blue Agent Verified Repairs | {report.repaired_count if report.auto_repair_enabled else 'not run'} |",
        "",
    ]

    if report.findings_by_cwe:
        lines.extend(
            [
                "## Findings by CWE",
                "",
                "| CWE | Count |",
                "| :--- | :--- |",
            ]
        )
        for cwe, cnt in report.findings_by_cwe.items():
            lines.append(f"| `{cwe}` | {cnt} |")
        lines.append("")

    hotspots = [fs for fs in report.file_summaries if fs.active_findings > 0 or fs.suppressed_findings > 0]
    if hotspots:
        lines.extend(
            [
                "## File Hotspots",
                "",
                "| File | LOC | Active | Taint-Proven | Suppressed | PoV Confirmed | Repaired |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for fs in sorted(hotspots, key=lambda x: (-x.active_findings, x.file_path)):
            lines.append(
                f"| `{fs.file_path}` | {fs.loc} | {fs.active_findings} | {fs.taint_proven} | "
                f"{fs.suppressed_findings} | {fs.pov_confirmed} | {fs.repaired_count} |"
            )
        lines.append("")

    if report.suppressed_findings:
        lines.extend(
            [
                "## Inline-Suppressed Findings (Audit Trail)",
                "",
                "| File | Line | Rule | CWE | Directive |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for sf in report.suppressed_findings:
            lines.append(
                f"| `{sf.file_path}` | {sf.line} | `{sf.rule_id}` | `{sf.cwe_id}` | `{sf.directive}` |"
            )
        lines.append("")

    if report.parse_errors:
        lines.extend(
            [
                "## Skipped Files (Parse / Encoding Errors)",
                "",
                "| File | Error |",
                "| :--- | :--- |",
            ]
        )
        for pe in report.parse_errors:
            lines.append(f"| `{pe.file_path}` | {pe.error} |")
        lines.append("")

    return "\n".join(lines)