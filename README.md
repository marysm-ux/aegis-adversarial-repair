# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, and adversarial bypass mutation testing.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red Agent PoV & Adversarial Bypass Engine (Days 26 & 28):** Synthesizes isolated subprocess PoV harnesses and multi-variant adversarial bypass mutations (`CWE-89`, `CWE-78`, `CWE-95`, `CWE-502`, `CWE-22`) that defeat shallow blacklist patches (single-pass `../` strips, case-sensitive SQL filters, `shell=True` metacharacter filters, `eval` empty-builtins sandboxes, and `!!python` YAML prefix filters).
* **Stage 2 - Blue Agent Minimal Patch Synthesizer (Days 27-28):** Generates minimal function-scoped unified diffs via a pluggable `PatchBackend`, scores edit minimality with line-level Levenshtein distance, neutralizes `OWASP ASI01` prompt injections, and enforces triple-gate verification (Stage 1 static rescan + baseline PoV + adversarial bypass suite; 54 automated `pytest` tests).

## Upcoming Milestones
* **Days 29-30:** Multi-round Red-Blue adversarial convergence loop with feedback-driven self-healing and pluggable LLM backend adapter, plus Stage 2 repair & bypass-resistance benchmark harness.
* **Days 31-35:** Network-disabled non-root Docker execution sandbox, FastAPI orchestration service, and real-world repository evaluation.

## Quickstart

    python -m aegis.cli scan benchmarks/vulnerable_samples --show-trace --sarif reports/results.sarif
    python -m aegis.cli slice benchmarks/vulnerable_samples/prompt_injection_sample.py --json-out reports/slices.json
    python -m aegis.cli benchmark benchmarks/vulnerable_samples --json-out reports/stage1_benchmark.json
    python -m aegis.cli pov benchmarks/vulnerable_samples/pov_targets.py --json-out reports/pov_report.json
    python -m aegis.cli bypass benchmarks/vulnerable_samples/shallow_patches.py --json-out reports/bypass_report.json
    python -m aegis.cli repair benchmarks/vulnerable_samples/pov_targets.py --diff-out reports/pov_fixes.diff --json-out reports/repair_report.json
    pytest -v
