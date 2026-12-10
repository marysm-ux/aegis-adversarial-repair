# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, and adversarial bypass testing.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red Agent PoV Synthesizer (Day 26):** Synthesizes and executes isolated subprocess Proof-of-Vulnerability harnesses for `CWE-89`, `CWE-78`, `CWE-95`, `CWE-502` (`pickle`/`yaml`), and `CWE-22` with strict per-harness timeouts and safe-control resistance verification.
* **Stage 2 - Blue Agent Minimal Patch Synthesizer (Day 27):** Generates minimal function-scoped unified diffs via a pluggable `PatchBackend` interface (defaulting to deterministic AST-guided root-cause fixes), scores patch minimality with line-level Levenshtein edit distance, neutralizes `OWASP ASI01` prompt injections before repair, and gates every patch on both Stage 1 static rescan and Stage 2 Red Agent PoV neutralization (46 automated `pytest` tests).

## Upcoming Milestones
* **Days 28-30:** Red Agent adversarial bypass mutation rounds (catching shallow/lazy patches like single-pass `../` stripping), multi-round Red-Blue convergence loop with LLM backend integration, and Stage 2 adversarial repair benchmarks.
* **Days 31-35:** Network-disabled non-root Docker execution sandbox, FastAPI orchestration service, and real-world repository evaluation.

## Quickstart

    python -m aegis.cli scan benchmarks/vulnerable_samples --show-trace --sarif reports/results.sarif
    python -m aegis.cli slice benchmarks/vulnerable_samples/prompt_injection_sample.py --json-out reports/slices.json
    python -m aegis.cli benchmark benchmarks/vulnerable_samples --json-out reports/stage1_benchmark.json
    python -m aegis.cli pov benchmarks/vulnerable_samples/pov_targets.py --json-out reports/pov_report.json
    python -m aegis.cli repair benchmarks/vulnerable_samples/pov_targets.py --diff-out reports/pov_fixes.diff --json-out reports/repair_report.json
    pytest -v
