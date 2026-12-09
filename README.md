# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, and adversarial bypass testing.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red Agent PoV Synthesizer (Day 26):** Synthesizes and executes isolated subprocess Proof-of-Vulnerability harnesses for `CWE-89`, `CWE-78`, `CWE-95`, `CWE-502` (`pickle`/`yaml`), and `CWE-22` with strict per-harness timeouts and safe-control resistance verification (39 automated `pytest` tests).

## Upcoming Milestones
* **Days 27-30:** Blue Agent minimal patch synthesis (AST-guided + LLM unified diffs), Red Agent adversarial bypass mutation rounds, and multi-round Red-Blue convergence loop.
* **Days 31-35:** Network-disabled non-root Docker execution sandbox, FastAPI orchestration service, and end-to-end repair & bypass-resistance benchmarks.

## Quickstart

    python -m aegis.cli scan benchmarks/vulnerable_samples --show-trace --sarif reports/results.sarif
    python -m aegis.cli slice benchmarks/vulnerable_samples/prompt_injection_sample.py --json-out reports/slices.json
    python -m aegis.cli benchmark benchmarks/vulnerable_samples --json-out reports/stage1_benchmark.json
    python -m aegis.cli pov benchmarks/vulnerable_samples/pov_targets.py --json-out reports/pov_report.json
    pytest -v
