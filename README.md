# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, and adversarial bypass testing.

## Stage 1 Status - Complete (Days 21-25)
* **Alias-Aware AST & Interprocedural Taint Engine (`aegis/taint.py`, `aegis/scanner.py`):** Tracks multi-hop sources, CWE-aware sanitizers (`int`, `shlex.quote`, `os.path.basename`, `Path.is_relative_to`), helper sources, and cross-function wrapper sinks bottom-up over Tarjan SCCs (`CWE-89`, `CWE-78`, `CWE-95`, `CWE-502`, `CWE-22`, `CWE-798`).
* **Aho-Corasick + Shannon Entropy Secret Engine (`aegis/secrets.py`):** Linear-time $O(n + m + z)$ prefix signature matching plus Shannon entropy screening for unlabeled opaque tokens.
* **Call Graph & OWASP ASI01 Slicer (`aegis/callgraph.py`, `aegis/slicer.py`):** Iterative Tarjan SCC cycle detection and AST-unparsed comment/docstring stripping to neutralize indirect prompt injections before Stage 2 LLM agents inspect code.
* **SARIF 2.1.0 & Benchmark Gate (`aegis/sarif.py`, `aegis/benchmark.py`):** Deterministic GitHub Code Scanning SARIF output (with `codeFlows`) and a labeled 5-file benchmark suite (18 vulnerabilities, 21 safe controls, 32 automated `pytest` tests).

## Upcoming Stages
* **Stage 2 (Days 26-30) - Red-Blue Adversarial Repair Loop:** Red Agent PoV exploit synthesis, Blue Agent minimal patch generation, and multi-round adversarial bypass mutation testing.
* **Stage 3 (Days 31-35) - Hardened Sandbox, API & Benchmarks:** Network-disabled non-root Docker verification runner, FastAPI orchestration service, and PoV confirmation / bypass resistance benchmarks.

## Quickstart

    python -m aegis.cli scan benchmarks/vulnerable_samples --show-trace --sarif reports/results.sarif
    python -m aegis.cli slice benchmarks/vulnerable_samples/prompt_injection_sample.py --json-out reports/slices.json
    python -m aegis.cli benchmark benchmarks/vulnerable_samples --json-out reports/stage1_benchmark.json
    pytest -v
