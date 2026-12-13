# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, adversarial bypass mutation testing, and a multi-round Red-Blue self-healing loop.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25 - Complete):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red-Blue Adversarial Repair Loop (Days 26-30 - Complete):** Isolated subprocess PoV synthesizer (`aegis/red_agent.py`), multi-variant bypass mutation engine (`aegis/bypass.py`), triple-gate Blue Agent minimal patcher (`aegis/blue_agent.py`), pluggable ASI01-shielded LLM repair backend with O(1) LRU caching and AST response validation (`aegis/llm_backend.py`), feedback-driven multi-round convergence loop (`aegis/loop.py`), and Stage 2 Adversarial Benchmark Harness with Markdown scorecard export (`aegis/stage2_benchmark.py`; 70 automated `pytest` tests).

## Upcoming Milestones
* **Stage 3 (Days 31-35) - Hardened Sandbox, API & Real-Repo Eval:** Network-disabled non-root Docker execution sandbox (`--network none`, `--read-only`, CPU/memory/PID caps), FastAPI orchestration service, real open-source Python repository evaluation, and `v1.0.0` release.

## Quickstart

    python -m aegis.cli scan benchmarks/vulnerable_samples --show-trace --sarif reports/results.sarif
    python -m aegis.cli slice benchmarks/vulnerable_samples/prompt_injection_sample.py --json-out reports/slices.json
    python -m aegis.cli benchmark benchmarks/vulnerable_samples --json-out reports/stage1_benchmark.json
    python -m aegis.cli pov benchmarks/vulnerable_samples/pov_targets.py --json-out reports/pov_report.json
    python -m aegis.cli bypass benchmarks/vulnerable_samples/shallow_patches.py --json-out reports/bypass_report.json
    python -m aegis.cli loop benchmarks/vulnerable_samples/pov_targets.py --backend demo-adversarial --max-rounds 3 --diff-out reports/loop_fixes.diff --json-out reports/loop_report.json
    python -m aegis.cli benchmark-stage2 benchmarks/vulnerable_samples --backend demo-adversarial --json-out reports/stage2_benchmark.json --md-out reports/stage2_scorecard.md
    pytest -v
