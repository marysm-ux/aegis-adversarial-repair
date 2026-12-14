# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, adversarial bypass mutation testing, multi-round Red-Blue self-healing, and hardened non-root Docker sandbox execution.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25 - Complete):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red-Blue Adversarial Repair Loop (Days 26-30 - Complete):** Isolated PoV synthesizer (`aegis/red_agent.py`), multi-variant bypass mutation engine (`aegis/bypass.py`), triple-gate Blue Agent minimal patcher (`aegis/blue_agent.py`), pluggable ASI01-shielded LLM repair backend with O(1) LRU caching (`aegis/llm_backend.py`), feedback-driven multi-round convergence loop (`aegis/loop.py`), and Stage 2 benchmark harness with Markdown scorecard (`aegis/stage2_benchmark.py`).
* **Stage 3 - Hardened Non-Root Docker Sandbox (Day 31):** Pluggable `SandboxRunner` (`aegis/sandbox.py`, `Dockerfile.sandbox`) enforcing `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--user 65534:65534`, read-only `/input:ro` mounts, ephemeral `noexec` `/workspace` tmpfs, CPU/memory/PID caps, timeout container cleanup, and live isolation self-tests (79 automated `pytest` tests).

## Upcoming Milestones (Days 32-35)
* FastAPI orchestration microservice with sliding-window rate limiting and async job tracking, live open-source Python repository evaluation, and `v1.0.0` production release.

## Quickstart

    docker build -f Dockerfile.sandbox -t aegis-sandbox:latest .
    python -m aegis.cli sandbox --mode docker --json-out reports/sandbox_selftest.json
    python -m aegis.cli pov benchmarks/vulnerable_samples/pov_targets.py --sandbox docker --json-out reports/pov_docker.json
    python -m aegis.cli loop benchmarks/vulnerable_samples/pov_targets.py --backend demo-adversarial --sandbox auto --diff-out reports/loop_fixes.diff
    python -m aegis.cli benchmark-stage2 benchmarks/vulnerable_samples --backend demo-adversarial --md-out reports/stage2_scorecard.md
    pytest -v
