# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, adversarial bypass mutation testing, multi-round Red-Blue self-healing, hardened non-root Docker sandbox execution, and a rate-limited FastAPI orchestration microservice.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25 - Complete):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red-Blue Adversarial Repair Loop (Days 26-30 - Complete):** Isolated PoV synthesizer (`aegis/red_agent.py`), multi-variant bypass mutation engine (`aegis/bypass.py`), triple-gate Blue Agent minimal patcher (`aegis/blue_agent.py`), pluggable ASI01-shielded LLM repair backend with O(1) LRU caching (`aegis/llm_backend.py`), feedback-driven multi-round convergence loop (`aegis/loop.py`), and Stage 2 benchmark harness with Markdown scorecard (`aegis/stage2_benchmark.py`).
* **Stage 3 - Hardened Docker Sandbox & FastAPI Microservice (Days 31-32):** Non-root `DockerSandbox` (`--network none`, `--read-only`, `--cap-drop ALL`, `noexec` tmpfs, CPU/memory/PID caps) wired across all verification engines (`aegis/sandbox.py`), plus a FastAPI orchestration service (`aegis/api.py`, `aegis/ratelimit.py`) with `/health`, `/metrics`, `/sandbox/self-test`, `/scan`, `/pov`, and `/loop`, thread-safe sliding-window rate limiting, and rolling latency telemetry (88 automated `pytest` tests).

## Upcoming Milestones (Days 33-35)
* Async background repair job queue + containerized API deployment (`Dockerfile` + `docker-compose.yml`), real-world open-source Python repository evaluation, and `v1.0.0` release.

## Quickstart

    # Run FastAPI orchestration service locally
    python -m aegis.cli serve --host 127.0.0.1 --port 8000 --sandbox auto

    # Build hardened Docker sandbox & run live isolation self-test
    docker build -f Dockerfile.sandbox -t aegis-sandbox:latest .
    python -m aegis.cli sandbox --mode docker --json-out reports/sandbox_selftest.json

    # Run multi-round Red-Blue adversarial repair loop & full test suite
    python -m aegis.cli loop benchmarks/vulnerable_samples/pov_targets.py --backend demo-adversarial --sandbox auto --diff-out reports/loop_fixes.diff
    pytest -v
