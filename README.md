# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic interprocedural AST + taint discovery, prompt-injection-shielded slicing (`OWASP ASI01`), execution-based Proof-of-Vulnerability (PoV) confirmation, minimal patch synthesis, adversarial bypass mutation testing, multi-round Red-Blue self-healing, hardened non-root Docker sandbox execution, and a containerized FastAPI orchestration microservice with async repair job queuing.

## Implemented Components
* **Stage 1 - Static Discovery & Taint Engine (Days 21-25 - Complete):** Alias-aware AST & bottom-up interprocedural taint engine over Tarjan SCCs, Aho-Corasick + Shannon entropy secret engine (`CWE-798`), OWASP ASI01 comment/docstring slice sanitizer, SARIF 2.1.0 `codeFlows` exporter, and Stage 1 Precision/Recall/F1 benchmark gate.
* **Stage 2 - Red-Blue Adversarial Repair Loop (Days 26-30 - Complete):** Isolated PoV synthesizer (`aegis/red_agent.py`), multi-variant bypass mutation engine (`aegis/bypass.py`), triple-gate Blue Agent minimal patcher (`aegis/blue_agent.py`), pluggable ASI01-shielded LLM repair backend with O(1) LRU caching (`aegis/llm_backend.py`), feedback-driven multi-round convergence loop (`aegis/loop.py`), and Stage 2 benchmark harness with Markdown scorecard (`aegis/stage2_benchmark.py`).
* **Stage 3 - Hardened Docker Sandbox, Containerized FastAPI & Async Job Queue (Days 31-33):** Non-root `DockerSandbox` (`aegis/sandbox.py`, `Dockerfile.sandbox`), thread-safe sliding-window rate limiter and rolling telemetry (`aegis/ratelimit.py`), bounded condition-variable async repair job pool with HTTP `503` backpressure (`aegis/jobs.py`), FastAPI orchestration service (`aegis/api.py`, `Dockerfile`, `docker-compose.yml`), and concurrent load stress harness (`benchmarks/load_test_api.py`; 97 automated `pytest` tests).

## Upcoming Milestones (Days 34-35)
* Real-world Python repository evaluation & false-positive/edge-case hardening, followed by final architecture docs and `v1.0.0` release.

## Quickstart

    # Run containerized FastAPI service via Docker Compose
    docker compose up --build

    # Or run FastAPI orchestration service locally
    python -m aegis.cli serve --host 127.0.0.1 --port 8000 --sandbox auto

    # Run concurrent load & backpressure stress test
    python -m benchmarks.load_test_api --json-out reports/load_test.json

    # Run full test suite (97 tests)
    pytest -v
