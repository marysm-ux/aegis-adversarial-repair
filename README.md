# Aegis - Adversarial Vulnerability Repair Agent (v1.0.0)

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

**Aegis** is a production-grade **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases. Rather than trusting unverified static alerts or naive single-pass LLM patches, Aegis combines interprocedural AST taint analysis, `OWASP ASI01` prompt-injection defense, execution-based Proof-of-Vulnerability (PoV) confirmation, adversarial bypass mutation testing, multi-round self-healing repair, hardened non-root Docker sandboxing, and a rate-limited FastAPI orchestration microservice.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full system diagram and [`SECURITY.md`](SECURITY.md) for the container isolation model.

## Architecture & Capabilities
* **Stage 1 - Static Discovery & Interprocedural Taint (`aegis/scanner.py`, `aegis/taint.py`, `aegis/callgraph.py`, `aegis/secrets.py`, `aegis/slicer.py`, `aegis/sarif.py`):**
  * Alias-aware AST discovery covering `CWE-89` (SQLi), `CWE-78` (Command Injection), `CWE-95` (Code Injection), `CWE-502` (Unsafe `pickle`/`yaml` Deserialization), `CWE-22` (Path Traversal), and `CWE-798` (Hardcoded Secrets via Aho-Corasick + Shannon entropy).
  * Bottom-up interprocedural taint summaries over Tarjan Strongly Connected Components (SCCs), OWASP ASI01 comment/docstring slice sanitization, and deterministic SARIF 2.1.0 `codeFlows` export.
* **Stage 2 - Red-Blue Adversarial Repair Loop (`aegis/red_agent.py`, `aegis/bypass.py`, `aegis/blue_agent.py`, `aegis/llm_backend.py`, `aegis/loop.py`, `aegis/stage2_benchmark.py`):**
  * Red Agent synthesizes live PoV exploit harnesses and 3 adversarial bypass mutations per CWE to break shallow blacklist fixes (single-pass `../` replacement, case-sensitive SQL filters, `shell=True` metacharacter filters, empty-`__builtins__` `eval` sandboxes, and `!!python` YAML prefix checks).
  * Blue Agent generates minimal function-scoped unified diffs behind a pluggable `PatchBackend` (`ASTPatchBackend`, `LLMPatchBackend` with O(1) LRU cache, `FallbackPatchBackend`), scored by line-level Levenshtein distance and gated on **static rescan + baseline PoV + bypass resistance**.
* **Stage 3 - Hardened Docker Sandbox, Containerized FastAPI & Repo Auditor (`aegis/sandbox.py`, `aegis/api.py`, `aegis/ratelimit.py`, `aegis/jobs.py`, `aegis/repo_audit.py`):**
  * Non-root `DockerSandbox` (`--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `/input:ro` mount, `noexec` `/workspace` tmpfs, CPU/memory/PID limits, and timeout container cleanup).
  * Containerized FastAPI microservice (`Dockerfile`, `docker-compose.yml`) exposing `/health`, `/metrics`, `/sandbox/self-test`, `/scan`, `/pov`, `/loop`, and async `/jobs/loop` (`202 Accepted`) with thread-safe sliding-window rate limiting (`429`), bounded queue backpressure (`503`), and dual-heap/monotonic-deque rolling latency metrics.
  * Repository-scale `aegis audit` with segment-level wildcard-trie `.aegisignore` pruning, inline suppression audit trails, Markdown executive reports, and SARIF export.

## Verified CI Benchmark Gates (112 Automated Tests)

| Gate | Target | Result |
| :--- | :--- | :--- |
| Stage 1 Discovery & Taint F1 | `benchmarks/vulnerable_samples` | `F1 >= 0.99` (zero safe-control FPs) |
| Stage 2 Red Agent PoV Confirmation | 6 runtime CWE targets | `6/6 (100%)` |
| Stage 2 Shallow-Patch Bypass Defeat | 7 realistic shallow patches | `7/7 (100%)` defeated |
| Stage 2 Multi-Round Self-Healing | `demo-adversarial` 2-round loop | `6/6 (100%)` converged, `0` bypasses |
| Stage 3 Multi-File Repo Audit + Repair | `benchmarks/real_world_mini_app` | `3/3` PoVs confirmed & repaired |
| Stage 3 Dogfooding Self-Audit | `aegis/` package | `0` parse errors, `0` confirmed exploits |
| Stage 3 Hardened Docker Sandbox | Live Ubuntu CI container self-test | Non-root, net-blocked, RO-rootfs PASS |

## Quickstart

    # Install editable package & verify CLI
    pip install -r requirements-dev.txt
    pip install --no-deps -e .
    aegis --version

    # Static scan with taint traces + SARIF 2.1.0 export
    aegis scan benchmarks/vulnerable_samples --show-trace --sarif reports/results.sarif

    # Multi-file repository audit with live PoV confirmation & auto-repair
    aegis audit benchmarks/real_world_mini_app --verify-pov --auto-repair --backend demo-adversarial --md-out reports/audit.md

    # Build hardened non-root Docker sandbox & run live isolation self-test
    docker build -f Dockerfile.sandbox -t aegis-sandbox:latest .
    aegis sandbox --mode docker

    # Launch FastAPI orchestration microservice (local or Docker Compose)
    aegis serve --host 127.0.0.1 --port 8000 --sandbox auto
    docker compose up --build

    # Run full test suite (112 tests) & concurrent API load test
    pytest -v
    python -m benchmarks.load_test_api
