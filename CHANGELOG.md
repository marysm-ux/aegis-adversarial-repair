# Changelog

All notable milestones for `aegis-adversarial-repair` are documented here.

## [1.0.0] - Production Release
### Stage 1 - Static Discovery & Interprocedural Taint Engine
- Added alias-aware Python AST security scanner covering `CWE-89`, `CWE-78`, `CWE-95`, `CWE-502`, `CWE-22`, and `CWE-798`.
- Added intra- and interprocedural source-to-sink taint engine with bottom-up callee summaries over Tarjan Strongly Connected Components (SCCs).
- Added Aho-Corasick + Shannon entropy hardcoded secret detection and OWASP ASI01 comment/docstring slice sanitizer.
- Added deterministic SARIF 2.1.0 exporter with `codeFlows` traces and Stage 1 Precision/Recall/F1 benchmark gate.

### Stage 2 - Red-Blue Adversarial Repair Loop
- Added Red Agent PoV exploit synthesizer and isolated harness executor (`aegis/red_agent.py`).
- Added Blue Agent minimal patch synthesizer with unified diff generation and line-level Levenshtein edit distance scoring (`aegis/blue_agent.py`).
- Added Adversarial Bypass Mutation Engine (`aegis/bypass.py`) catching realistic shallow/blacklist patches across all 5 runtime CWEs.
- Added pluggable ASI01-shielded LLM repair backend with O(1) LRU caching (`aegis/llm_backend.py`), multi-round feedback convergence loop (`aegis/loop.py`), and Stage 2 benchmark scorecard (`aegis/stage2_benchmark.py`).

### Stage 3 - Hardened Sandbox, Containerized FastAPI & Repository Auditing
- Added hardened non-root Docker execution sandbox (`aegis/sandbox.py`, `Dockerfile.sandbox`) with live isolation self-test.
- Added FastAPI orchestration microservice (`aegis/api.py`) with thread-safe sliding-window rate limiting, rolling latency telemetry (`aegis/ratelimit.py`), bounded async repair job queue (`aegis/jobs.py`), non-root `Dockerfile` + `docker-compose.yml`, and concurrent load stress harness.
- Added repository-scale auditor (`aegis/repo_audit.py`) with segment-level wildcard-trie `.aegisignore` pruning, inline suppression audit trails, Markdown/SARIF reporting, and dogfooding self-audit.
- Packaged as installable `aegis-adversarial-repair` (`pyproject.toml`, `aegis` CLI entry point, 112 automated `pytest` tests).
