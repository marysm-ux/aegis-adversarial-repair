# Aegis - Adversarial Vulnerability Repair Agent

[![Aegis CI](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml/badge.svg)](https://github.com/marysm-ux/aegis-adversarial-repair/actions/workflows/ci.yml)

An end-to-end **Red-Blue Adversarial Vulnerability Repair Agent** for Python codebases: deterministic AST + taint discovery, execution-based Proof-of-Vulnerability (PoV) confirmation inside a hardened container sandbox, minimal patch synthesis, and adversarial bypass verification.

## Architecture Roadmap
1. **Stage 1 - Static Discovery & Taint Engine:** Alias-aware Python AST scanner (`CWE-89`, `CWE-78`, `CWE-95`, `CWE-502`, `CWE-22`, `CWE-798`), intraprocedural source-to-sink taint tracker, and GitHub Code Scanning **SARIF 2.1.0** output.
2. **Stage 2 - Red-Blue Adversarial Repair Loop:** Red Agent PoV exploit synthesis, Blue Agent patch generation shielded from untrusted comments/docstrings (`OWASP ASI01`), and multi-round adversarial bypass testing.
3. **Stage 3 - Hardened Sandbox, API & Benchmarks:** Network-disabled non-root Docker verification runner, FastAPI orchestration service, and PoV confirmation / bypass resistance benchmarks.

## Quickstart

    python -m aegis.cli scan benchmarks/vulnerable_samples --sarif reports/results.sarif
    pytest -v
