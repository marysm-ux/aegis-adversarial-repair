# Aegis System Architecture (v1.0.0)

## End-to-End Red-Blue Pipeline

                           +--------------------------------------+
                           |  Python Repository / FastAPI Request |
                           +-------------------+------------------+
                                               |
                                               v
    +------------------------------------------------------------------------------+
    | STAGE 1: STATIC DISCOVERY, TAINT & OWASP ASI01 SANITIZATION                  |
    |  - PathPatternTrie (.aegisignore pruning) & fault-tolerant AST loader        |
    |  - Alias-aware AST scanner + bottom-up interprocedural taint over Tarjan SCC |
    |  - Aho-Corasick + Shannon entropy secret detector (CWE-798)                  |
    |  - VulnerableSliceExtractor: strips comments/docstrings & flags ASI01 alerts |
    |  - SARIF 2.1.0 (with codeFlows) + Stage 1 Precision/Recall/F1 gate           |
    +------------------------------------------+-----------------------------------+
                                               |
                                               v
    +------------------------------------------------------------------------------+
    | STAGE 2: MULTI-ROUND RED-BLUE ADVERSARIAL CONVERGENCE LOOP                   |
    |  1. Red Agent PoV Synthesizer (CWE-89, 78, 95, 502, 22) confirms exploit     |
    |  2. Blue Agent synthesizes minimal function-scoped unified diff via          |
    |     PatchBackend (ASTPatchBackend, LLMPatchBackend + O(1) LRU cache, or      |
    |     FallbackPatchBackend) scored by line-level Levenshtein edit distance     |
    |  3. Triple Verification Gate:                                                |
    |       (a) Stage 1 static rescan == 0 findings                                |
    |       (b) Baseline Red Agent PoV == NOT_EXPLOITABLE                          |
    |       (c) Adversarial Bypass Engine (3 evasion mutations/CWE) == 0 bypasses  |
    |  4. On failure, exact bypass diagnostics feed back into Round N+1            |
    +------------------------------------------+-----------------------------------+
                                               |
                                               v
    +------------------------------------------------------------------------------+
    | STAGE 3: HARDENED SANDBOX, CONTAINERIZED FASTAPI & REPO AUDIT                |
    |  - DockerSandbox: --network none, --read-only, --cap-drop ALL,               |
    |    no-new-privileges, UID 65534, /input:ro mount, noexec tmpfs /workspace,   |
    |    CPU/memory/PID caps, forced docker rm -f cleanup on timeout               |
    |  - FastAPI Orchestration Service: /health, /metrics, /sandbox/self-test,     |
    |    /scan, /pov, /loop, /jobs/loop (202), /jobs/{id}, /jobs                   |
    |  - SlidingWindowRateLimiter (429) + BoundedJobQueue worker pool (503)        |
    |  - Dual-heap StreamingMedian + Monotonic Deque rolling peak telemetry        |
    +------------------------------------------------------------------------------+

## Key Engineering Trade-offs
* **Interprocedural Bottom-Up Taint Over Tarjan SCCs:** Summarizing callees before callers resolves multi-hop helper wrappers and sanitizer guards in linear graph time while handling mutually recursive cycles without infinite loops.
* **Triple-Gate Patch Acceptance:** Static analysis alone misses incomplete runtime sanitizers; a single baseline PoV is fooled by naive string/keyword blacklists. Pairing static rescanning with multi-variant bypass mutations catches shallow patches (such as single-pass `../` stripping or empty-`__builtins__` `eval` sandboxes) and forces root-cause fixes.
* **Fail-Fast API Backpressure:** `BoundedJobQueue` raises `QueueFullError` (HTTP `503` + `Retry-After`) instead of blocking HTTP worker threads when background repair capacity saturates, preserving low latency for `/health`, `/metrics`, and `/scan`.
* **Prompt-Injection Defense (OWASP ASI01):** LLM repair prompts are built exclusively from AST-unparsed executable slices with all comments and docstrings stripped, blocking adversarial directives embedded in untrusted source repositories.
