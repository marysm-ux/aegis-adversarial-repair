# Security Policy & Isolation Model

## Execution Trust Boundary
Aegis executes synthesized Proof-of-Vulnerability (PoV) harnesses and adversarial bypass mutations against untrusted Python code. When analyzing untrusted third-party repositories, always use `--sandbox docker` (or `--sandbox auto` with the hardened `aegis-sandbox:latest` image built).

### Hardened Docker Sandbox Controls (`aegis/sandbox.py`, `Dockerfile.sandbox`)
* **No Network Egress:** `--network none` blocks outbound sockets, DNS exfiltration, and lateral movement.
* **Non-Root Execution:** Containers run as unprivileged `65534:65534` (`nobody:nogroup`) with `--cap-drop ALL` and `--security-opt no-new-privileges:true`.
* **Immutable Host & Root Filesystem:** The root filesystem is mounted `--read-only`, the target code and harness are mounted read-only at `/input:ro`, and temporary writes are confined to an in-memory `--tmpfs /workspace:rw,noexec,nosuid,nodev`.
* **Resource & Runaway Process Caps:** Enforces `--memory`, `--memory-swap`, `--cpus`, `--pids-limit`, and explicit `docker rm -f` cleanup on harness timeout.
* **Continuous Self-Test:** Run `aegis sandbox --mode docker` to verify non-root UID, blocked network, read-only rootfs, and writable tmpfs live.

## API Security Controls (`aegis/api.py`, `Dockerfile`, `docker-compose.yml`)
* Uploaded source payloads are bounded by `max_source_bytes` (HTTP `413`), syntax-validated via `ast.parse` (HTTP `400`), and filename-sanitized to prevent temporary directory traversal.
* Per-client sliding-window rate limiting (`429`) and bounded async queue backpressure (`503`) protect compute resources from abuse.
* Never pass secrets or untrusted API keys into source comments or commit `.env` files. Configure optional LLM credentials strictly through environment variables (`AEGIS_LLM_API_KEY`).

## Reporting a Vulnerability
To report a security issue or sandbox escape in Aegis, open a private security advisory or submit a minimal reproducible test case without live credentials.
