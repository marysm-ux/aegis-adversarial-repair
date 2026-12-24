import ast
import re
import tempfile
import time
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Literal, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aegis import __version__
from aegis.blue_agent import ASTPatchBackend, PatchBackend
from aegis.jobs import AsyncJobManager, LoopJobSpec, QueueFullError, execute_loop_spec
from aegis.llm_backend import AdversarialDemoBackend, FallbackPatchBackend, LLMPatchBackend
from aegis.loop import AdversarialRepairLoop
from aegis.ratelimit import RollingMetricsTracker, SlidingWindowRateLimiter
from aegis.red_agent import PoVStatus, RedAgent
from aegis.sandbox import create_sandbox
from aegis.scanner import ASTSecurityScanner

API_VERSION = __version__
EXEMPT_PATHS = frozenset({"/health", "/metrics", "/docs", "/redoc", "/openapi.json"})
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

BackendChoice = Literal["ast", "demo-adversarial", "llm", "llm-fallback"]
SandboxChoice = Literal["subprocess", "docker", "auto"]


class ScanRequest(BaseModel):
    source: str = Field(..., min_length=1, description="Python source code to statically scan.")
    filename: str = Field(default="snippet.py", description="Display filename for findings.")


class PoVRequest(BaseModel):
    source: str = Field(..., min_length=1, description="Python source code to scan and exploit-verify.")
    filename: str = Field(default="target.py", description="Module filename for staging.")
    timeout_sec: float = Field(default=5.0, ge=0.5, le=30.0)
    sandbox: Optional[SandboxChoice] = Field(default=None)


class LoopRequest(BaseModel):
    source: str = Field(..., min_length=1, description="Python source code to repair via Red-Blue loop.")
    filename: str = Field(default="target.py", description="Module filename for staging.")
    backend: BackendChoice = Field(default="ast")
    max_rounds: int = Field(default=3, ge=1, le=5)
    timeout_sec: float = Field(default=5.0, ge=0.5, le=30.0)
    sandbox: Optional[SandboxChoice] = Field(default=None)


class SandboxSelfTestRequest(BaseModel):
    mode: Optional[SandboxChoice] = Field(default=None)
    timeout_sec: float = Field(default=5.0, ge=0.5, le=30.0)


def _sanitize_filename(raw_name: str) -> str:
    """Strips directory segments and unsafe characters to prevent temp-path traversal."""
    normalized = raw_name.replace("\\", "/")
    base = Path(normalized).name
    cleaned = _SAFE_NAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "snippet.py"
    if not cleaned.endswith(".py"):
        cleaned = f"{cleaned}.py"
    return cleaned


def _validate_source(source: str, max_source_bytes: int) -> str:
    encoded_len = len(source.encode("utf-8"))
    if encoded_len > max_source_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Source payload ({encoded_len} bytes) exceeds limit of {max_source_bytes} bytes.",
        )
    clean_source = source.lstrip("\ufeff")
    try:
        ast.parse(clean_source)
    except SyntaxError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid Python syntax at line {exc.lineno}: {exc.msg}",
        ) from exc
    return clean_source


def _resolve_backend(name: BackendChoice) -> PatchBackend:
    if name == "ast":
        return ASTPatchBackend()
    if name == "demo-adversarial":
        return AdversarialDemoBackend()
    if name == "llm":
        return LLMPatchBackend()
    if name == "llm-fallback":
        return FallbackPatchBackend(primary=LLMPatchBackend(), fallback=ASTPatchBackend())
    raise HTTPException(status_code=400, detail=f"Unsupported backend: {name}")


def _extract_client_key(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def create_app(
    rate_limit_requests: int = 30,
    rate_limit_window_sec: float = 60.0,
    default_sandbox_mode: SandboxChoice = "subprocess",
    sandbox_image: str = "aegis-sandbox:latest",
    max_source_bytes: int = 200_000,
    clock: Callable[[], float] = time.monotonic,
    job_workers: int = 2,
    max_queued_jobs: int = 16,
    max_retained_jobs: int = 200,
    job_executor_fn: Callable[[LoopJobSpec], Dict[str, Any]] = execute_loop_spec,
) -> FastAPI:
    limiter = SlidingWindowRateLimiter(
        max_requests=rate_limit_requests,
        window_sec=rate_limit_window_sec,
        clock=clock,
    )
    metrics = RollingMetricsTracker(window_size=50)
    job_manager = AsyncJobManager(
        num_workers=job_workers,
        max_queue_size=max_queued_jobs,
        max_retained_jobs=max_retained_jobs,
        executor_fn=job_executor_fn,
    )
    started_at = clock()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            job_manager.shutdown(wait=False)

    app = FastAPI(
        title="Aegis Adversarial Vulnerability Repair API",
        version=API_VERSION,
        description=(
            "Orchestration microservice for static interprocedural taint discovery, "
            "sandboxed Proof-of-Vulnerability verification, synchronous and async "
            "multi-round Red-Blue self-healing."
        ),
        lifespan=lifespan,
    )

    app.state.limiter = limiter
    app.state.metrics = metrics
    app.state.job_manager = job_manager
    app.state.default_sandbox_mode = default_sandbox_mode
    app.state.sandbox_image = sandbox_image
    app.state.max_source_bytes = max_source_bytes

    @app.middleware("http")
    async def rate_limit_and_telemetry_middleware(request: Request, call_next):
        t0 = time.perf_counter()
        path = request.url.path
        is_exempt = path in EXEMPT_PATHS
        decision = None

        if not is_exempt:
            client_key = _extract_client_key(request)
            decision = limiter.allow(client_key)
            if not decision.allowed:
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                metrics.record(path, elapsed_ms, rate_limited=True, is_error=False)
                retry_after = max(1, int(decision.reset_after_sec + 0.999))
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": "Rate limit exceeded. Retry after cooldown window.",
                        "retry_after_sec": round(decision.reset_after_sec, 3),
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(decision.limit),
                        "X-RateLimit-Remaining": "0",
                    },
                )

        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        metrics.record(path, elapsed_ms, rate_limited=False, is_error=(response.status_code >= 500))

        if decision is not None:
            response.headers["X-RateLimit-Limit"] = str(decision.limit)
            response.headers["X-RateLimit-Remaining"] = str(decision.remaining)
        return response

    @app.get("/health")
    def health() -> Dict[str, Any]:
        snap = metrics.snapshot()
        return {
            "status": "ok",
            "service": "aegis-adversarial-repair",
            "version": API_VERSION,
            "default_sandbox": default_sandbox_mode,
            "rate_limit": {
                "max_requests": rate_limit_requests,
                "window_sec": rate_limit_window_sec,
            },
            "job_queue": job_manager.stats(),
            "uptime_sec": round(max(0.0, clock() - started_at), 3),
            "requests_served": snap.total_requests,
        }

    @app.get("/metrics")
    def get_metrics() -> Dict[str, Any]:
        return asdict(metrics.snapshot())

    @app.post("/sandbox/self-test")
    def sandbox_self_test(payload: SandboxSelfTestRequest) -> Dict[str, Any]:
        mode = payload.mode or default_sandbox_mode
        runner = create_sandbox(mode=mode, timeout_sec=payload.timeout_sec, image=sandbox_image)
        report = runner.run_self_test()
        return asdict(report)

    @app.post("/scan")
    def scan_code(payload: ScanRequest) -> Dict[str, Any]:
        t0 = time.perf_counter()
        clean_source = _validate_source(payload.source, max_source_bytes)
        safe_name = _sanitize_filename(payload.filename)

        findings = ASTSecurityScanner().scan_source(clean_source, rel_path=safe_name)
        serialized_findings: List[Dict[str, Any]] = []
        for f in findings:
            serialized_findings.append(
                {
                    "rule_id": f.rule_id,
                    "cwe_id": f.cwe_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "file_path": f.file_path,
                    "line": f.line,
                    "col": f.col,
                    "end_line": f.end_line,
                    "sink": f.sink,
                    "code_snippet": f.code_snippet,
                    "description": f.description,
                    "remediation": f.remediation,
                    "fingerprint": f.fingerprint,
                    "is_tainted": f.is_tainted,
                    "taint_trace": [asdict(step) for step in f.taint_trace],
                }
            )

        return {
            "filename": safe_name,
            "total_findings": len(serialized_findings),
            "taint_proven": sum(1 for f in findings if f.is_tainted),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "findings": serialized_findings,
        }

    @app.post("/pov")
    def run_pov(payload: PoVRequest) -> Dict[str, Any]:
        clean_source = _validate_source(payload.source, max_source_bytes)
        safe_name = _sanitize_filename(payload.filename)
        mode = payload.sandbox or default_sandbox_mode
        sandbox = create_sandbox(mode=mode, timeout_sec=payload.timeout_sec, image=sandbox_image)

        with tempfile.TemporaryDirectory(prefix="aegis_api_pov_") as tmp_dir:
            target_path = Path(tmp_dir) / safe_name
            target_path.write_text(clean_source, encoding="utf-8")

            findings = ASTSecurityScanner().scan_file(target_path)
            results = RedAgent(timeout_sec=payload.timeout_sec, sandbox=sandbox).verify_findings(
                target_path, findings
            )

        confirmed = sum(1 for r in results if r.status == PoVStatus.CONFIRMED)
        return {
            "filename": safe_name,
            "sandbox": sandbox.backend_name,
            "total_findings": len(findings),
            "confirmed_exploits": confirmed,
            "results": [
                {
                    **{k: v for k, v in asdict(r).items() if k != "harness_code"},
                    "status": r.status.value,
                }
                for r in results
            ],
        }

    @app.post("/loop")
    def run_loop(payload: LoopRequest) -> Dict[str, Any]:
        clean_source = _validate_source(payload.source, max_source_bytes)
        safe_name = _sanitize_filename(payload.filename)
        mode = payload.sandbox or default_sandbox_mode
        sandbox = create_sandbox(mode=mode, timeout_sec=payload.timeout_sec, image=sandbox_image)
        backend = _resolve_backend(payload.backend)

        with tempfile.TemporaryDirectory(prefix="aegis_api_loop_") as tmp_dir:
            target_path = Path(tmp_dir) / safe_name
            target_path.write_text(clean_source, encoding="utf-8")

            report = AdversarialRepairLoop(
                backend=backend,
                max_rounds=payload.max_rounds,
                timeout_sec=payload.timeout_sec,
                sandbox=sandbox,
            ).run_file(target_path)

        return {
            "filename": safe_name,
            "backend": payload.backend,
            "sandbox": sandbox.backend_name,
            "max_rounds": report.max_rounds,
            "total_findings": report.total_findings,
            "converged_count": report.converged_count,
            "failed_count": report.failed_count,
            "unsupported_count": report.unsupported_count,
            "total_rounds_executed": report.total_rounds_executed,
            "total_bypasses_caught": report.total_bypasses_caught,
            "asi01_alerts_neutralized": report.asi01_alerts_neutralized,
            "combined_unified_diff": report.combined_unified_diff,
            "final_source": report.final_source,
            "elapsed_ms": round(report.elapsed_ms, 3),
            "results": [
                {
                    **{
                        k: v
                        for k, v in asdict(item).items()
                        if k not in {"patched_source", "round_history"}
                    },
                    "final_status": item.final_status.value,
                    "round_history": [
                        {
                            **asdict(rt),
                            "status": rt.status.value,
                            "pov_after": rt.pov_after.value,
                        }
                        for rt in item.round_history
                    ],
                }
                for item in report.results
            ],
        }

    @app.post("/jobs/loop", status_code=202)
    def submit_loop_job(payload: LoopRequest):
        clean_source = _validate_source(payload.source, max_source_bytes)
        safe_name = _sanitize_filename(payload.filename)
        mode = payload.sandbox or default_sandbox_mode

        spec = LoopJobSpec(
            source=clean_source,
            filename=safe_name,
            backend=payload.backend,
            max_rounds=payload.max_rounds,
            timeout_sec=payload.timeout_sec,
            sandbox_mode=mode,
            sandbox_image=sandbox_image,
        )
        try:
            snap = job_manager.submit_loop_job(spec)
        except QueueFullError as exc:
            return JSONResponse(
                status_code=503,
                content={"detail": str(exc)},
                headers={"Retry-After": "2"},
            )

        return {
            "job_id": snap.job_id,
            "status": snap.status.value,
            "status_url": f"/jobs/{snap.job_id}",
            "queue_stats": job_manager.stats(),
        }

    @app.get("/jobs")
    def list_jobs(limit: int = 50) -> Dict[str, Any]:
        clamped = max(1, min(limit, 200))
        return job_manager.list_jobs(limit=clamped)

    @app.get("/jobs/{job_id}")
    def get_job_status(job_id: str) -> Dict[str, Any]:
        snap = job_manager.get_job(job_id)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"Job '{job_id}' not found.")
        return {
            **asdict(snap),
            "status": snap.status.value,
        }

    return app


app = create_app()