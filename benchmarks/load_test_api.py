import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from fastapi.testclient import TestClient

from aegis.api import create_app


@dataclass(frozen=True)
class LoadSuiteReport:
    scan_requests: int
    scan_concurrency: int
    scan_ok: int
    scan_errors: int
    scan_throughput_rps: float
    scan_p50_ms: float
    scan_p95_ms: float
    async_jobs_submitted: int
    async_jobs_completed: int
    async_jobs_converged: int
    async_jobs_elapsed_ms: float
    rate_limit_quota: int
    rate_limit_sent: int
    rate_limit_allowed_200: int
    rate_limit_blocked_429: int
    passed: bool


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def run_load_suite(
    scan_requests: int = 40,
    scan_concurrency: int = 8,
    async_jobs: int = 4,
    rate_limit_quota: int = 5,
    rate_limit_burst: int = 12,
) -> LoadSuiteReport:
    # Workload 1: Concurrent /scan throughput & latency under multi-threaded load
    scan_app = create_app(rate_limit_requests=max(scan_requests * 2, 100), rate_limit_window_sec=60.0)
    sqli_snippet = (
        "def find_user(conn, username: str):\n"
        "    return conn.cursor().execute(f\"SELECT id FROM users WHERE name = '{username}'\").fetchall()\n"
    )

    def _run_scan(i: int) -> Tuple[int, float]:
        client = TestClient(scan_app)
        t0 = time.perf_counter()
        resp = client.post("/scan", json={"source": sqli_snippet, "filename": f"svc_{i}.py"})
        ms = (time.perf_counter() - t0) * 1000.0
        return resp.status_code, ms

    t_scan_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=scan_concurrency) as pool:
        scan_results = list(pool.map(_run_scan, range(scan_requests)))
    scan_wall_sec = max(time.perf_counter() - t_scan_start, 1e-6)

    scan_ok = sum(1 for code, _ in scan_results if code == 200)
    scan_errors = scan_requests - scan_ok
    scan_latencies = [ms for _, ms in scan_results]

    # Workload 2: Concurrent /jobs/loop submission & async worker convergence
    job_app = create_app(
        rate_limit_requests=100,
        rate_limit_window_sec=60.0,
        job_workers=2,
        max_queued_jobs=max(async_jobs * 2, 8),
    )
    eval_snippet = "def calc(expr: str):\n    return eval(expr)\n"

    def _submit_and_poll(i: int) -> Tuple[str, int]:
        client = TestClient(job_app)
        sub = client.post(
            "/jobs/loop",
            json={
                "source": eval_snippet,
                "filename": f"calc_{i}.py",
                "backend": "ast",
                "max_rounds": 2,
            },
        )
        if sub.status_code != 202:
            return f"HTTP_{sub.status_code}", 0

        job_id = sub.json()["job_id"]
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            poll = client.get(f"/jobs/{job_id}")
            body = poll.json()
            if body["status"] in ("COMPLETED", "FAILED"):
                conv = (body.get("result") or {}).get("converged_count", 0)
                return body["status"], int(conv)
            time.sleep(0.05)
        return "TIMEOUT", 0

    t_job_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=min(async_jobs, 4)) as pool:
        job_outcomes = list(pool.map(_submit_and_poll, range(async_jobs)))
    jobs_ms = round((time.perf_counter() - t_job_start) * 1000.0, 3)
    job_app.state.job_manager.shutdown(wait=False)

    jobs_completed = sum(1 for st, _ in job_outcomes if st == "COMPLETED")
    jobs_converged = sum(1 for st, conv in job_outcomes if st == "COMPLETED" and conv == 1)

    # Workload 3: Concurrent burst against strict sliding-window rate limiter
    rl_app = create_app(rate_limit_requests=rate_limit_quota, rate_limit_window_sec=60.0)

    def _burst_hit(_i: int) -> int:
        client = TestClient(rl_app)
        resp = client.post(
            "/scan",
            json={"source": "x = 1\n", "filename": "ok.py"},
            headers={"X-Forwarded-For": "203.0.113.42"},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=min(rate_limit_burst, 8)) as pool:
        rl_codes = list(pool.map(_burst_hit, range(rate_limit_burst)))

    allowed_200 = sum(1 for c in rl_codes if c == 200)
    blocked_429 = sum(1 for c in rl_codes if c == 429)

    passed = (
        scan_ok == scan_requests
        and scan_errors == 0
        and jobs_completed == async_jobs
        and jobs_converged == async_jobs
        and allowed_200 == rate_limit_quota
        and blocked_429 == (rate_limit_burst - rate_limit_quota)
    )

    return LoadSuiteReport(
        scan_requests=scan_requests,
        scan_concurrency=scan_concurrency,
        scan_ok=scan_ok,
        scan_errors=scan_errors,
        scan_throughput_rps=round(scan_requests / scan_wall_sec, 2),
        scan_p50_ms=_percentile(scan_latencies, 50.0),
        scan_p95_ms=_percentile(scan_latencies, 95.0),
        async_jobs_submitted=async_jobs,
        async_jobs_completed=jobs_completed,
        async_jobs_converged=jobs_converged,
        async_jobs_elapsed_ms=jobs_ms,
        rate_limit_quota=rate_limit_quota,
        rate_limit_sent=rate_limit_burst,
        rate_limit_allowed_200=allowed_200,
        rate_limit_blocked_429=blocked_429,
        passed=passed,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Concurrent load and backpressure test for Aegis FastAPI.")
    parser.add_argument("--scan-requests", type=int, default=40)
    parser.add_argument("--scan-concurrency", type=int, default=8)
    parser.add_argument("--async-jobs", type=int, default=4)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = run_load_suite(
        scan_requests=args.scan_requests,
        scan_concurrency=args.scan_concurrency,
        async_jobs=args.async_jobs,
    )
    status = "PASS" if report.passed else "FAIL"
    print(
        f"Aegis API Load Test [{status}] | /scan: {report.scan_ok}/{report.scan_requests} OK "
        f"({report.scan_throughput_rps} req/s, p50={report.scan_p50_ms} ms, p95={report.scan_p95_ms} ms)"
    )
    print(
        f"  Async /jobs/loop: {report.async_jobs_converged}/{report.async_jobs_submitted} converged "
        f"({report.async_jobs_elapsed_ms} ms) | Rate Limit Burst: {report.rate_limit_allowed_200}x200 / "
        f"{report.rate_limit_blocked_429}x429"
    )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")
        print(f"Load test report written to: {args.json_out}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())