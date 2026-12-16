import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis.api import create_app
from aegis.jobs import AsyncJobManager, BoundedJobQueue, JobStatus, LoopJobSpec, QueueFullError
from benchmarks.load_test_api import run_load_suite

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_bounded_job_queue_fifo_backpressure_and_close() -> None:
    q: BoundedJobQueue[str] = BoundedJobQueue(max_size=2)
    assert q.enqueue("j1") == 1
    assert q.enqueue("j2") == 2

    with pytest.raises(QueueFullError):
        q.enqueue("j3")

    assert q.dequeue() == "j1"
    assert q.dequeue() == "j2"

    q.close()
    assert q.dequeue() is None
    with pytest.raises(RuntimeError):
        q.enqueue("j4")


def test_job_manager_executes_loop_job_and_records_lifecycle() -> None:
    mgr = AsyncJobManager(num_workers=1, max_queue_size=4)
    try:
        spec = LoopJobSpec(
            source="def vuln_eval(expr: str):\n    return eval(expr)\n",
            filename="eval_mod.py",
            backend="ast",
            max_rounds=2,
            timeout_sec=5.0,
            sandbox_mode="subprocess",
            sandbox_image="aegis-sandbox:latest",
        )
        queued = mgr.submit_loop_job(spec)
        assert queued.status in (JobStatus.QUEUED, JobStatus.RUNNING, JobStatus.COMPLETED)

        done = mgr.wait_for_job(queued.job_id, timeout_sec=10.0)
        assert done is not None
        assert done.status == JobStatus.COMPLETED
        assert done.started_at_epoch is not None
        assert done.completed_at_epoch is not None
        assert done.elapsed_ms is not None and done.elapsed_ms >= 0.0
        assert done.result is not None
        assert done.result["converged_count"] == 1
        assert "ast.literal_eval" in done.result["final_source"]
    finally:
        mgr.shutdown(wait=True)


def test_job_manager_evicts_oldest_completed_jobs_beyond_retention_cap() -> None:
    mgr = AsyncJobManager(
        num_workers=1,
        max_queue_size=4,
        max_retained_jobs=2,
        executor_fn=lambda spec: {"filename": spec.filename, "converged_count": 1},
    )
    try:
        ids = []
        for idx in range(3):
            spec = LoopJobSpec(
                source="x = 1\n",
                filename=f"f{idx}.py",
                backend="ast",
                max_rounds=1,
                timeout_sec=2.0,
                sandbox_mode="subprocess",
                sandbox_image="aegis-sandbox:latest",
            )
            snap = mgr.submit_loop_job(spec)
            ids.append(snap.job_id)
            mgr.wait_for_job(snap.job_id, timeout_sec=5.0)

        listing = mgr.list_jobs()
        assert listing["total_retained_jobs"] == 2
        assert mgr.get_job(ids[0]) is None
        assert mgr.get_job(ids[1]) is not None
        assert mgr.get_job(ids[2]) is not None
    finally:
        mgr.shutdown(wait=True)


def test_job_manager_marks_failed_when_executor_raises() -> None:
    def _boom(_spec: LoopJobSpec):
        raise ValueError("Simulated worker failure")

    mgr = AsyncJobManager(num_workers=1, max_queue_size=2, executor_fn=_boom)
    try:
        spec = LoopJobSpec(
            source="x = 1\n",
            filename="boom.py",
            backend="ast",
            max_rounds=1,
            timeout_sec=2.0,
            sandbox_mode="subprocess",
            sandbox_image="aegis-sandbox:latest",
        )
        snap = mgr.submit_loop_job(spec)
        done = mgr.wait_for_job(snap.job_id, timeout_sec=5.0)
        assert done is not None
        assert done.status == JobStatus.FAILED
        assert done.error is not None and "Simulated worker failure" in done.error
    finally:
        mgr.shutdown(wait=True)


def test_api_async_loop_job_returns_202_and_polls_to_converged() -> None:
    app = create_app(job_workers=2, max_queued_jobs=8)
    vuln_code = (
        "import os\n\n"
        "def vuln_read_doc(base_dir: str, filename: str) -> str:\n"
        "    full_path = os.path.join(base_dir, filename)\n"
        '    with open(full_path, "r", encoding="utf-8") as fh:\n'
        "        return fh.read()\n"
    )

    with TestClient(app) as client:
        sub = client.post(
            "/jobs/loop",
            json={
                "source": vuln_code,
                "filename": "reader.py",
                "backend": "demo-adversarial",
                "max_rounds": 3,
            },
        )
        assert sub.status_code == 202
        sub_data = sub.json()
        job_id = sub_data["job_id"]
        assert sub_data["status_url"] == f"/jobs/{job_id}"

        deadline = time.monotonic() + 15.0
        final_body = None
        while time.monotonic() < deadline:
            poll = client.get(f"/jobs/{job_id}")
            assert poll.status_code == 200
            final_body = poll.json()
            if final_body["status"] in ("COMPLETED", "FAILED"):
                break
            time.sleep(0.05)

        assert final_body is not None
        assert final_body["status"] == "COMPLETED"
        assert final_body["result"]["converged_count"] == 1
        assert final_body["result"]["total_rounds_executed"] == 2
        assert "--- a/reader.py" in final_body["result"]["combined_unified_diff"]


def test_api_jobs_backpressure_returns_503_when_queue_saturated() -> None:
    started = threading.Event()
    release = threading.Event()

    def _gated_executor(spec: LoopJobSpec):
        started.set()
        release.wait(timeout=5.0)
        return {"filename": spec.filename, "converged_count": 1}

    app = create_app(
        job_workers=1,
        max_queued_jobs=1,
        job_executor_fn=_gated_executor,
    )

    with TestClient(app) as client:
        payload = {"source": "x = 1\n", "filename": "ok.py", "backend": "ast"}
        # Job 1 is picked up by the single worker and blocks on `release`
        r1 = client.post("/jobs/loop", json=payload)
        assert r1.status_code == 202
        assert started.wait(timeout=2.0)

        # Job 2 fills the single queue slot
        r2 = client.post("/jobs/loop", json=payload)
        assert r2.status_code == 202

        # Job 3 hits capacity -> fail-fast 503 backpressure
        r3 = client.post("/jobs/loop", json=payload)
        assert r3.status_code == 503
        assert r3.headers["Retry-After"] == "2"

        release.set()


def test_api_jobs_error_paths_and_listing_telemetry() -> None:
    app = create_app(max_source_bytes=100, job_workers=1, max_queued_jobs=4)
    with TestClient(app) as client:
        assert client.get("/jobs/missing123").status_code == 404
        assert client.post("/jobs/loop", json={"source": "def bad(:\n pass"}).status_code == 400
        assert client.post("/jobs/loop", json={"source": "x = 1\n" * 40}).status_code == 413

        listing = client.get("/jobs")
        assert listing.status_code == 200
        body = listing.json()
        assert body["workers"] == 1
        assert body["max_queue_size"] == 4

        health = client.get("/health").json()
        assert health["job_queue"]["workers"] == 1
        assert health["job_queue"]["max_queue_size"] == 4


def test_concurrent_load_harness_passes_all_workloads() -> None:
    report = run_load_suite(
        scan_requests=16,
        scan_concurrency=4,
        async_jobs=2,
        rate_limit_quota=3,
        rate_limit_burst=7,
    )
    assert report.passed is True
    assert report.scan_ok == 16
    assert report.scan_errors == 0
    assert report.async_jobs_converged == 2
    assert report.rate_limit_allowed_200 == 3
    assert report.rate_limit_blocked_429 == 4


def test_dockerfile_and_compose_enforce_non_root_hardening() -> None:
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")

    assert "USER 10001:10001" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "uvicorn" in dockerfile
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "ALL" in compose
    assert ".git" in dockerignore