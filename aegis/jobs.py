import tempfile
import threading
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Generic, List, Optional, TypeVar

from aegis.blue_agent import ASTPatchBackend, PatchBackend
from aegis.llm_backend import AdversarialDemoBackend, FallbackPatchBackend, LLMPatchBackend
from aegis.loop import AdversarialRepairLoop
from aegis.sandbox import create_sandbox

T = TypeVar("T")


class QueueFullError(Exception):
    """Raised when the bounded async repair job queue reaches capacity."""


class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class LoopJobSpec:
    source: str
    filename: str
    backend: str
    max_rounds: int
    timeout_sec: float
    sandbox_mode: str
    sandbox_image: str


@dataclass(frozen=True)
class JobSnapshot:
    job_id: str
    filename: str
    backend: str
    sandbox_mode: str
    max_rounds: int
    status: JobStatus
    created_at_epoch: float
    started_at_epoch: Optional[float]
    completed_at_epoch: Optional[float]
    elapsed_ms: Optional[float]
    result: Optional[Dict[str, Any]]
    error: Optional[str]


class BoundedJobQueue(Generic[T]):
    """
    Thread-safe bounded FIFO queue backed by a condition variable.
    - enqueue() fails fast with QueueFullError when saturated (backpressure for APIs)
    - dequeue() blocks workers efficiently until work arrives or close() is called
    """

    def __init__(self, max_size: int = 16) -> None:
        if max_size <= 0:
            raise ValueError("max_size must be positive")
        self.max_size = max_size
        self._buf: Deque[T] = deque()
        self._closed = False
        self._cond = threading.Condition(threading.Lock())

    def enqueue(self, item: T) -> int:
        with self._cond:
            if self._closed:
                raise RuntimeError("Job queue has been shut down.")
            if len(self._buf) >= self.max_size:
                raise QueueFullError(f"Repair job queue is full (capacity={self.max_size}).")
            self._buf.append(item)
            depth = len(self._buf)
            self._cond.notify()
            return depth

    def dequeue(self) -> Optional[T]:
        with self._cond:
            while not self._buf and not self._closed:
                self._cond.wait()
            if not self._buf and self._closed:
                return None
            return self._buf.popleft()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def qsize(self) -> int:
        with self._cond:
            return len(self._buf)


class _MutableJob:
    def __init__(self, job_id: str, spec: LoopJobSpec, created_at: float) -> None:
        self.job_id = job_id
        self.spec = spec
        self.status = JobStatus.QUEUED
        self.created_at_epoch = created_at
        self.started_at_epoch: Optional[float] = None
        self.completed_at_epoch: Optional[float] = None
        self.elapsed_ms: Optional[float] = None
        self.result: Optional[Dict[str, Any]] = None
        self.error: Optional[str] = None
        self.done_event = threading.Event()

    def snapshot(self) -> JobSnapshot:
        return JobSnapshot(
            job_id=self.job_id,
            filename=self.spec.filename,
            backend=self.spec.backend,
            sandbox_mode=self.spec.sandbox_mode,
            max_rounds=self.spec.max_rounds,
            status=self.status,
            created_at_epoch=self.created_at_epoch,
            started_at_epoch=self.started_at_epoch,
            completed_at_epoch=self.completed_at_epoch,
            elapsed_ms=self.elapsed_ms,
            result=self.result,
            error=self.error,
        )


def _build_loop_backend(name: str) -> PatchBackend:
    if name == "ast":
        return ASTPatchBackend()
    if name == "demo-adversarial":
        return AdversarialDemoBackend()
    if name == "llm":
        return LLMPatchBackend()
    if name == "llm-fallback":
        return FallbackPatchBackend(primary=LLMPatchBackend(), fallback=ASTPatchBackend())
    raise ValueError(f"Unsupported backend: {name}")


def execute_loop_spec(spec: LoopJobSpec) -> Dict[str, Any]:
    """Executes an AdversarialRepairLoop job in an isolated temporary directory."""
    sandbox = create_sandbox(
        mode=spec.sandbox_mode,
        timeout_sec=spec.timeout_sec,
        image=spec.sandbox_image,
    )
    backend = _build_loop_backend(spec.backend)

    with tempfile.TemporaryDirectory(prefix="aegis_job_loop_") as tmp_dir:
        target_path = Path(tmp_dir) / spec.filename
        target_path.write_text(spec.source, encoding="utf-8")

        report = AdversarialRepairLoop(
            backend=backend,
            max_rounds=spec.max_rounds,
            timeout_sec=spec.timeout_sec,
            sandbox=sandbox,
        ).run_file(target_path)

    return {
        "filename": spec.filename,
        "backend": spec.backend,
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


class AsyncJobManager:
    """
    Bounded daemon worker pool for asynchronous Red-Blue repair jobs.
    Enforces queue capacity backpressure and bounded in-memory history retention.
    """

    def __init__(
        self,
        num_workers: int = 2,
        max_queue_size: int = 16,
        max_retained_jobs: int = 200,
        executor_fn: Callable[[LoopJobSpec], Dict[str, Any]] = execute_loop_spec,
    ) -> None:
        if num_workers <= 0:
            raise ValueError("num_workers must be positive")
        if max_retained_jobs <= 0:
            raise ValueError("max_retained_jobs must be positive")

        self.num_workers = num_workers
        self.max_queue_size = max_queue_size
        self.max_retained_jobs = max_retained_jobs
        self._executor_fn = executor_fn

        self._queue: BoundedJobQueue[str] = BoundedJobQueue(max_size=max_queue_size)
        self._lock = threading.Lock()
        self._jobs: "OrderedDict[str, _MutableJob]" = OrderedDict()
        self._workers: List[threading.Thread] = []

        for idx in range(num_workers):
            worker = threading.Thread(
                target=self._worker_loop,
                name=f"aegis-job-worker-{idx}",
                daemon=True,
            )
            worker.start()
            self._workers.append(worker)

    def submit_loop_job(self, spec: LoopJobSpec) -> JobSnapshot:
        job_id = uuid.uuid4().hex[:12]
        job = _MutableJob(job_id=job_id, spec=spec, created_at=time.time())

        with self._lock:
            self._jobs[job_id] = job
            try:
                self._queue.enqueue(job_id)
            except Exception:
                self._jobs.pop(job_id, None)
                raise
            self._evict_finished_locked()
            return job.snapshot()

    def get_job(self, job_id: str) -> Optional[JobSnapshot]:
        with self._lock:
            job = self._jobs.get(job_id)
            return job.snapshot() if job is not None else None

    def wait_for_job(self, job_id: str, timeout_sec: float = 15.0) -> Optional[JobSnapshot]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            return None
        job.done_event.wait(timeout=timeout_sec)
        return self.get_job(job_id)

    def list_jobs(self, limit: int = 50) -> Dict[str, Any]:
        with self._lock:
            status_counts = Counter(j.status.value for j in self._jobs.values())
            recent = list(self._jobs.values())[-limit:]
            recent.reverse()
            items = [
                {
                    "job_id": j.job_id,
                    "filename": j.spec.filename,
                    "backend": j.spec.backend,
                    "sandbox_mode": j.spec.sandbox_mode,
                    "status": j.status.value,
                    "elapsed_ms": j.elapsed_ms,
                    "created_at_epoch": j.created_at_epoch,
                }
                for j in recent
            ]
            total = len(self._jobs)

        return {
            "workers": self.num_workers,
            "queue_depth": self._queue.qsize(),
            "max_queue_size": self.max_queue_size,
            "total_retained_jobs": total,
            "counts_by_status": dict(sorted(status_counts.items())),
            "jobs": items,
        }

    def stats(self) -> Dict[str, int]:
        with self._lock:
            running = sum(1 for j in self._jobs.values() if j.status == JobStatus.RUNNING)
            total = len(self._jobs)
        return {
            "workers": self.num_workers,
            "queue_depth": self._queue.qsize(),
            "running_jobs": running,
            "max_queue_size": self.max_queue_size,
            "retained_jobs": total,
        }

    def shutdown(self, wait: bool = False, join_timeout_sec: float = 2.0) -> None:
        self._queue.close()
        if wait:
            for worker in self._workers:
                worker.join(timeout=join_timeout_sec)

    def _evict_finished_locked(self) -> None:
        if len(self._jobs) <= self.max_retained_jobs:
            return
        to_remove: List[str] = []
        excess = len(self._jobs) - self.max_retained_jobs
        for jid, job in self._jobs.items():
            if len(to_remove) >= excess:
                break
            if job.status in (JobStatus.COMPLETED, JobStatus.FAILED):
                to_remove.append(jid)
        for jid in to_remove:
            self._jobs.pop(jid, None)

    def _worker_loop(self) -> None:
        while True:
            job_id = self._queue.dequeue()
            if job_id is None:
                return

            with self._lock:
                job = self._jobs.get(job_id)
                if job is None:
                    continue
                job.status = JobStatus.RUNNING
                job.started_at_epoch = time.time()
                spec = job.spec

            t0 = time.perf_counter()
            try:
                output = self._executor_fn(spec)
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                with self._lock:
                    job.result = output
                    job.status = JobStatus.COMPLETED
                    job.completed_at_epoch = time.time()
                    job.elapsed_ms = elapsed_ms
            except Exception as exc:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                with self._lock:
                    job.error = f"{type(exc).__name__}: {exc}"
                    job.status = JobStatus.FAILED
                    job.completed_at_epoch = time.time()
                    job.elapsed_ms = elapsed_ms
            finally:
                job.done_event.set()