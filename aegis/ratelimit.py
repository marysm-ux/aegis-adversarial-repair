import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, Optional, Tuple

from aegis.stage2_benchmark import StreamingMedian


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_after_sec: float


class SlidingWindowRateLimiter:
    """
    Thread-safe per-client sliding-window log rate limiter.
    Prevents fixed-window boundary bursts and exposes exact retry timing.
    """

    def __init__(
        self,
        max_requests: int = 30,
        window_sec: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be positive")
        if window_sec <= 0:
            raise ValueError("window_sec must be positive")
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}

    def allow(self, client_id: str, now: Optional[float] = None) -> RateLimitDecision:
        ts = self._clock() if now is None else now
        cutoff = ts - self.window_sec

        with self._lock:
            bucket = self._buckets.get(client_id)
            if bucket is None:
                bucket = deque()
                self._buckets[client_id] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                reset_after = max(0.0, (bucket[0] + self.window_sec) - ts)
                return RateLimitDecision(
                    allowed=False,
                    limit=self.max_requests,
                    remaining=0,
                    reset_after_sec=reset_after,
                )

            bucket.append(ts)
            remaining = self.max_requests - len(bucket)
            reset_after = max(0.0, (bucket[0] + self.window_sec) - ts)
            return RateLimitDecision(
                allowed=True,
                limit=self.max_requests,
                remaining=remaining,
                reset_after_sec=reset_after,
            )

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


@dataclass(frozen=True)
class MetricsSnapshot:
    total_requests: int
    rate_limited_requests: int
    error_requests: int
    median_latency_ms: float
    rolling_peak_latency_ms: float
    rolling_window_size: int
    endpoint_counts: Dict[str, int]


class RollingMetricsTracker:
    """
    Thread-safe telemetry aggregator combining:
    - Dual-heap StreamingMedian (O(log n) update, O(1) query) for global median latency
    - Monotonic decreasing deque (O(1) amortized) for rolling peak latency over the last N requests
    """

    def __init__(self, window_size: int = 50) -> None:
        if window_size <= 0:
            raise ValueError("window_size must be positive")
        self.window_size = window_size
        self._lock = threading.Lock()
        self._total = 0
        self._rate_limited = 0
        self._errors = 0
        self._endpoints: Counter[str] = Counter()
        self._median = StreamingMedian()
        self._peak_dq: Deque[Tuple[int, float]] = deque()
        self._sample_idx = 0

    def record(
        self,
        endpoint: str,
        latency_ms: float,
        rate_limited: bool = False,
        is_error: bool = False,
    ) -> None:
        with self._lock:
            self._total += 1
            self._endpoints[endpoint] += 1
            if rate_limited:
                self._rate_limited += 1
            if is_error:
                self._errors += 1

            self._median.add(latency_ms)

            idx = self._sample_idx
            self._sample_idx += 1
            expire_before = idx - self.window_size + 1
            while self._peak_dq and self._peak_dq[0][0] < expire_before:
                self._peak_dq.popleft()
            while self._peak_dq and self._peak_dq[-1][1] <= latency_ms:
                self._peak_dq.pop()
            self._peak_dq.append((idx, latency_ms))

    def snapshot(self) -> MetricsSnapshot:
        with self._lock:
            peak = self._peak_dq[0][1] if self._peak_dq else 0.0
            return MetricsSnapshot(
                total_requests=self._total,
                rate_limited_requests=self._rate_limited,
                error_requests=self._errors,
                median_latency_ms=round(self._median.median(), 3),
                rolling_peak_latency_ms=round(peak, 3),
                rolling_window_size=self.window_size,
                endpoint_counts=dict(sorted(self._endpoints.items())),
            )