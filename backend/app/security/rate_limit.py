from __future__ import annotations

import asyncio
import hashlib
import math
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import AsyncIterator, Callable, Deque, Dict, Optional

from fastapi import HTTPException, Request, status

from app.config import settings


def hash_bucket_identifier(value: str) -> str:
    """One-way hash for rate-limit bucket keys so raw tokens/PII are never stored in memory."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def extract_client_ip(request: Request, trusted_proxy_hops: Optional[int] = None) -> str:
    """
    Resolve client IP safely without blindly trusting arbitrary X-Forwarded-For values.

    - When trusted_proxy_hops == 0 (default): ignore X-Forwarded-For and use request.client.host.
    - When trusted_proxy_hops >= 1: take the Nth-from-right entry appended by trusted proxies
      (e.g. Render's load balancer appends the real client IP on the right). If the header
      is absent or shorter than trusted_proxy_hops, fall back to request.client.host.
    """
    direct_host = request.client.host if request.client and request.client.host else "unknown"
    hops = settings.trusted_proxy_hops if trusted_proxy_hops is None else max(0, int(trusted_proxy_hops))
    if hops == 0:
        return direct_host

    forwarded = request.headers.get("x-forwarded-for", "")
    parts = [part.strip() for part in forwarded.split(",") if part.strip()]
    if len(parts) < hops:
        return direct_host
    candidate = parts[-hops]
    # Defensive sanity bound so malformed headers cannot bloat bucket keys
    return candidate[:64] if candidate else direct_host


class SlidingWindowRateLimiter:
    """
    Async-safe, dependency-light in-memory sliding-window rate limiter.
    Never logs raw tokens, credentials, or PII.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._buckets: Dict[str, Deque[float]] = {}
        self._lock = asyncio.Lock()

    async def check_and_record(
        self,
        bucket_key: str,
        *,
        max_requests: int,
        window_seconds: float = 60.0,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0.")

        async with self._lock:
            now = self._clock()
            cutoff = now - window_seconds
            dq = self._buckets.get(bucket_key)
            if dq is None:
                dq = deque()
                self._buckets[bucket_key] = dq

            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= max_requests:
                retry_after = max(1, int(math.ceil(window_seconds - (now - dq[0]))))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please retry later.",
                    headers={"Retry-After": str(retry_after)},
                )

            dq.append(now)

    async def check_ip_and_subject(
        self,
        *,
        scope: str,
        client_ip: str,
        subject: str,
        max_requests: int,
        window_seconds: float = 60.0,
    ) -> None:
        ip_key = f"{scope}:ip:{hash_bucket_identifier(client_ip)}"
        sub_key = f"{scope}:sub:{hash_bucket_identifier(subject)}"
        await self.check_and_record(ip_key, max_requests=max_requests, window_seconds=window_seconds)
        await self.check_and_record(sub_key, max_requests=max_requests, window_seconds=window_seconds)

    async def reset(self) -> None:
        async with self._lock:
            self._buckets.clear()


class BenchmarkConcurrencyGate:
    """
    Non-blocking async concurrency gate for expensive benchmark operations.
    Rejects competing requests immediately with HTTP 429 and always releases
    acquired capacity in a finally block.
    """

    def __init__(
        self,
        max_concurrent: Optional[int] = None,
        retry_after_seconds: int = 10,
    ) -> None:
        self._fixed_max = max_concurrent
        self._retry_after_seconds = max(1, int(retry_after_seconds))
        self._in_flight = 0
        self._lock = asyncio.Lock()

    @property
    def in_flight(self) -> int:
        return self._in_flight

    def _limit(self) -> int:
        if self._fixed_max is not None:
            return max(1, int(self._fixed_max))
        return max(1, int(settings.demo_max_concurrent_benchmarks))

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[None]:
        async with self._lock:
            if self._in_flight >= self._limit():
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Another benchmark is currently running. Please retry shortly.",
                    headers={"Retry-After": str(self._retry_after_seconds)},
                )
            self._in_flight += 1
        try:
            yield
        finally:
            async with self._lock:
                self._in_flight = max(0, self._in_flight - 1)


rate_limiter = SlidingWindowRateLimiter()
demo_benchmark_gate = BenchmarkConcurrencyGate()
