"""An httpx.AsyncClient wrapper with sliding-window rate limiting."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from typing import Any

import httpx


class RateLimitedClient:
    """
    Wrapper de httpx.AsyncClient com rate limiting por janela deslizante.
    Cada instância representa os limites de uma fonte específica.

    Exemplo:
      VirusTotal free: 4 req/min → requests=4, window_seconds=60
      AbuseIPDB free:  1000 req/dia → requests=1000, window_seconds=86400
    """

    def __init__(
        self,
        requests: int,
        window_seconds: int,
        base_url: str = "",
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        timeout: int = 15,
    ) -> None:
        self._requests = requests
        self._window = window_seconds
        self._timestamps: deque[float] = deque()
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers=headers or {},
            params=params or {},
            timeout=timeout,
        )

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        await self._wait_for_slot()
        return await self._client.get(url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        await self._wait_for_slot()
        return await self._client.post(url, **kwargs)

    async def _wait_for_slot(self) -> None:
        async with self._lock:
            now = time.monotonic()
            # remove timestamps fora da janela
            while self._timestamps and self._timestamps[0] < now - self._window:
                self._timestamps.popleft()

            if len(self._timestamps) >= self._requests:
                sleep_time = self._window - (now - self._timestamps[0])
                if sleep_time > 0:
                    await asyncio.sleep(sleep_time)

            self._timestamps.append(time.monotonic())

    async def aclose(self) -> None:
        await self._client.aclose()
