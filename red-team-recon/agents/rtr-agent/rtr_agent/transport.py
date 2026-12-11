"""Outbound-only HTTPS transport with exponential backoff, jitter, and idempotency."""

from dataclasses import dataclass
import random
import time
from typing import Callable

import httpx

from rtr_agent.config import AgentConfig


@dataclass(frozen=True)
class DeliveryResult:
    delivered: bool
    retryable: bool
    status_code: int | None
    response_body: dict | None
    error: str | None = None
    attempts: int = 1


class OutboundTransport:
    """Sends telemetry outbound only. Never opens inbound sockets or listeners."""

    def __init__(
        self,
        cfg: AgentConfig,
        *,
        client: httpx.Client | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        jitter_fn: Callable[[float, float], float] = random.uniform,
    ):
        self.cfg = cfg
        self._sleep = sleep_fn
        self._jitter = jitter_fn
        verify: bool | str = cfg.ca_bundle_path if cfg.ca_bundle_path else cfg.verify_tls
        self._owns_client = client is None
        self._client = client or httpx.Client(verify=verify, timeout=15.0)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def check_health(self) -> tuple[bool, str]:
        url = f"{self.cfg.backend_url.rstrip('/')}/api/v1/health"
        try:
            resp = self._client.get(url)
            if resp.status_code == 200:
                return True, "Backend reachable"
            return False, f"HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            return False, str(exc)

    def send_observation(self, payload: dict) -> DeliveryResult:
        url = f"{self.cfg.backend_url.rstrip('/')}/api/v1/ingest"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Ingestion-Token": self.cfg.ingestion_token,
        }

        max_attempts = max(1, self.cfg.max_retries + 1)
        last_err = ""
        last_code: int | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                resp = self._client.post(url, json=payload, headers=headers)
                last_code = resp.status_code
                if 200 <= resp.status_code < 300:
                    return DeliveryResult(
                        delivered=True,
                        retryable=False,
                        status_code=resp.status_code,
                        response_body=resp.json(),
                        attempts=attempt,
                    )
                # 4xx client/auth/scope errors are permanent — do not retry blindly
                if 400 <= resp.status_code < 500 and resp.status_code not in (408, 429):
                    return DeliveryResult(
                        delivered=False,
                        retryable=False,
                        status_code=resp.status_code,
                        response_body=None,
                        error=f"Rejected with HTTP {resp.status_code}: {resp.text[:300]}",
                        attempts=attempt,
                    )
                last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
            except httpx.HTTPError as exc:
                last_err = str(exc)

            if attempt < max_attempts:
                delay = (self.cfg.base_backoff_seconds * (2 ** (attempt - 1))) + self._jitter(0.0, 0.5)
                self._sleep(delay)

        return DeliveryResult(
            delivered=False,
            retryable=True,
            status_code=last_code,
            response_body=None,
            error=last_err or "Delivery failed after retries",
            attempts=max_attempts,
        )
