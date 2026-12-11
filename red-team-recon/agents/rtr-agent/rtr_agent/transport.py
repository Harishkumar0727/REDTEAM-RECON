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
        is_v3 = payload.get("schema_version") == "rtr.observation.v3"
        path = "/api/v1/agents/ingest" if is_v3 else "/api/v1/ingest"
        url = f"{self.cfg.backend_url.rstrip('/')}{path}"
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if not is_v3 and self.cfg.ingestion_token:
            headers["X-Ingestion-Token"] = self.cfg.ingestion_token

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

    def enroll(
        self,
        *,
        enrollment_token: str,
        asset_uid: str,
        hostname: str,
        os_family: str,
        os_name: str,
        agent_version: str,
        public_key_pem: str,
    ) -> dict:
        url = f"{self.cfg.backend_url.rstrip('/')}/api/v1/agents/enroll"
        resp = self._client.post(
            url,
            json={
                "enrollmentToken": enrollment_token,
                "assetUid": asset_uid,
                "hostname": hostname,
                "osFamily": os_family,
                "osName": os_name,
                "agentVersion": agent_version,
                "publicKeyPem": public_key_pem,
            },
        )
        resp.raise_for_status()
        return resp.json()["data"]

    def send_heartbeat(
        self,
        *,
        agent_id: str,
        key_id: str,
        private_key_pem: str,
        agent_version: str,
        os_name: str,
        policy_version: int,
        collector_statuses: dict,
        queue_depth: int,
    ) -> dict:
        from rtr_agent.crypto import generate_nonce, sign_payload_dict, utc_now_iso

        unsigned = {
            "agent_id": agent_id,
            "agent_version": agent_version,
            "os_name": os_name,
            "policy_version": policy_version,
            "collector_statuses": collector_statuses,
            "queue_depth": queue_depth,
            "sent_at": utc_now_iso(),
            "nonce": generate_nonce(),
        }
        sig = sign_payload_dict(private_key_pem, unsigned)
        body = {**unsigned, "integrity": {"key_id": key_id, "signature": sig}}
        url = f"{self.cfg.backend_url.rstrip('/')}/api/v1/agents/{agent_id}/heartbeat"
        resp = self._client.post(url, json=body)
        resp.raise_for_status()
        return resp.json()["data"]
