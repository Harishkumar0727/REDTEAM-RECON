import json
import socket
import urllib.error
import urllib.request


class SimulatorApiError(Exception):
    def __init__(self, message: str, status_code: int | None = None, kind: str = "ERROR"):
        super().__init__(message)
        self.status_code = status_code
        self.kind = kind


def _request_json(
    url: str,
    method: str = "GET",
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict]:
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if body_bytes is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as err:
        raw_err = err.read().decode("utf-8", errors="replace")
        detail = raw_err
        try:
            detail = json.loads(raw_err).get("detail", raw_err)
        except Exception:
            pass
        kind = (
            "AUTH_ERROR"
            if err.code == 401
            else "SCOPE_OR_VALIDATION_ERROR"
            if err.code in (403, 404, 422)
            else "CONFLICT"
            if err.code == 409
            else "SERVER_ERROR"
        )
        raise SimulatorApiError(str(detail), status_code=err.code, kind=kind) from err
    except (TimeoutError, socket.timeout) as err:
        raise SimulatorApiError("Request timed out while waiting for backend.", kind="TIMEOUT") from err
    except urllib.error.URLError as err:
        if isinstance(err.reason, (TimeoutError, socket.timeout)):
            raise SimulatorApiError("Request timed out while waiting for backend.", kind="TIMEOUT") from err
        raise SimulatorApiError(f"Backend unavailable: {err.reason}", kind="UNAVAILABLE") from err


def check_backend_health(base_url: str) -> dict:
    _, body = _request_json(f"{base_url.rstrip('/')}/api/v1/health", method="GET", timeout=5.0)
    return body


def get_ingestion_status(base_url: str) -> dict:
    _, body = _request_json(f"{base_url.rstrip('/')}/api/v1/ingestion/status", method="GET", timeout=5.0)
    return body.get("data", {})


def allocate_simulator_identity(
    base_url: str,
    token: str,
    assessment_id: str | None = None,
    *,
    risk_profile: str | None = None,
    preferred_segment: str | None = None,
    preferred_department: str | None = None,
    hostname_prefix: str | None = None,
) -> dict:
    headers = {"X-Ingestion-Token": token}
    payload: dict = {}
    if assessment_id:
        payload["assessmentId"] = assessment_id
    if risk_profile:
        payload["riskProfile"] = risk_profile
    if preferred_segment:
        payload["preferredSegment"] = preferred_segment
    if preferred_department:
        payload["preferredDepartment"] = preferred_department
    if hostname_prefix:
        payload["hostnamePrefix"] = hostname_prefix
    _, body = _request_json(
        f"{base_url.rstrip('/')}/api/v1/simulator/allocate",
        method="POST",
        payload=payload,
        headers=headers,
        timeout=8.0,
    )
    return body.get("data", {})


def get_asset_details(base_url: str, asset_id: str, assessment_id: str | None = None) -> dict:
    qs = f"?assessmentId={assessment_id}" if assessment_id else ""
    _, body = _request_json(
        f"{base_url.rstrip('/')}/api/v1/assets/{asset_id}{qs}",
        method="GET",
        timeout=8.0,
    )
    return body.get("data", {})


def submit_observation(base_url: str, token: str, payload: dict) -> dict:
    headers = {"X-Ingestion-Token": token}
    try:
        _, body = _request_json(
            f"{base_url.rstrip('/')}/api/v1/ingest",
            method="POST",
            payload=payload,
            headers=headers,
            timeout=10.0,
        )
        return body
    except SimulatorApiError as exc:
        if exc.kind == "TIMEOUT":
            # Idempotent retry using the exact same submission_id
            _, body = _request_json(
                f"{base_url.rstrip('/')}/api/v1/ingest",
                method="POST",
                payload=payload,
                headers=headers,
                timeout=12.0,
            )
            return body
        raise
