import json
import re
import httpx

from app.ai.prompts import SYSTEM_INSTRUCTIONS
from app.ai.provider import AiProviderInterface
from app.ai.schemas import AiStructuredResponse
from app.core.config import settings

_SECRET_RE = re.compile(r"(Bearer\s+\S+|sk-[A-Za-z0-9\-_]{8,}|api[_-]?key=\S+)", re.IGNORECASE)


def _redact_secrets(msg: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", msg)


def _extract_json_object(raw_text: str) -> dict:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            return json.loads(cleaned[start : end + 1])
        raise


class AiProviderError(RuntimeError):
    """Raised when the configured external/local AI provider fails or returns invalid output."""


class ConfiguredOpenAiCompatibleProvider(AiProviderInterface):
    """OpenAI-compatible /chat/completions HTTP client with compatibility fallback and secret redaction."""

    def is_configured(self) -> bool:
        return bool(
            settings.ai_enabled
            and settings.ai_base_url.strip()
            and settings.ai_model.strip()
            and (settings.ai_api_key.strip() or settings.ai_provider.strip().lower() == "ollama")
        )

    def generate(
        self,
        *,
        intent: str,
        question: str,
        prompt_context: str,
        raw_context: dict,
        assessment_id: str,
        snapshot_id: str | None,
    ) -> AiStructuredResponse:
        del raw_context
        if not self.is_configured():
            raise AiProviderError("AI provider is not enabled or missing base URL / model configuration.")

        endpoint = settings.ai_base_url.rstrip("/")
        if not endpoint.endswith("/chat/completions"):
            endpoint = f"{endpoint}/chat/completions"

        headers = {"Content-Type": "application/json"}
        if settings.ai_api_key.strip():
            headers["Authorization"] = f"Bearer {settings.ai_api_key.strip()}"

        user_prompt = (
            f"Analyst Intent: {intent}\n"
            f"Analyst Question: {question}\n\n"
            f"Supplied Context:\n{prompt_context}\n\n"
            "Return strictly valid JSON matching the requested schema."
        )
        base_body = {
            "model": settings.ai_model.strip(),
            "max_tokens": settings.ai_max_output_tokens,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": SYSTEM_INSTRUCTIONS},
                {"role": "user", "content": user_prompt},
            ],
        }
        body_with_rf = {**base_body, "response_format": {"type": "json_object"}}

        try:
            with httpx.Client(timeout=settings.ai_timeout_seconds) as client:
                resp = client.post(endpoint, headers=headers, json=body_with_rf)
                # Some OpenAI-compatible backends / local models reject response_format
                if resp.status_code in (400, 422):
                    err_txt = (getattr(resp, "text", "") or "").lower()
                    if "response_format" in err_txt or "json_object" in err_txt:
                        resp = client.post(endpoint, headers=headers, json=base_body)
        except httpx.TimeoutException as exc:
            raise AiProviderError("Configured AI provider timed out.") from exc
        except httpx.HTTPError as exc:
            raise AiProviderError(
                f"Configured AI provider transport error: {_redact_secrets(str(exc))}"
            ) from exc

        if resp.status_code >= 400:
            raise AiProviderError(f"Configured AI provider returned HTTP {resp.status_code}.")

        try:
            payload = resp.json()
            content = payload["choices"][0]["message"]["content"]
            if isinstance(content, str):
                parsed = _extract_json_object(content)
            elif isinstance(content, dict):
                parsed = content
            else:
                raise ValueError("Unsupported message content type.")
            # Server-side enforcement: override assessment_id and snapshot_id regardless of model output
            parsed["assessment_id"] = assessment_id
            parsed["snapshot_id"] = snapshot_id
            parsed["response_source"] = f"Configured AI Provider ({settings.ai_model})"
            return AiStructuredResponse.model_validate(parsed)
        except Exception as exc:
            raise AiProviderError(
                f"Malformed JSON structure from configured AI provider: {_redact_secrets(str(exc))}"
            ) from exc
