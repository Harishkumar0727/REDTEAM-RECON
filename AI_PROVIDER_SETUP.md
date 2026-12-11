# RED TEAM RECON — Optional AI Provider Setup

RED TEAM RECON works completely offline out of the box using `deterministic_fallback.py`. No external AI keys are required for demonstration or grading.

## Environment Variables (`red-team-recon/.env` / Backend Environment)

Copy `.env.example` and configure only if enabling an external or local OpenAI-compatible LLM (e.g., Ollama, vLLM, OpenAI):

```env
RTR_AI_ENABLED=true
RTR_AI_PROVIDER=openai_compatible
RTR_AI_BASE_URL=https://api.openai.com/v1
RTR_AI_MODEL=gpt-4o-mini
RTR_AI_API_KEY=your_api_key_here
RTR_AI_TIMEOUT_SECONDS=20
RTR_AI_TEMPERATURE=0.1
```

## Verification

1. Check status via `GET /api/v1/ai/status` or look at the status pill inside any `AI-Assisted Intelligence` card:
   - Unconfigured: `Provider Not Configured` (external telemetry transmission disabled).
   - Configured: `Configured: <model>`.
2. On timeout, invalid API response, or HTTP failure, `AiService` catches the error cleanly, records the fallback reason in `limitations`, and returns verified deterministic findings.
