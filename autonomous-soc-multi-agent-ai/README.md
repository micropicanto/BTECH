# SLM-Triaged Multi-Agent AI for Autonomous SOC Incident Investigation

An explainable security operations center project. The FastAPI backend classifies incoming alerts with the current rule-based triage, persists alerts and investigations, and runs a multi-agent investigation workflow. The React dashboard provides alert ingestion, triage visibility, dashboard statistics, and investigation results.

## Run locally

### Backend

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API documentation is available at <http://127.0.0.1:8000/api/docs>.

### Frontend

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open <http://127.0.0.1:5173>. Vite proxies `/api` requests to the backend on port 8000.

## Current Phase 1 workflow

1. Enter an alert source and raw security message.
2. Select **Analyze alert** to persist and classify it.
3. Review the classification, confidence, and reason in the queue.
4. Select **Investigate** to run the rule-based investigation and, when configured, add a validated AI assessment with evidence, hypotheses, missing information, uncertainty, and investigation recommendations.

The cloud investigation model is separate from the SLM triage layer. Phase 1 uses GroqCloud's free tier with `openai/gpt-oss-20b` by default; Ollama with `qwen2.5:3b` remains an optional local provider. AI failures, missing credentials, rate limits, invalid model output, and timeouts preserve the rule-based investigation. Alert content is treated as untrusted data, credentials and email addresses are redacted before inference, model output is schema-validated, and the model has no tools or ability to perform response actions.

The current triage remains rule-based. Genuine SLM triage, LangGraph orchestration, RAG, external threat intelligence, and event correlation are future phases and are not implemented by this cloud investigation integration.

### AI provider configuration

Set these backend environment variables:

- `AI_PROVIDER=groq` selects GroqCloud (default); `AI_PROVIDER=ollama` selects Ollama; `AI_PROVIDER=none` disables model calls and uses the rule-based workflow only.
- `AI_MODEL` optionally overrides the provider default. Defaults are `openai/gpt-oss-20b` for Groq and the `OLLAMA_MODEL` value (default `qwen2.5:3b`) for Ollama.
- `AI_TIMEOUT_SECONDS` sets the bounded request timeout from 1 to 30 seconds (default 12).
- `GROQ_API_KEY` is a backend-only secret. Add it to the Vercel project as an environment variable for Production; never add it to frontend variables, source files, or Git.

The dashboard reports the selected provider and model, configuration state, and the last persisted inference outcome. Configuration alone is not proof of successful inference; a successful synthetic investigation is needed to verify the provider.

## Vercel deployment

The repository-root `vercel.json` deploys the FastAPI backend and React dashboard as two services in one Vercel project. `/api/*` routes to the backend; all other paths route to the dashboard. The dashboard calls the API on the same origin.

Add these environment variables to the Vercel project before deploying:

- `DATABASE_URL`: Neon PostgreSQL pooled connection string.
- `GROQ_API_KEY`: GroqCloud API key, stored as a server-side Secret.
- `WAZUH_WEBHOOK_TOKEN`: a strong private token, also configured in Wazuh as the `X-Wazuh-Token` header.

Vercel's filesystem is temporary, so the backend refuses to start there with SQLite. Use Neon PostgreSQL for persistent alerts and investigations. Ollama is disabled by default; enable it only when the backend can reach a hosted Ollama-compatible HTTPS endpoint. A local Ollama server is not reachable from Vercel. Wazuh sends alerts to `https://<your-vercel-domain>/api/integrations/wazuh/webhook`.

The backend performs an additive, idempotent migration for new investigation metadata columns. Existing alert and investigation rows are retained.

## Autonomous Wazuh + local model demo

1. Copy `backend/.env.example` to `backend/.env` and set `WAZUH_WEBHOOK_TOKEN` to a private demo value.
2. Install Ollama from <https://ollama.com/download>, then run `ollama pull qwen2.5:3b`.
3. Set `AI_PROVIDER=ollama` and `OLLAMA_ENABLED=true` in `backend/.env`, then restart the backend. The dashboard reports Ollama and its latest inference outcome.
4. Follow `wazuh/README.md` to send a Wazuh alert. The webhook automatically creates the alert, runs all agents, and stores the investigation.

No account is required for local Ollama or a local Wazuh installation. Only create a Wazuh Cloud account if you choose hosted Wazuh; do not put passwords, API keys, or tokens in source files.
