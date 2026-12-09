# Autonomous SOC Multi-Agent AI

An explainable security operations center MVP. The FastAPI backend classifies incoming alerts, stores them in SQLite, and runs a deterministic multi-agent investigation workflow. The React dashboard provides alert ingestion, triage visibility, dashboard statistics, and investigation results.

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

## MVP workflow

1. Enter an alert source and raw security message.
2. Select **Analyze alert** to persist and classify it.
3. Review the classification, confidence, and reason in the queue.
4. Select **Investigate** to run the specialized agents and display the verdict, recommendation, and evidence.

The current investigation pipeline is rule-based and explainable. Ollama status is surfaced in the dashboard, while external threat-intelligence enrichment remains an integration point.

## Vercel deployment

The repository-root `vercel.json` deploys the FastAPI backend and React dashboard as two services in one Vercel project. `/api/*` routes to the backend; all other paths route to the dashboard. The dashboard calls the API on the same origin.

Add these environment variables to the Vercel project before deploying:

- `DATABASE_URL`: Neon PostgreSQL pooled connection string.
- `WAZUH_WEBHOOK_TOKEN`: a strong private token, also configured in Wazuh as the `X-Wazuh-Token` header.

Vercel's filesystem is temporary, so the backend refuses to start there with SQLite. Use Neon PostgreSQL for persistent alerts and investigations. Ollama is disabled by default; enable it only when the backend can reach a hosted Ollama-compatible HTTPS endpoint. A local Ollama server is not reachable from Vercel. Wazuh sends alerts to `https://<your-vercel-domain>/api/integrations/wazuh/webhook`.

## Autonomous Wazuh + local model demo

1. Copy `backend/.env.example` to `backend/.env` and set `WAZUH_WEBHOOK_TOKEN` to a private demo value.
2. Install Ollama from <https://ollama.com/download>, then run `ollama pull qwen2.5:3b`.
3. Set `OLLAMA_ENABLED=true` in `backend/.env` and restart the backend. The dashboard will show the local model as available.
4. Follow `wazuh/README.md` to send a Wazuh alert. The webhook automatically creates the alert, runs all agents, and stores the investigation.

No account is required for local Ollama or a local Wazuh installation. Only create a Wazuh Cloud account if you choose hosted Wazuh; do not put passwords, API keys, or tokens in source files.
