# Autonomous SOC Multi-Agent AI

An explainable security operations center MVP. The FastAPI backend classifies incoming alerts, stores them in SQLite, and runs a deterministic multi-agent investigation workflow. The React dashboard provides alert ingestion, triage visibility, dashboard statistics, and investigation results.

## Run locally

### Backend

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API documentation is available at <http://127.0.0.1:8000/docs>.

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

## Render deployment

A `render.yaml` Blueprint is included at the repository root. It deploys:

- The FastAPI backend with a 1 GB persistent SQLite disk.
- The React dashboard as a static site.
- A generated Wazuh webhook secret stored in Render.

Before deploying, push the repository to GitHub and create the Blueprint in Render. Ollama is disabled in the blueprint because a local Ollama instance is not reachable from a hosted backend. To enable hosted Ollama, set `OLLAMA_ENABLED=true` and point `OLLAMA_BASE_URL` at an accessible HTTPS Ollama endpoint.

## Autonomous Wazuh + local model demo

1. Copy `backend/.env.example` to `backend/.env` and set `WAZUH_WEBHOOK_TOKEN` to a private demo value.
2. Install Ollama from <https://ollama.com/download>, then run `ollama pull qwen2.5:3b`.
3. Set `OLLAMA_ENABLED=true` in `backend/.env` and restart the backend. The dashboard will show the local model as available.
4. Follow `wazuh/README.md` to send a Wazuh alert. The webhook automatically creates the alert, runs all agents, and stores the investigation.

No account is required for local Ollama or a local Wazuh installation. Only create a Wazuh Cloud account if you choose hosted Wazuh; do not put passwords, API keys, or tokens in source files.
