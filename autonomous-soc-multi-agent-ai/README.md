# SLM-Triaged Multi-Agent AI for Autonomous SOC Incident Investigation

An explainable security operations center project. The FastAPI backend performs CPU ONNX SLM triage on incoming alerts, persists alerts and investigations, and runs a separate multi-agent investigation workflow. The React dashboard provides alert ingestion, triage visibility, dashboard statistics, and investigation results.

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

## Phase 1: deeper investigation

1. Select **New alert**, enter a source and raw security message, then submit it.
2. The alert is persisted and triaged by the separate CPU SLM.
3. Review the predicted category, risk severity, uncalibrated classifier score, alternatives, and routing reason.
4. Select **Investigate** to run the LangGraph investigation workflow and, when configured, add Groq GPT-OSS 20B structured analysis.

The cloud investigation model is separate from the lightweight SLM triage layer. GroqCloud's free tier uses `openai/gpt-oss-20b` by default; Ollama with `qwen2.5:3b` remains an optional local provider. AI failures, missing credentials, rate limits, invalid model output, and timeouts preserve the rule-based investigation. Alert content is treated as untrusted data, credentials and email addresses are redacted before inference, model output is schema-validated, and the model has no tools or ability to perform response actions.

## Phase 2: SLM triage and intelligent filtering

The backend runs `MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33` as genuine CPU ONNX zero-shot inference before the investigation workflow. Its quantized model and tokenizer are bundled at a pinned Hugging Face revision, and their SHA-256 digests are checked before model initialization. The license and provenance are recorded in `backend/models/deberta-v3-xsmall-zeroshot-v1.1-all-33/MODEL_CARD.md`. It uses ONNX Runtime, NumPy, and the Hugging Face `tokenizers` runtime; PyTorch and GPU packages are not installed.

The NLI entailment logit ranks natural-language descriptions of the supported categories. The resulting score is not a calibrated probability. Category semantics and risk severity are separate: severity comes from the category policy and independent deterministic security rules, not from the score alone. A regex-based classifier remains available as an explicitly identified fallback and comparison baseline.

High/critical deterministic indicators, low-margin or low-score classifications, unknown activity, and SLM failures remain eligible for Groq investigation. Only a sufficiently strong, separated benign result with no high/critical rule override is filtered from *automatic* investigation. The alert is still persisted, visible, and manually investigable. Manual alerts are never automatically sent to Groq; Wazuh alerts retain synchronous automatic investigation for routed events. Wazuh event IDs are persisted for duplicate-delivery protection. No untracked background task is used.

The dashboard and downloaded reports identify the classifier, pinned model revision, mode, inference status and latency, uncalibrated score, alternatives, severity, and investigation route. `/api/slm/status` reports model configuration and the serving instance's load/checksum state.

### SLM configuration

- `SLM_ENABLED=true` enables the bundled model; disable it to use the regex fallback.
- `SLM_TIMEOUT_SECONDS=20` bounds ONNX execution (1–60 seconds).
- `SLM_MAX_SEQUENCE_LENGTH=256` bounds each premise/hypothesis pair (64–512).
- `SLM_BENIGN_SCORE_THRESHOLD=0.72` and `SLM_BENIGN_MARGIN_THRESHOLD=0.25` control the conservative benign filter.
- `SLM_UNCERTAINTY_SCORE_THRESHOLD=0.20` and `SLM_UNCERTAINTY_MARGIN_THRESHOLD=0.05` route weak or close classifications for investigation.
- `SLM_MODEL_DIR` optionally overrides the bundled artifact directory; its pinned file checksums are still enforced.

The threshold evaluation uses `backend/evaluation/synthetic_alerts.json`: the `validation` split is used only for threshold selection and the `final_test` split is held out for reported metrics. Run it from `backend` after installing the pinned requirements:

```powershell
.\.venv\Scripts\python.exe -m app.services.evaluate_triage --output evaluation\phase2_results.json
```

The latest report contains 24 validation and 24 held-out alerts (two per category). On the held-out split, the SLM scored 79.17% accuracy, 76.39% macro precision, 79.17% macro recall, and 76.39% macro F1; the regex baseline scored 8.33%, 0.69%, 8.33%, and 1.28%, respectively. SLM macro false-negative rate was 20.83%; phishing recall was 0/2 and malware recall was 1/2, so the small synthetic set is not evidence of production SOC accuracy. Validation-only threshold tuning filtered 1/24 alerts and no malicious alerts; the held-out set filtered 0/24, with no malicious alert filtered or classified as benign. Held-out cold end-to-end latency was 2,998 ms; warm median/p95 were 561/593 ms. Local Windows model initialization was 2,326 ms and peak process working set was 354.45 MB. The JSON report also includes per-class results and the confusion matrix.

### AI provider configuration

Set these backend environment variables:

- `AI_PROVIDER=groq` selects GroqCloud (default); `AI_PROVIDER=ollama` selects Ollama; `AI_PROVIDER=none` disables model calls and uses the rule-based workflow only.
- `AI_MODEL` optionally overrides the provider default. Defaults are `openai/gpt-oss-20b` for Groq and the `OLLAMA_MODEL` value (default `qwen2.5:3b`) for Ollama.
- `AI_TIMEOUT_SECONDS` sets the bounded request timeout from 1 to 30 seconds (default 12).
- `GROQ_API_KEY` is a backend-only secret. Add it to the Vercel project as an environment variable for Production; never add it to frontend variables, source files, or Git.

The dashboard reports the selected provider and model, configuration state, and the last persisted inference outcome. Configuration alone is not proof of successful inference; a successful synthetic investigation is needed to verify the provider.

## Phase 3: LangGraph multi-agent investigation

The investigation uses the official `langgraph==1.3.1` `StateGraph` API. A compiled request-scoped graph executes Log Analysis, local Threat Intelligence extraction, Related Event capability reporting, triage-aware Investigation routing, optional LLM Reasoning, Risk Assessment, Report Generation, and advisory Decision/Response Recommendations. The actual compiled graph is exported in [`docs/investigation-graph.mmd`](docs/investigation-graph.mmd).

The graph state keeps submitted alert content and local observations separate from AI hypotheses, missing information, uncertainty, risk, and recommendations. It contains identifiers and bounded triage metadata only; it does not contain credentials, database connections, or checkpoint state. The Groq/Ollama provider remains the existing validated inference layer, and the graph makes at most one LLM call per investigation. Provider failures retain rule-based findings. The SLM's initial priority does not determine the final verdict: investigations remain `REQUIRES_REVIEW` until an analyst verifies them. Investigation risk is reported separately, and critical text indicators can raise risk and route an alert without confirming malicious activity.

Automatic investigation follows the existing Wazuh routing policy; sufficiently supported low-risk alerts can take the compiled rule-based route without an LLM call. Every alert remains stored and manually investigable, and the dashboard's **Investigate** action is an analyst override. Threat Intelligence currently performs local IP extraction only; there is no external CTI source or cross-event correlation. Related-event and external CTI coverage limitations are explicit in the saved execution trace. Recommendations are advisory and no response action is executed.

Each new incident stores its LangGraph engine, generated investigation ID, executed path, sanitized node trace, final-risk rationale, and human-review requirement through additive migration `0003_langgraph_execution_trace`. Historical incidents remain unchanged and have no inferred LangGraph trace. Execution is synchronous, request-scoped, bounded by the existing 60-second Vercel function limit and a 16-step LangGraph recursion limit; durable checkpoint/resume is not implemented. No new environment variables, LangSmith account, or paid service are required.

The report UI and downloadable text report include the actual node status (`completed`, `skipped`, `unavailable`, or `failed`), elapsed time, selected route, and sanitized failure type. A skipped LLM node is recorded only when the graph's conditional edge takes the rule-based path.

## Phase 3.5: SOC operations dashboard

The React dashboard uses a compact, responsive operations layout with overview, alert, investigation, report, agent activity, threat-intelligence, knowledge-base, integration, and settings views. Overview metrics and alert rows come from the API; metric cards link to corresponding alert filters. The time-series chart is derived from returned alert timestamps, and its selected window is labeled separately from all-record counts.

Alert search, sorting, priority/status filters, pagination, manual submission, and explicit investigation remain available. Investigation workspaces separate observed evidence from model hypotheses and expose the persisted node trace, uncertainty, missing information, and advisory recommendations. Downloaded reports include the same investigation metadata and trace. The dashboard adds no automatic LLM calls for manually submitted alerts.

Threat Intelligence extracts IPv4 strings from stored alert text but does not claim reputation or maliciousness. Wazuh health is unverified when no connectivity check is available; RAG, external threat intelligence, and event correlation are marked as not implemented. Dark and light themes, keyboard search focus, responsive navigation, and the original SVG logo/favicon are provided. API fields added for latest saved investigation metadata and human-review counts are additive and read-only; they do not alter existing records.

## Vercel deployment

The repository-root `vercel.json` deploys the FastAPI backend and React dashboard as two services in one Vercel project. `/api/*` routes to the backend; all other paths route to the dashboard. The dashboard calls the API on the same origin.

Add these environment variables to the Vercel project before deploying:

- `DATABASE_URL`: Neon PostgreSQL pooled connection string.
- `GROQ_API_KEY`: GroqCloud API key, stored as a server-side Secret.
- `WAZUH_WEBHOOK_TOKEN`: a strong private token, also configured in Wazuh as the `X-Wazuh-Token` header.
- SLM environment variables listed above; the model files are bundled with the FastAPI service, so no remote model download or credential is needed.

Vercel's filesystem is temporary, so the backend refuses to start there with SQLite. Use Neon PostgreSQL for persistent alerts and investigations. Ollama is disabled by default; enable it only when the backend can reach a hosted Ollama-compatible HTTPS endpoint. A local Ollama server is not reachable from Vercel. Wazuh sends alerts to `https://<your-vercel-domain>/api/integrations/wazuh/webhook`.

The backend applies additive schema migrations `0001_incident_ai_metadata`, `0002_slm_alert_triage`, and `0003_langgraph_execution_trace`; existing alerts and investigations are retained, and historical classifications and traces are not rewritten. The ONNX weights are 87.2 MB and the tokenizer is 8.7 MB. A protected Vercel Preview build packaged the FastAPI function at 127.64 MB before LangGraph was added. Preview verification loaded the pinned ONNX artifact, triaged a synthetic brute-force alert, completed its Groq GPT-OSS 20B investigation, and stored a high-confidence benign alert without routing it automatically; that benign alert remained manually investigable through Groq. Preview invocation telemetry measured a 9.5-second cold start and up to 872 MB peak memory on a 2 GB function. These are prior Phase 2 Preview measurements, not Phase 3 deployment results. Vercel documents a 500 MB uncompressed Python function bundle and 2 GB Hobby memory limit.

## Autonomous Wazuh + local model demo

1. Copy `backend/.env.example` to `backend/.env` and set `WAZUH_WEBHOOK_TOKEN` to a private demo value.
2. Install Ollama from <https://ollama.com/download>, then run `ollama pull qwen2.5:3b`.
3. Set `AI_PROVIDER=ollama` and `OLLAMA_ENABLED=true` in `backend/.env`, then restart the backend. The dashboard reports Ollama and its latest inference outcome.
4. Follow `wazuh/README.md` to send a Wazuh alert. The webhook creates and triages each alert. Routed events are investigated synchronously; clearly benign events remain persisted and manually investigable without an automatic Groq call.

No account is required for local Ollama or a local Wazuh installation. Only create a Wazuh Cloud account if you choose hosted Wazuh; do not put passwords, API keys, or tokens in source files.

RAG, external threat intelligence, and advanced event correlation remain future phases. The Phase 3 graph reports these capabilities as unavailable rather than fabricating findings.
