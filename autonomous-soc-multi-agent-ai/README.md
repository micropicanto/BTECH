
# SLM-Triaged Multi-Agent AI for Autonomous SOC Incident Investigation

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-20232A?style=flat-square&logo=react)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-Multi--Agent-green?style=flat-square)
![ONNX](https://img.shields.io/badge/ONNX-Runtime-blue?style=flat-square)
![Vercel](https://img.shields.io/badge/Deployed%20on-Vercel-black?style=flat-square&logo=vercel)

## Overview

An AI-powered Security Operations Center (SOC) investigation platform designed to assist security analysts in identifying, investigating, correlating, and assessing cybersecurity incidents.

The system combines a lightweight Small Language Model (SLM), LangGraph-based multi-agent orchestration, Large Language Model (LLM) reasoning, Retrieval-Augmented Generation (RAG), external threat intelligence, and explainable event correlation.

Instead of relying entirely on expensive language model inference or manual investigation, the platform uses a separate CPU-based SLM to classify and prioritize incoming security alerts before routing them through an evidence-driven investigation workflow.

The system provides advisory recommendations and maintains human oversight for security decisions.

## Live Deployment

Phase 7 runs on Vercel with a shared, authenticated analyst workspace. Sign in on the deployment you intend to use. Administrators can open **Settings → API Documentation** on the same host. No public registration or default credentials are provided.

- **Dashboard:** [Autonomous SOC](https://autonomous-soc-multi-agent-ai.vercel.app/)
- **API Documentation:** [FastAPI Swagger UI](https://autonomous-soc-multi-agent-ai.vercel.app/api/docs)

## Key Features

- CPU-based Small Language Model for alert classification.
- Intelligent alert filtering and investigation routing.
- LangGraph-based multi-agent investigation.
- Groq-powered GPT-OSS 20B reasoning.
- Retrieval-Augmented Generation using cybersecurity knowledge.
- MITRE ATT&CK technique retrieval and evidence-supported mapping.
- AbuseIPDB and VirusTotal threat intelligence integration.
- Indicator of Compromise (IOC) extraction.
- Persistent threat intelligence caching.
- Explainable event correlation.
- Multi-alert incident grouping.
- Chronological incident timelines.
- Evidence-driven risk assessment.
- Downloadable investigation reports.
- Human-in-the-loop decision-making.
- Persistent PostgreSQL database.
- Responsive SOC dashboard with dark and light themes.
- Authenticated Wazuh ingestion with a controlled manager-to-Preview demonstration.

## System Architecture

```mermaid
flowchart TD
    A[Security Alerts] --> B[Alert Ingestion]
    W[Wazuh lab rule 110771] --> Relay[One-event relay to protected Preview]
    Relay --> Hook[Authenticated webhook]
    Hook --> B
    U[Dashboard] --> S[Neon session and role check]
    S --> M
    S --> D1[Protected evidence and reports]
    M[Manual Alert Submission] --> B

    B --> C[SLM Triage]
    C --> D[Alert Classification and Priority]
    D --> E{Investigation Routing}

    E -->|Filtered from automatic investigation| P[(Persistent Database)]
    E -->|Investigation requested or routed| F[LangGraph Investigation]

    F --> G[Log Analysis Agent]
    G --> H[Threat Intelligence Agent]
    H --> I[Related Event Analysis Agent]
    I --> J[Investigation Agent]
    J --> K[Knowledge Retrieval]
    K --> L[LLM Reasoning when routed]
    L --> N[Risk Assessment Agent]
    N --> O[Report Generation Agent]
    O --> Q[Decision and Response Recommendation]

    H <--> R[AbuseIPDB and VirusTotal]
    I <--> P
    K <--> V[(Hosted pgvector or local ChromaDB)]

    Q --> P
    P --> T[SOC Dashboard]
    T --> Review[Mandatory human review]
```

The diagram represents the logical architecture. Conditional investigation routes may skip LLM inference, and unavailable services are explicitly identified in the execution trace.

## Investigation Workflow

| Stage | Component | Responsibility |
| --- | --- | --- |
| 1 | Log Analysis Agent | Examines available alert content and security evidence. |
| 2 | Threat Intelligence Agent | Extracts indicators and retrieves external reputation information. |
| 3 | Related Event Analysis Agent | Identifies potentially related alerts and incident relationships. |
| 4 | Investigation Agent | Organizes evidence and determines the investigation route. |
| 5 | Knowledge Retrieval | Retrieves relevant cybersecurity knowledge and defensive guidance. |
| 6 | LLM Reasoning Agent | Generates structured analysis, hypotheses, and recommendations. |
| 7 | Risk Assessment Agent | Evaluates incident risk and uncertainty. |
| 8 | Report Generation Agent | Produces structured investigation findings and reports. |
| 9 | Decision and Response Recommendation Engine | Provides advisory response recommendations for analyst review. |

The initial SLM classification and priority are stored separately from the final investigation risk.

## Technology Stack

| Component | Technology |
| --- | --- |
| Frontend | React, Vite |
| Backend | Python, FastAPI |
| Small Language Model | DeBERTa V3 XSmall Zero-Shot NLI |
| SLM Inference | ONNX Runtime |
| Large Language Model | GPT-OSS 20B |
| Cloud AI Provider | GroqCloud |
| Optional Local AI Provider | Ollama, Qwen 2.5 3B |
| Agent Orchestration | LangGraph |
| Embedding Model | all-MiniLM-L6-v2 |
| Hosted Vector Database | pgvector |
| Local Vector Database | ChromaDB |
| Threat Intelligence | AbuseIPDB, VirusTotal |
| Security Knowledge | MITRE ATT&CK, CISA, NIST, Defensive Playbooks |
| Database | Neon PostgreSQL |
| SIEM Integration | Wazuh Manager 4.14.12, custom Integrator and authenticated webhook |
| Access control | FastAPI role checks, PostgreSQL sessions, Secure HttpOnly cookies |
| Deployment | Vercel |
| Version Control | GitHub |

## Small Language Model Triage

The backend uses:

`MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33`

The model performs genuine CPU-based ONNX zero-shot inference before the investigation workflow.

The quantized model and tokenizer are bundled at a pinned Hugging Face revision. SHA-256 checksums are verified before initialization.

Model provenance and licensing information are available in:

`backend/models/deberta-v3-xsmall-zeroshot-v1.1-all-33/MODEL_CARD.md`

The SLM evaluates natural-language descriptions of supported security categories and produces:

- Predicted alert classification.
- Initial priority.
- Alternative classifications.
- Uncalibrated classifier score.
- Investigation routing decision.
- Inference status and execution latency.

The classifier score is not a calibrated probability of compromise.

Severity is determined using category policies and independent deterministic security rules.

A regex-based classifier remains available as an explicitly identified fallback and evaluation baseline.

High-risk indicators, uncertain classifications, low-margin results, unknown activity, and SLM failures remain eligible for deeper investigation.

Only sufficiently strong benign classifications without high-risk rule overrides can be filtered from automatic investigation. All alerts remain stored and manually investigable.

## Large Language Model Reasoning

The deeper investigation layer uses GroqCloud with:

`openai/gpt-oss-20b`

The LLM analyzes available evidence, retrieved cybersecurity knowledge, threat intelligence observations, and related security events.

It produces structured findings, possible explanations, missing evidence, uncertainty, and recommended investigation actions.

The LLM is separate from the lightweight SLM triage layer.

Ollama with `qwen2.5:3b` remains an optional local inference provider.

Provider failures, missing credentials, rate limits, invalid model responses, and timeouts preserve the available rule-based investigation findings.

Model output is schema-validated. Alert content is treated as untrusted data, and the model cannot execute response actions.

## LangGraph Multi-Agent Orchestration

The investigation workflow uses the official LangGraph `StateGraph` API.

The original implementation used `langgraph==1.3.1` and has subsequently evolved into a nine-stage investigation workflow.

The graph maintains separation between:

- Submitted security evidence.
- Deterministic observations.
- External provider findings.
- Retrieved knowledge.
- AI-generated hypotheses.
- Missing information.
- Risk assessment.
- Advisory recommendations.

Investigation traces are persisted with node execution status, elapsed time, selected route, and sanitized failure information.

Supported execution statuses include:

- Completed
- Skipped
- Unavailable
- Failed

The investigation remains synchronous and request-scoped. Durable checkpoint-based execution and automatic resume are not currently implemented.

The investigation graph is available in [`docs/investigation-graph.mmd`](docs/investigation-graph.mmd). The architecture above reflects the subsequent development phases.

## Retrieval-Augmented Generation

The platform includes a cybersecurity knowledge retrieval layer that provides relevant background information during investigations.

The embedding model is:

`sentence-transformers/all-MiniLM-L6-v2`

A quantized CPU ONNX implementation generates 384-dimensional embeddings.

The hosted system uses pgvector with Neon PostgreSQL. Local ChromaDB support is retained.

The initial curated knowledge base contains 11 documents and 20 passages covering cybersecurity concepts, defensive investigation playbooks, and selected guidance from MITRE ATT&CK, CISA, and NIST.

Retrieved passages include source references, document provenance, similarity information, and ranking scores.

Investigations preserve the retrieved passages used during analysis, allowing analysts to inspect supporting knowledge.

The retrieval system can abstain when available knowledge is insufficiently relevant.

Retrieved knowledge is background guidance and does not independently establish that an attack occurred.

## MITRE ATT&CK Integration

The knowledge base includes selected MITRE ATT&CK technique definitions.

The investigation workflow retrieves potentially relevant techniques and performs evidence-supported mapping when sufficient information is available.

The system distinguishes retrieved technique definitions from observed attack evidence.

When the evidence does not support a reliable mapping, the investigation explicitly reports insufficient evidence rather than fabricating a technique attribution.

## External Threat Intelligence

The platform integrates two external threat intelligence providers:

### AbuseIPDB

Provides IP reputation information, abuse confidence scores, and historical report counts.

### VirusTotal

Provides reputation observations for supported indicators, including malicious and suspicious detection counts.

The threat intelligence layer supports extraction of relevant indicators such as:

- IPv4 and IPv6 addresses.
- Domains.
- URLs.
- File hashes.

External lookups are subject to provider capabilities, privacy safeguards, and explicit configuration.

Private, reserved, and documentation IP addresses are excluded from external reputation queries.

Domain and URL lookups require explicit allowlisting.

Provider observations are persisted with:

- Indicator and provider identity.
- Lookup status.
- Provider findings.
- Original lookup timestamp.
- Cache status.
- Associated alert and investigation.

Persistent caching reduces repeated API requests and preserves historical observations.

A lack of malicious detections does not establish that an indicator or security event is safe. Withheld and unavailable results are not threat verdicts.

## Event Correlation and Incident Management

The event correlation engine identifies potentially related security alerts using available evidence, including:

- Source and destination indicators.
- Affected hosts.
- Usernames and account identifiers.
- File hashes.
- Compatible security activities.
- Reliable event timestamps.
- Configurable correlation windows.

Correlation is deterministic and explainable before LLM reasoning.

Related alerts can be grouped into persistent incidents with associated evidence, risk assessments, and chronological timelines.

Shared IP addresses alone are insufficient to establish a common attack.

The system distinguishes strong, weak, and insufficient relationships and avoids presenting suspected associations as confirmed compromise.

Event occurrence timestamps and ingestion timestamps are stored and displayed separately when available.

### Example Incident

```mermaid
flowchart TD
    A[Repeated Failed Logins] --> B[Successful Login]
    B --> C[Unexpected Privilege Change]
    C --> D[Suspicious File Transfer]

    A --> E[Event Correlation Engine]
    B --> E
    C --> E
    D --> E

    E --> F[Potential Correlated Incident]
    F --> G[Evidence-Based Risk Assessment]
    G --> H[Human Analyst Review]
```

This example illustrates a possible attack sequence. Correlation establishes a potential relationship, not confirmed causality.

Incident deduplication prevents repeated investigations from unnecessarily creating duplicate incidents.

## Risk Assessment

The risk assessment layer considers:

- Initial SLM priority.
- Deterministic security indicators.
- Available alert evidence.
- Related security events.
- External threat intelligence.
- Retrieved cybersecurity knowledge.
- Investigation findings.
- Missing evidence and uncertainty.

The initial alert priority and final investigation risk remain separate.

External reputation scores are not treated as conclusive evidence of compromise or safety.

The system provides risk reasoning and human-review requirements instead of automatically executing security actions.

## SOC Dashboard

The React dashboard provides the following workspaces:

| Workspace | Function |
| --- | --- |
| Overview | Security metrics and alert activity. |
| Alerts | Alert ingestion, classification, search, and filtering. |
| Incidents | Correlated incidents, linked alerts, and timelines. |
| Investigations | Saved evidence, AI analysis, and investigation findings. |
| Threat Intelligence | Grouped indicator and provider observations. |
| Knowledge Base | Cybersecurity knowledge search. |
| Reports | Downloadable investigation reports. |
| Agent Activity | Persisted investigation execution traces. |
| Integrations | Integration configuration and last-observed status. |
| Settings | Available system configuration and preferences. |

The dashboard separates observed evidence from model-generated hypotheses and supports analyst review of investigation findings.

Integration badges represent last-observed status and are not continuous availability guarantees.

## Repository Structure

```text
BTECH/
├── autonomous-soc-multi-agent-ai/
│   ├── backend/
│   │   ├── app/
│   │   ├── models/
│   │   └── evaluation/
│   ├── datasets/
│   ├── docs/
│   ├── frontend/
│   ├── wazuh/
│   ├── .gitignore
│   └── README.md
├── .gitignore
├── DESIGN.md
├── PRODUCT.md
└── vercel.json
```

## Local Installation

### Prerequisites

- Python
- Node.js and npm
- Git
- A supported database configuration
- Optional GroqCloud API key
- Optional AbuseIPDB and VirusTotal API keys

### Clone the Repository

```bash
git clone https://github.com/micropicanto/BTECH.git
cd BTECH/autonomous-soc-multi-agent-ai
```

### Backend Setup

Windows PowerShell:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Configure the private backend environment first. Run `python -m tools.bootstrap admin` with the backend virtual environment active to set a unique password in the untracked .env. Repeat with analyst for optional access. No account works without a hash. Restart after rotation. Use an isolated database for testing.

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API documentation:

Sign in as admin at http://localhost:5173 and open http://localhost:5173/api/docs in the same browser.

### Frontend Setup

Open a second terminal from the project directory:

```powershell
cd frontend
npm install
npm run dev
```

Open:

http://localhost:5173

Use localhost for browser Secure cookie support or local HTTPS. Vite proxies `/api` requests to the local backend on port 8000.

## Environment Configuration

Configure the following backend environment variables as required.

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | PostgreSQL database connection string. |
| `AI_PROVIDER` | Selects `groq`, `ollama`, or `none`. |
| `AI_MODEL` | Configures the investigation model. |
| `GROQ_API_KEY` | GroqCloud API credential. |
| `AI_TIMEOUT_SECONDS` | Bounded AI request timeout. |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API credential. |
| `VIRUSTOTAL_API_KEY` | VirusTotal API credential. |
| `CTI_PUBLIC_DOMAINS` | Explicitly allowed domain lookups. |
| `CTI_PUBLIC_URLS` | Explicitly allowed URL lookups. |
| `SOC_ADMIN_PASSWORD_HASH` | Required server-only salted PBKDF2-SHA256 administrator hash. |
| `SOC_ANALYST_PASSWORD_HASH` | Optional independent analyst hash. |
| `WAZUH_WEBHOOK_TOKEN` | Private webhook authentication token. |
| `SLM_ENABLED` | Enables CPU ONNX SLM inference. |
| `SLM_MODEL_DIR` | Optional bundled model directory override. |
| `OLLAMA_ENABLED` | Enables optional local Ollama inference. |
| `OLLAMA_MODEL` | Configures the optional Ollama model. |

Recommended cloud AI configuration:

```env
AI_PROVIDER=groq
AI_MODEL=openai/gpt-oss-20b
AI_TIMEOUT_SECONDS=12
SLM_ENABLED=true
```

Consult the current backend configuration and `.env.example` for additional settings.

Never commit actual API keys, database credentials, webhook tokens, or `.env` files to GitHub.

### SLM Configuration

```env
SLM_ENABLED=true
SLM_TIMEOUT_SECONDS=20
SLM_MAX_SEQUENCE_LENGTH=256
SLM_BENIGN_SCORE_THRESHOLD=0.72
SLM_BENIGN_MARGIN_THRESHOLD=0.25
SLM_UNCERTAINTY_SCORE_THRESHOLD=0.20
SLM_UNCERTAINTY_MARGIN_THRESHOLD=0.05
```

The thresholds support conservative filtering and investigation routing. They should not be interpreted as calibrated probabilities.

## Running an Investigation

1. Sign in to the SOC dashboard as an analyst or administrator.
2. Navigate to **Alerts**.
3. Select **New alert**.
4. Enter the alert source and security message.
5. Submit the alert for SLM classification.
6. Review the classification and initial priority.
7. Select **Investigate** to execute the investigation workflow.
8. Review the available evidence, threat intelligence, retrieved knowledge, and AI reasoning.
9. Examine related incidents and final risk.
10. Check the investigation ID and download the matching report. A rerun creates a separate saved investigation. Each report distinguishes initial SLM triage from the selected reasoning outcome.

The investigation workspace accepts `#/investigations/<alert-id>?run=<investigation-id>`. The API reads a specific run through `GET /api/alerts/{alert_id}/investigation?investigation_id={investigation_id}`. Omitting the ID selects the latest run. IDs are scoped to the given alert.

Manual alerts require an explicit investigation action.

The Wazuh integration supports automatic investigation for routed alerts according to the existing triage policy.

## Wazuh Integration

The machine endpoint is `POST /api/integrations/wazuh/webhook`. Configure a separate high-entropy `WAZUH_WEBHOOK_TOKEN` for each environment. Send it in `X-Wazuh-Token` over HTTPS. Never use a browser session or put a token in a URL. Mark synthetic contract requests with `X-SOC-Contract-Test: 1`.

In the [controlled lab](wazuh/README.md), an existing Kali Wazuh Manager detected a harmless text marker with rule 110771. The custom Integrator sent a restricted event through a single-use VirtualBox NAT relay to protected Preview. Vercel identity and webhook credentials remained on the Windows host. Only the dedicated lab event was eligible. The relay is Preview-only. Production has no continuously connected manager in this setup.

The manager and Preview both recorded event `1798206187.16185` as Preview alert **#19**. Analysts verified the saved nine-stage investigation, cited evidence, mandatory human review and report. This demonstrates a real manager processing a simulation. Production validation used a labeled contract event.

The webhook stores triage before running the graph. Retry an interrupted delivery with the same source and event ID after the 75-second lease. Completed duplicates reuse the saved result. There is no always-on retry worker.

## Optional Local Ollama Demo

Install Ollama from:

https://ollama.com/download

Download the supported local model:

```bash
ollama pull qwen2.5:3b
```

Configure the backend environment:

```env
AI_PROVIDER=ollama
OLLAMA_ENABLED=true
OLLAMA_MODEL=qwen2.5:3b
```

Restart the backend.

A local Ollama server is not directly reachable from a hosted Vercel backend. Use the local application for local inference unless an appropriately secured reachable provider endpoint is configured.

## Vercel Deployment

The repository-root `vercel.json` deploys the FastAPI backend and React frontend within the same Vercel project.

- `/api/*` requests are routed to the backend.
- Other application paths are routed to the frontend.
- The frontend uses same-origin API requests.
- Neon PostgreSQL provides persistent storage.
- pgvector provides hosted vector retrieval.
- Quantized ONNX model artifacts are bundled with the backend.

Vercel uses a temporary filesystem. SQLite is not supported as persistent production storage in this deployment.

Database migrations are additive and preserve historical alerts and investigation records.

Use separate Neon databases and sensitive Vercel variables for Production and protected Preview. The hosted service uses the existing pgvector corpus. For a local ChromaDB demonstration install the optional backend requirements in `requirements-chroma.txt` and select `SOC_VECTOR_BACKEND=chroma`. Local and hosted data stores are independent.

Generate unique administrator credentials for each environment. From the backend virtual environment run `python -m tools.bootstrap admin` against a private local .env, then transfer only the resulting password hash to `SOC_ADMIN_PASSWORD_HASH` in the target settings. Use a separate password for the optional analyst role. Scope the webhook token and provider keys separately. Never place secrets in Vite variables.

Push a development branch for protected Preview. Validate before merging to main for Production. Check that branch-specific credentials cover each new build. Verify counts and historical row checksums before and after migrations. Phase 7 adds session, request-budget and Wazuh receipt tables and a session-expiry index. Health does not connect to Neon.

## Security and Privacy

The platform incorporates the following safeguards:

- Backend-only API credentials.
- Webhook token authentication.
- Redaction of credentials and email addresses before model inference.
- Treatment of alert content as untrusted data.
- Schema validation of model-generated responses.
- Bounded external API requests.
- Privacy-aware indicator filtering.
- Explicit domain and URL allowlisting.
- Persistent threat intelligence caching.
- Evidence-based investigation reporting.
- Conservative incident correlation.
- Human oversight of security decisions.

The platform does not automatically block IP addresses, disable accounts, remove files, or execute destructive endpoint actions.

Phase 7 uses one shared SOC workspace per environment. The admin and analyst roles can investigate all alerts and export reports locally. Only admin can open Swagger, ReDoc and the schema. The static application shell contains no case data. The health route is public. The machine webhook has its own authentication.

Sign in through the dashboard or POST /api/auth/login with JSON username and password. Send X-SOC-Request: 1 on browser writes. GET /api/auth/session returns role and expiry. POST /api/auth/logout revokes the session. Secure HttpOnly SameSite Strict cookies expire after eight hours. Hash rotation invalidates sessions on the updated deployment. Retire older deployments separately. Login attempts share a ten-attempt budget per role per five minutes. This can temporarily block legitimate users. Operational writes share 30 requests per role per minute. Payload limit is 64 KiB.

Use sanitized lab alerts only. Redaction is best effort. Raw manual evidence is stored and authorized users can download it. Model output is advisory. Use timestamped evidence to resolve inconsistencies. Older generated narratives are preserved.

## Evaluation and Validation

Phase 7 local validation covered 57 focused backend tests, seven frontend tests and the Vite build. Synthetic webhook fixtures exercise authentication, retry and duplicate handling. They do not establish live manager delivery.

The Groq correction passed 18 targeted inference and retrieval tests. Grounded requests specify all citation fields. A failed structured generation or invalid completion permits one JSON retry with the complete schema. Local validation rejects incomplete or malformed output. The UI and report show the persisted outcome for the selected run.

### SLM Classification Evaluation

The Phase 2 evaluation used a synthetic dataset with 24 validation alerts and 24 held-out test alerts.

The validation split was used for threshold selection, while the held-out split was used for reported classification metrics.

| Metric | SLM | Regex Baseline |
| --- | ---: | ---: |
| Accuracy | 79.17% | 8.33% |
| Macro Precision | 76.39% | 0.69% |
| Macro Recall | 79.17% | 8.33% |
| Macro F1 | 76.39% | 1.28% |

Additional reported SLM measurements:

| Measurement | Result |
| --- | ---: |
| Held-out cold latency | 2,998 ms |
| Warm median latency | 561 ms |
| Warm p95 latency | 593 ms |
| Local model initialization | 2,326 ms |
| Peak local process working set | 354.45 MB |

The SLM macro false-negative rate was 20.83%. Phishing recall was 0/2, and malware recall was 1/2.

The held-out dataset filtered no alerts from automatic investigation. No malicious alert was classified as benign in that particular test set.

These results are limited to a small synthetic dataset and do not establish production SOC classification accuracy.

Run the original evaluation from the backend directory:

```powershell
.\.venv\Scripts\python.exe -m app.services.evaluate_triage --output evaluation\phase2_results.json
```

### Event Correlation Validation

Phase 6 synthetic validation reported:

| Test | Result |
| --- | --- |
| Related alerts grouped | 4/4 |
| Unrelated and misleading cases excluded | 5/5 |
| Incident deduplication | Passed |
| MITRE ATT&CK mapping and abstention | Passed |
| Threat intelligence regression | Passed |
| Timeline and report export | Passed |

Production alerts #40–43 were grouped into one potential HIGH-risk incident requiring human review.

A subsequent synthetic alert, #44, remained separate from the existing incident because sufficient correlation evidence was unavailable.

These results demonstrate the tested functionality but do not establish general real-world correlation accuracy.

### Investigation Performance

A manual production investigation of synthetic alert #44 recorded:

| Component | Recorded Execution Time |
| --- | ---: |
| SLM Classification | 3.852 s |
| Threat Intelligence | 6.920 s |
| Event Correlation | 1.498 s |
| Knowledge Retrieval | 3.053 s |
| LLM Reasoning | 0.817 s |
| Approximate Combined Recorded Time | 16.14 s |

All nine investigation stages completed during this test.

The investigation returned two external provider results and three retrieved knowledge passages.

The combined time excludes request overhead outside the recorded stages and represents one synthetic investigation rather than an average performance benchmark.

## Development Status

| Phase | Description | Status |
| --- | --- | --- |
| Phase 1 | LLM-based investigation | Completed |
| Phase 2 | SLM triage and intelligent filtering | Completed |
| Phase 3 | LangGraph multi-agent orchestration | Completed |
| Phase 3.5 | SOC dashboard redesign | Completed |
| Phase 4 | RAG cybersecurity knowledge base | Completed |
| Phase 5 | External threat intelligence | Completed |
| Phase 6 | Event correlation and intelligent risk assessment | Completed |
| Phase 7 | Live integration, authentication, and final validation | Released to Production, controlled manager delivery verified in Preview |

Phases 1–7 are deployed. Validation uses controlled examples and does not establish detection accuracy on live enterprise traffic.

No additional expenditure was reported during these development phases. External services remain subject to their respective free-tier limits and availability.

## Limitations and Future Work

- Wazuh manager delivery was verified for one controlled Preview event. Continuous Production forwarding remains untested.
- Groq occasionally returns a response that fails validation. The saved run records `malformed_response` and `rule_based_fallback`. A later successful run leaves that history intact.
- Single-workspace role accounts do not provide individual audit attribution or tenant boundaries.
- Broader evaluation using representative security datasets is required.
- SLM-based routing should be compared against LLM-only and rule-based investigation baselines.
- Hostname extraction, chronological explanations, and timestamp presentation require further refinement.
- Knowledge retrieval coverage is limited by the curated corpus.
- Hosted retrieval uses Neon pgvector. Local ChromaDB remains available for demonstrations.
- External threat intelligence is limited by provider availability, quotas, and privacy policies.
- AI-generated findings require human validation.
- Durable investigation checkpointing and automatic resume are not implemented.

## Academic Project

**Project Title:** SLM-Triaged Multi-Agent AI for Autonomous SOC Incident Investigation

**Department:** Computer Science and Engineering

**Institution:** MEA Engineering College, Perinthalmanna, Kerala, India

**Project Group:** 08

This project explores the integration of lightweight language models, multi-agent investigation workflows, cybersecurity knowledge retrieval, threat intelligence, and explainable event correlation for security operations.

The objective is to reduce unnecessary manual investigation effort while maintaining transparency, computational efficiency, and human oversight.

## References and Resources

- [Wazuh Documentation](https://documentation.wazuh.com/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [LangGraph Documentation](https://docs.langchain.com/oss/python/langgraph/overview)
- [ONNX Runtime](https://onnxruntime.ai/)
- [Groq Documentation](https://console.groq.com/docs)
- [AbuseIPDB](https://www.abuseipdb.com/)
- [VirusTotal](https://www.virustotal.com/)
- [FastAPI](https://fastapi.tiangolo.com/)
- [Neon PostgreSQL](https://neon.com/)
- [pgvector](https://github.com/pgvector/pgvector)
- [ChromaDB](https://www.trychroma.com/)
- [Vercel](https://vercel.com/)
- [CISA](https://www.cisa.gov/)
- [NIST Cybersecurity](https://www.nist.gov/cybersecurity)

---

Developed as a B.Tech Computer Science and Engineering academic project at MEA Engineering College.

**AI-assisted investigation. Evidence-driven decisions. Human oversight.**
