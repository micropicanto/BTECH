# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

SOC analysts reviewing security alerts, validating evidence, deciding whether an incident needs deeper investigation, and escalating uncertain findings for human review.

## Product Purpose

Autonomous SOC combines lightweight alert triage with a larger investigation model and multi-agent workflow so analysts can prioritize alerts and inspect explainable findings without surrendering response decisions.

## Positioning

The product separates SLM-based initial triage from LangGraph-orchestrated investigation. Model output is advisory; analysts retain manual investigation and response control.

## Operating Context

The dashboard uses a React and Vite frontend with an existing FastAPI backend, Neon PostgreSQL persistence, CPU ONNX triage, Groq investigation inference, and inbound Wazuh alert ingestion.

## Capabilities and Constraints

The current product supports manual and Wazuh alert ingestion, SLM triage, explicit manual investigation, structured investigation reports, persisted LangGraph execution traces, and report downloads. External threat intelligence, RAG, and cross-event correlation are not implemented. No agent may execute response actions. Existing API routes, records, credentials, and deployment protection must be preserved.

## Brand Commitments

The product name is Autonomous SOC. Its original identity should communicate cyber defense, global monitoring, and connected investigation agents without copying another product's logo or interface.

## Evidence on Hand

Operational statistics, alerts, investigations, and model status must come from the existing API. The supplied alert-table screenshot is a visual reference, not a source of product data. Do not invent operational data or model performance.

## Product Principles

- Preserve analyst control and manual investigation.
- Separate observed evidence, model hypotheses, triage priority, and investigation risk.
- Make uncertainty and unavailable capabilities explicit.
- Protect secrets and preserve existing records.

## Accessibility & Inclusion

Support keyboard navigation, visible focus, accessible dialogs, responsive layouts, and readable contrast in both dark and light themes.
