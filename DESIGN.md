# Autonomous SOC dashboard design

## Mode and purpose

Operate. The surface is an analyst workstation for scanning stored alerts, choosing which alert needs deeper review, and inspecting persisted evidence without implying automated response.

## Visual system

- Dark-first graphite surfaces: `#101113` page, `#181A1E` panels, `#303236` borders, `#E4E4E7` primary text, and accessible neutral secondary text.
- Severity roles: critical `#EF4444`, high `#F97316`, medium `#EAB308`, healthy `#22C55E`. Severity color never establishes a verdict by itself.
- Inter is the interface face; JetBrains Mono is reserved for identifiers, timestamps, model IDs, IP addresses, trace metadata, and raw data. Both ship as local variable-font assets.
- Lucide icons, one-pixel rules, restrained 4–5px corners, compact type, and no gradients, glow, decorative charts, or oversized cards.
- Light mode uses a separate neutral surface and text token set; it is not an inverted dark palette.

## Information architecture

A narrow collapsible operations sidebar and compact top toolbar frame nine routes. The overview keeps all-record metrics, a clearly scoped time-series chart, severity distribution, and recent alerts in the first operational view. Alert search, filters, sorting, and client-side pagination lead into a dedicated investigation workspace.

The investigation workspace separates observed evidence from model-generated hypotheses, preserves the distinction between initial triage and final risk, and groups details into Overview, Evidence, AI Analysis, Agent Execution, and Raw Data. Execution traces represent persisted nodes and statuses only. Report exports carry the same investigation metadata and trace.

## Interaction and truth

Submitting an alert creates and triages it; investigation remains a separate explicit analyst action. API loading, error, empty, retry, and unavailable states are visible. Integration status is based on observed health or persisted evidence rather than the presence of configuration. Local IP extraction is not external threat intelligence; RAG and event correlation remain unavailable.

Keyboard focus is visible, the manual alert form uses a native dialog, and the navigation and tables adapt to small viewports. No model or recommendation can execute a response action.
