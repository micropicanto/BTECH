import { useEffect, useState } from "react";
import { getCti } from "../services/api";
import { PageHeader } from "./Shell";
import StatusTag from "./StatusTag";

export const statuses = {
  reported: "Provider finding", no_detections: "No detections", unknown: "Unknown reputation",
  withheld: "Withheld", unconfigured: "Key missing", pending: "Lookup pending",
  rate_limited: "Rate limited", unavailable: "Unavailable", deferred: "Deferred",
};

export default function ThreatIntelligencePage() {
  const [query, setQuery] = useState({ q: "", provider: "", status: "", offset: 0 });
  const [page, setPage] = useState(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let active = true;
    setPage(null);
    setError(false);
    const timer = setTimeout(() => getCti(query).then(data => {
      if (active) setPage(data);
    }).catch(() => { if (active) setError(true); }), 180);
    return () => { active = false; clearTimeout(timer); };
  }, [query]);
  function filter(name, value) {
    setQuery(previous => ({ ...previous, offset: 0, [name]: value }));
  }
  const groups = new Map();
  for (const row of page?.rows ?? []) {
    const key = row.indicator + "|" + row.provider;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  return <div className="page-stack">
    <PageHeader title="Threat intelligence" description="Historical provider observations. Zero detections do not establish that activity is benign." />
    <section className="data-section indicator-section">
      <div className="cti-filters">
        <label>Indicator <input type="search" value={query.q} onChange={e => filter("q", e.target.value)} /></label>
        <label>Provider <select value={query.provider} onChange={e => filter("provider", e.target.value)}>
          <option value="">All providers</option><option>AbuseIPDB</option><option>VirusTotal</option>
        </select></label>
        <label>Lookup status <select value={query.status} onChange={e => filter("status", e.target.value)}>
          <option value="">All statuses</option>{Object.entries(statuses).map(([key,label]) => <option key={key} value={key}>{label}</option>)}
        </select></label>
      </div>
      {error ? <p role="alert">CTI records are unavailable.</p> : !page ? <p role="status">Loading observations…</p> :
        !page.rows.length ? <p>No saved observations match these filters.</p> :
        <div className="indicator-table">{Array.from(groups, ([key,history]) =>
          <details key={key}><summary>{history[0].indicator} · {history[0].provider} · {statuses[history[0].status]} · {history.length} on this page</summary>
          {history.map(row => <article key={row.id} className="indicator-row">
          <div><strong>{row.kind}</strong><br/><code style={{overflowWrap:"anywhere"}}>{row.indicator}</code></div>
          <div>{row.provider}<br/><a href={"#/investigations/"+row.alert_id}>Alert #{row.alert_id}</a> · Investigation #{row.incident_id}</div>
          <div>{row.detail}<br/><time dateTime={row.checked_at || row.observed_at}>
            {row.checked_at ? "Checked" : "Observed"} {new Date(row.checked_at || row.observed_at).toLocaleString()}
          </time>{row.cached && " · cached"}</div>
          <StatusTag status={row.status === "reported" ? "degraded" : "unverified"}>{statuses[row.status] || row.status}</StatusTag>
        </article>)}</details>)}</div>}
      {(query.offset > 0 || page?.more) && <div className="cti-filters">
        <button disabled={!query.offset} onClick={() => filter("offset",query.offset-50)}>Previous</button>
        <button disabled={!page?.more} onClick={() => filter("offset",query.offset+50)}>Next</button>
      </div>}
    </section>
  </div>;
}
