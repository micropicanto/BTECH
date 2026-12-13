import { useEffect, useState } from "react";
import { getKnowledge, searchKnowledge } from "../services/api";
import { PageHeader } from "./Shell";
import { formatDuration } from "../utils/duration";

function Source({ passage }) {
  const label = passage.technique ? passage.technique + " · " + passage.title : passage.title;
  return passage.url ? <a className="text-link" href={passage.url} rel="noreferrer" target="_blank">{label}</a> : <strong>{label}</strong>;
}

function Passage({ passage }) {
  return <article className="knowledge-passage">
    <div><Source passage={passage} /> <span className="mono">[{passage.citation_id}]</span></div>
    <p>{passage.section} · {passage.revision}</p>
    <blockquote>{passage.text}</blockquote>
    <small>Cosine similarity {passage.similarity.toFixed(3)} · Ranking score {passage.rank_score.toFixed(3)}</small>
  </article>;
}

export function Grounding({ result }) {
  const r = result?.retrieval;
  if (!r) return <p className="advisory-note">{result ? "Historical investigation · retrieval was not performed." : "No saved retrieval."}</p>;
  return <section className="data-section knowledge-panel">
    <h3>Investigation sources</h3>
    <p>{r.status.replace("_", " ")} · {r.backend ?? "No backend"} {r.elapsed_ms != null && "· " + formatDuration(r.elapsed_ms)}</p>
    {r.reason && <p>{r.reason}</p>}
    {r.corpus_revision && <small>Corpus {r.corpus_revision} · {r.embedding_model}</small>}
    {(r.claims ?? []).map(c => {
      const p = r.passages.find(p => p.citation_id === c.citation_id);
      return p && <details key={c.citation_id}><summary>{c.text} <strong>[{c.citation_id}]</strong></summary>
        <p>{c.origin} · Background guidance for analyst review</p><Passage passage={p} /></details>;
    })}
    {(r.mappings ?? []).map(m => <article className="knowledge-passage" key={m.technique}>
      <strong>{m.status} · <a href={m.url} target="_blank" rel="noreferrer">{m.technique} {m.name}</a> [{m.citation_id}]</strong>
      <p>Reported observation: {m.observation}</p><p>{m.rationale} · {m.tactics.join(", ")}</p></article>)}
    {r.status === "success" && !r.mappings?.length && <p>Insufficient evidence for a technique mapping.</p>}
    {r.passages?.length > 0 && <details><summary>All saved passages ({r.passages.length})</summary>
      {r.passages.map(p => <Passage key={p.id} passage={p} />)}</details>}
  </section>;
}

export function KnowledgeBasePage() {
  const [index,setIndex] = useState(null), [error,setError] = useState("");
  const [query,setQuery] = useState(""), [result,setResult] = useState(null), [busy,setBusy] = useState(false);
  useEffect(() => {
    let mounted = true;
    getKnowledge().then(s => mounted && setIndex(s)).catch(() => mounted && setError("Index status unavailable."));
    return () => { mounted = false; };
  }, []);
  async function submit(e) {
    e.preventDefault();
    if (!query.trim() || busy) return;
    setBusy(true); setError(""); setResult(null);
    try { setResult(await searchKnowledge(query.trim())); }
    catch { setError("Search unavailable. Try again when the backend is ready."); }
    finally { setBusy(false); }
  }
  return <div className="page-stack">
    <PageHeader title="Knowledge base" description="Search versioned investigation guidance and inspect the supporting passages." />
    {error && <p role="alert" className="inline-error">{error}</p>}
    {!index && !error && <p role="status">Loading knowledge index…</p>}
    {index && <section className="data-section knowledge-panel"><h3>Index status</h3>
      <dl className="detail-list">{Object.entries({
        Availability: index.state ?? (index.available ? "Available" : "Unavailable"), Backend: index.backend,
        Documents: index.documents ?? "Unavailable", Passages: index.passages ?? "Unavailable",
        Corpus: index.corpus_revision, "ATT&CK":index.attack_revision, Encoder:index.embedding_model,
        "Model revision":index.embedding_revision,"Last ingestion":index.last_ingested ?? "No verified ingestion"
      }).map(([name,value])=><div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl></section>}
    <section className="data-section knowledge-panel"><h3>Semantic search</h3>
      <form onSubmit={submit}><label className="form-field">Investigation question
        <input maxLength={2048} value={query} onChange={e=>setQuery(e.target.value)} /></label>
        <button className="button button-primary" disabled={!index?.available || !query.trim() || busy}>{busy ? "Searching…" : "Search passages"}</button></form>
      <div aria-live="polite">{result && (result.passages.length ? result.passages.map(p=><Passage key={p.id} passage={p} />) :
        <p>{result.status === "no_match" ? "No relevant passages." : "Retrieval unavailable."} {result.reason}</p>)}</div></section>
    {index?.available && <section className="data-section knowledge-panel"><h3>Source inventory</h3>
      {index.sources.map(p=><p key={p.document_id}><Source passage={p}/> · {p.source} · {p.revision}</p>)}</section>}
  </div>;
}
