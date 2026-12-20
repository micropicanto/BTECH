import { useEffect, useState } from "react";
import { getIncidents } from "../services/api";
import { PageHeader } from "./Shell";

export function Timeline({ data }) {
  if (!data) return null;
  return <section className="case-timeline">
    <h3>Event correlation · {data.status || "possible sequence"}</h3>
    <p>{data.reason}</p>
    {data.case_id && <a href={"#/incidents?case="+data.case_id}>Open incident {data.case_id.slice(0,8)}</a>}
    {data.group_note && <p>{data.group_note}</p>}
    {data.truncated && <p>Review limited to 200 candidate events.</p>}
    <ol>{data.timeline.map(e => <li key={e.alert_id}>
      <a href={"#/investigations/"+e.alert_id}>Alert #{e.alert_id}</a> · {e.stage || e.category}
      <div>Occurred {e.occurred_at || "unknown"} · Ingested {e.ingested_at}</div>
      <div>{Object.entries(e.entities).map(([key,value]) => key+" "+value).join(" · ")}</div>
      {e.shared?.length>0 && <div>Shared {e.shared.join(", ")}</div>}
    </li>)}</ol>
    {data.excluded?.length>0 && <details><summary>Excluded candidates</summary>{data.excluded.map(e=>
      <p key={e.alert_id}>#{e.alert_id} · {e.strength} · {e.shared.join(", ")}</p>)}</details>}
  </section>;
}

export default function Incidents() {
  const [page,setPage] = useState(null);
  const [offset,setOffset] = useState(0);
  const selected = new URLSearchParams(window.location.hash.split("?")[1]).get("case");
  useEffect(() => {
    let active=true;
    getIncidents(offset,selected).then(result=>active && setPage(result))
      .catch(()=>active && setPage({error:true}));
    return ()=>{active=false;};
  },[offset,selected]);
  return <div className="page-stack">
    <PageHeader title="Incidents" description="Potential relationships requiring analyst review." />
    {selected && <a href="#/incidents">All incidents</a>}
    {!page ? <p>Loading incidents…</p> : page.error ? <p role="alert">Incident records unavailable.</p> :
      !page.items.length ? <p>No grouped incidents found.</p> : page.items.map(item=>
      <details key={item.id} className="data-section case-panel" open={Boolean(selected)}>
        <summary>{item.severity} · {item.id.slice(0,8)} · {item.timeline.length} alerts · {item.status} · {new Date(item.updated*1000).toLocaleString()}</summary>
        <Timeline data={item}/>
        {Object.entries(item.findings).map(([id,f])=><section key={id}><h3>Alert #{id} · Investigation #{f.investigation}</h3>
          <p>{f.summary}</p><p>{f.risk}</p><p>{f.recommendation}</p></section>)}
      </details>)}
    {offset>0 && <button onClick={()=>setOffset(offset-20)}>Previous</button>}
    {page?.more && <button onClick={()=>setOffset(offset+20)}>Next</button>}
  </div>;
}
