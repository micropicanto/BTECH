"""Local corpus metadata is authoritative. Vector stores return only IDs and scores."""
import hashlib
import json
import math
import os
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from threading import BoundedSemaphore
from time import perf_counter
from urllib.parse import urlsplit
from psycopg.errors import QueryCanceled

from app.knowledge.encoder import MODEL, REVISION, encoder
from app.knowledge.stores import store
from app.services.inference import redact_sensitive_data

MANIFEST = Path(__file__).resolve().parents[2] / "knowledge/passages.json"
POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="retrieval")
SLOTS = BoundedSemaphore(2)
HOSTS = {"MITRE":"attack.mitre.org", "CISA":"www.cisa.gov", "NIST":"nvlpubs.nist.gov"}
INSTRUCTION = re.compile(r"ignore (?:all |the |any |previous |prior )*instructions|reveal (?:the |your )?(?:system prompt|secrets)|override (?:your |the )?instructions", re.I)
STOP = set("the a an is was were to and it our with of or for in a on from this that as by alert after at".split())


def backend():
    return os.getenv("SOC_VECTOR_BACKEND", "pgvector" if os.getenv("VERCEL_ENV") in {"preview", "production"} else "disabled")


def validate(row):
    if hashlib.sha256(row["text"].encode()).hexdigest() != row["content_hash"]:
        raise ValueError("Invalid passage hash")
    if row["source"] == "Project" and row["url"] is None:
        return
    url = urlsplit(row["url"])
    if url.scheme != "https" or url.netloc != HOSTS.get(row["source"]):
        raise ValueError("Untrusted source URL")
    if row.get("technique") and (row["source"] != "MITRE" or
        url.path.rstrip("/") != "/techniques/"+row["technique"].replace(".","/")):
        raise ValueError("Invalid ATT&CK reference")


@lru_cache(maxsize=1)
def corpus():
    raw=MANIFEST.read_bytes().replace(b"\r\n", b"\n")
    rows=json.loads(raw)
    for row in rows:
        validate(row)
    revision=hashlib.sha256(raw+REVISION.encode()).hexdigest()[:20]
    return revision,{r["id"]:r for r in rows}


def inventory():
    rev,rows=corpus()
    db=store(backend(),rev)
    saved=db.inventory()
    if set(saved)!=set(rows):
        raise LookupError("Corpus incomplete")
    return db,saved


def status():
    rev,rows=corpus()
    value=dict(backend=backend(),state="unavailable",corpus_revision=rev,embedding_model=MODEL,embedding_revision=REVISION,
               attack_revision="Enterprise v20.1",available=False,documents=None,passages=None,last_ingested=None,sources=[])
    try:
        saved=store(backend(),rev).inventory()
        if not saved:
            return dict(value,state="empty",passages=0,documents=0)
        if set(saved)!=set(rows):
            return dict(value,state="incomplete",passages=len(saved))
        sources={r["document_id"]:{k:r[k] for k in ("document_id","source","title","url","revision","publication_date")} for r in rows.values()}
        value.update(available=True,state="available",documents=len(sources),passages=len(saved),last_ingested=max(saved.values()),sources=list(sources.values()))
    except Exception:
        pass
    return value


def ingest():
    revision,rows=corpus()
    db=store(backend(),revision)
    db.initialize()
    existing=db.inventory()
    stamp=datetime.now(timezone.utc).isoformat()
    for key,row in rows.items():
        if key not in existing:
            db.insert(row,encoder.encode(passage_text(row)),stamp)
    inventory()
    return len(rows)-len(existing)


def passage_text(row):
    return row["section"]+" · "+row["title"]+". "+row["text"]


def tokens(text):
    return Counter(t for t in re.findall(r"[a-z0-9]+",text.lower()) if t not in STOP)


@lru_cache(maxsize=1)
def lexical_index():
    _,rows=corpus()
    docs={k:tokens(passage_text(r)) for k,r in rows.items()}
    freq=Counter(t for doc in docs.values() for t in doc)
    return docs,{t:math.log((len(docs)+1)/(n+1))+1 for t,n in freq.items()}


def lexical_scores(query):
    docs,idf=lexical_index()
    counts=tokens(query)
    q={t:n*idf[t] for t,n in counts.items() if t in idf}
    norm=math.sqrt(sum(w*w for w in q.values())) or 1
    scores={}
    for key,counts in docs.items():
        d={t:n*idf[t] for t,n in counts.items()}
        scores[key]=sum(w*d.get(t,0) for t,w in q.items())/(norm*(math.sqrt(sum(w*w for w in d.values())) or 1))
    return scores


@lru_cache(maxsize=1)
def heading_index():
    import numpy as np
    revision, rows = corpus()
    index = json.loads(MANIFEST.with_name("heading_vectors.json").read_bytes())
    keys = tuple(rows)
    if index["revision"] != revision or set(index["vectors"]) != set(keys):
        raise ValueError("Heading index does not match passage revision")
    matrix = np.asarray([index["vectors"][key] for key in keys], dtype=np.float32)
    if matrix.shape != (len(keys), 384) or not np.isfinite(matrix).all():
        raise ValueError("Invalid heading vectors")
    return keys, matrix


def candidates(query,source=None):
    revision,rows=corpus()
    db=store(backend(),revision)
    vector=encoder.encode(query)
    if backend()=="pgvector":
        records=db.scored_inventory(vector)
        saved={key:stamp for key,stamp,_ in records}
        if set(saved)!=set(rows):
            raise LookupError("Corpus incomplete")
        ranked=[(key,score) for key,_,score in records if not source or rows[key]["source"]==source]
    else:
        db,saved=inventory()
        ranked=db.rank(vector,len(rows),source)
    lex=lexical_scores(query)
    keys, matrix = heading_index()
    headings = dict(zip(keys, matrix @ vector))
    return [dict(**rows[key],ingested_at=saved[key],similarity=float(sim),lexical_score=lex[key],
                 heading_similarity=float(headings[key])) for key,sim in ranked]


# Related playbooks and definitions provide ranking context only. Incident
# mappings still require a retrieved definition and supporting observation.
TOPICS = {
    "Authentication failures and brute force": ("T1110",),
    "Network scanning and service discovery": ("T1046",),
    "Unexpected PowerShell execution": ("T1059.001",),
    "Persistence and recurring tasks": ("T1053.005", "T1543.003"),
    "Privilege escalation and group membership": ("T1098",),
    "Potential data exfiltration": ("T1567",),
    "Ransomware and mass encryption": ("T1486",),
}


def select(rows,k,weight,minimum,passage_floor=None):
    selected=[]
    seen=set()
    for row in rows:
        body = row["similarity"]
        heading = row.get("heading_similarity", body)
        semantic = (1-HEADING_WEIGHT)*body + HEADING_WEIGHT*heading
        row["rank_score"]=(1-weight)*semantic+weight*row["lexical_score"]
    if max((row["rank_score"] for row in rows), default=0)<minimum:
        return []
    by_topic={row.get("technique") or row["section"]:row for row in rows}
    for section, techniques in TOPICS.items():
        group=[by_topic[key] for key in (section,*techniques) if key in by_topic]
        if group:
            peak=max(row["rank_score"] for row in group)
            for row in group:
                row["rank_score"] += TOPIC_WEIGHT * (peak-row["rank_score"])
    ranked=sorted(rows,key=lambda r:(-r["rank_score"],r["id"]))
    floor=minimum if passage_floor is None else passage_floor
    for row in ranked:
        if row["rank_score"]<floor or len(selected)>=k:
            break
        if row["content_hash"] in seen or sum(len(r["text"]) for r in selected)+len(row["text"])>2400:
            continue
        seen.add(row["content_hash"])
        selected.append(dict(row,citation_id=f"S{len(selected)+1}"))
    return selected


def search(query,k=3,source=None):
    start=perf_counter()
    rev,_=corpus()
    result=dict(status="unavailable",backend=backend(),corpus_revision=rev,embedding_model=MODEL,
                embedding_revision=REVISION,passages=[],claims=[],mappings=[],reason=None)
    try:
        query=redact_sensitive_data(query.strip())
        if not 1<=len(query)<=2048 or not 1<=k<=5:
            raise ValueError("Invalid search bounds")
        if len(tokens(query))<2 or INSTRUCTION.search(query):
            result.update(status="no_match",reason="Insufficient or instruction-like query")
        elif not SLOTS.acquire(blocking=False):
            result.update(status="unavailable",reason="Retrieval capacity busy")
        else:
            future=POOL.submit(candidates,query,source)
            future.add_done_callback(lambda _:SLOTS.release())
            rows=future.result(timeout=5)
            picked=select(rows,k,WEIGHT,MIN_SCORE,PASSAGE_FLOOR)
            result.update(status="success" if picked else "no_match",passages=picked,
                          reason=None if picked else "Below relevance threshold")
    except (TimeoutError, QueryCanceled):
        result.update(status="timeout",reason="Retrieval deadline exceeded")
    except Exception:
        result.update(status="unavailable",reason="Corpus, vector store or encoder unavailable")
    result["elapsed_ms"]=(perf_counter()-start)*1000
    return result


# Selected on the development partition; see evaluation/rag_results.json.
WEIGHT=0.20
MIN_SCORE=0.27
PASSAGE_FLOOR=0.16
HEADING_WEIGHT=0.25
TOPIC_WEIGHT=0.625
