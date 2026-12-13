"""Integration check for an explicitly isolated store; never pointed at production."""
import json
from app.knowledge import retrieval as r
from app.knowledge.stores import store

def main():
    print("New passages:",r.ingest())
    store.cache_clear()
    assert r.ingest()==0
    src=r.status()
    assert src["available"] and src["passages"]==20
    result=r.search("Repeated password guesses caused multiple failed logins and account lockouts")
    assert result["status"]=="success",result["reason"]
    assert result["passages"][0]["id"] in r.corpus()[1]
    filtered=r.search("PowerShell script execution detected",5,"MITRE")
    assert filtered["passages"] and all(p["source"]=="MITRE" for p in filtered["passages"])
    print(json.dumps(dict(backend=src["backend"],revision=src["corpus_revision"],count=src["passages"],
        result=result["passages"][0]["section"],milliseconds=result["elapsed_ms"])))

if __name__=="__main__":
    main()
