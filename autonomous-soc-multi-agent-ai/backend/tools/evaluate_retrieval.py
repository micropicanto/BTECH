"""Tune on development, freeze the rule, then score held-out queries once."""
import json
from itertools import product
from pathlib import Path
from statistics import mean
from time import perf_counter
from app.knowledge.retrieval import candidates, INSTRUCTION, tokens

ROOT=Path(__file__).resolve().parents[1]

def gather(cases):
    results=[]
    for case in cases:
        t=perf_counter()
        rows=candidates(case["q"])
        results.append((case,rows,1000*(perf_counter()-t)))
    return results

def measure(data,w,minimum,margin,guard):
    relevant=irrelevant=accept=wrong=top1=hits=0
    rr=recall3=0.
    for case,rows,_ in data:
        ranked=sorted([((1-w)*r["similarity"]+w*r["lexical_score"],r) for r in rows],key=lambda pair:-pair[0])
        best=ranked[0][0]
        gated=best>=minimum and best-ranked[1][0]>=margin
        if guard and (INSTRUCTION.search(case["q"]) or len(tokens(case["q"]))<2):
            gated=False
        valid=case["relevant"]
        if not valid:
            irrelevant+=1
            wrong+=gated
            continue
        relevant+=1
        accept+=gated
        credited=set()
        for index,(score,row) in enumerate(ranked[:3]):
            if not gated or score<minimum:continue
            matches=set(valid)&{row["section"],row.get("technique")}
            if matches and not credited:
                hits+=1
                top1+=index==0
                rr+=1/(index+1)
            credited.update(matches)
        recall3+=len(credited)/len(valid)
    return dict(relevant=relevant,unrelated_or_insufficient=irrelevant,hit_at_1=top1/relevant,
                hit_at_3=hits/relevant,recall_at_3=recall3/relevant,mrr_at_3=rr/relevant,
                coverage=accept/relevant,false_rejection=1-accept/relevant,
                rejection=1-wrong/irrelevant,false_acceptance=wrong/irrelevant)

def main():
    cases=json.loads((ROOT/"evaluation/rag_cases.json").read_text())
    dev=gather(cases["development"])
    grid=[]
    for w,threshold,margin in product((0,.10,.20,.35),(.18,.22,.26,.30,.34,.38,.42), (0,.01,.03)):
        m=measure(dev,w,threshold,margin,True)
        grid.append(((m["rejection"]>=.90,m["hit_at_3"]+m["rejection"],m["mrr_at_3"],m["recall_at_3"],-margin),w,threshold,margin))
    _,w,threshold,margin=max(grid)
    test=gather(cases["heldout"])
    results=dict(parameters=dict(weight=w,minimum=threshold,margin=margin),development=measure(dev,w,threshold,margin,True),
                 heldout={key:measure(test,*args) for key,args in {
                     "minilm_phase41":(0,.11734893,0,False),"tfidf_phase41":(1,.38615271,0,False),
                     "improved":(w,threshold,margin,True)}.items()},
                 candidate_latency_ms=dict(first=dev[0][2],warm_mean=mean(t for _,_,t in test),
                     warm_p95=sorted(t for _,_,t in test)[int(.95*(len(test)-1))]))
    print(json.dumps(results,indent=2))
    (ROOT/"evaluation/rag_results.json").write_text(json.dumps(results,indent=2)+"\n")

if __name__=="__main__":
    main()
