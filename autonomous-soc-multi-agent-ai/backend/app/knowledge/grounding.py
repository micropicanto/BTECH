"""Resolve all references against this run. Never interpret a model-supplied URL."""
import re
from app.services.inference import redact_sensitive_data

def ground(retrieval, observation, selections=()):
    passages={p["citation_id"]:p for p in retrieval.get("passages",[])}
    claims=[]
    maps=[]
    unsupported=0
    observed=redact_sensitive_data(observation)
    for item in selections:
        p=passages.get(item.citation_id)
        if not p or item.excerpt not in p["text"] or len(item.excerpt.split())<4:
            unsupported+=1
            continue
        if p["source"]=="Project":
            # Only publish the complete, operator-reviewed action, preserving its qualifications.
            claims.append({"text":p["text"],"citation_id":p["citation_id"],"origin":"Model-selected playbook"})
        elif p.get("technique") and len(item.observation.strip())>=8 and item.observation in observed and supports_terms(p,item.observation) and supports_terms(p,observed):
            maps.append(mapping(p,item.observation,"Model proposed this link using a verbatim alert observation and a retrieved ATT&CK definition."))
    for ref,p in passages.items():
        if p["source"]=="Project" and not claims:
            claims.append({"text":p["text"],"citation_id":ref,"origin":"Retrieved playbook"})
        if p.get("technique") and not any(m["technique"]==p["technique"] for m in maps):
            match=re.search(r"(?<!\w)"+re.escape(p["title"])+r"(?!\w)",observed,re.I)
            if match and supports_terms(p,observed):
                maps.append(mapping(p,match.group(),"The submitted observation explicitly names the behavior in this retrieved definition. Verify with independent telemetry."))
    return dict(retrieval,claims=list({c["citation_id"]:c for c in claims}.values()),
                mappings=list({m["technique"]:m for m in maps}.values()),unsupported_selections=unsupported)

def supports_terms(p,observation):
    if re.search(r"\b(?:no|without evidence of|never|not observed|ruled out|hypothetical|documentation|training example|not executed|did not)\b",observation,re.I):
        return False
    patterns = {
        "T1110": r"brute force|(?:repeated|multiple|numerous|many) failed (?:ssh )?(?:logins?|passwords?|authentication)",
        "T1046": r"port scan|network service discovery",
        "T1059.001": r"powershell(?:\.exe)?\b.{0,60}\b(?:script|execution|ran|executed|started|launched|recorded|command)|(?:ran|executed|started|launched|unexpected)\s+powershell|powershell(?:\.exe)?\s+-",
        "T1053.005": r"scheduled task",
        "T1098": r"account manipulation|added to (?:administrators|sudoers)",
        "T1486": r"data encrypted for impact|files (?:were )?encrypted.*ransom",
        "T1543.003": r"(?:created|installed|modified) (?:a )?windows service",
        "T1567": r"exfiltration over web service",
    }
    pattern = patterns.get(p.get("technique"))
    return bool(pattern and re.search(pattern,observation,re.I))

def mapping(p,observation,reason):
    return dict(technique=p["technique"],name=p["title"],tactics=p["tactics"],url=p["url"],
                observation=observation,citation_id=p["citation_id"],rationale=reason,status="Possible hypothesis")
