"""Rebuild the reviewable manifest from pinned public artifacts. Run from backend."""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ATTACK_SHA = "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7"
ARTIFACTS = {
    "stix.json": ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/" + ATTACK_SHA + "/enterprise-attack/enterprise-attack-20.1.json", "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"),
    "cisa-official.pdf": ("https://www.cisa.gov/sites/default/files/2023-01/federal_government_cybersecurity_incident_and_vulnerability_response_playbooks_508c_5.pdf","0c04113d5c3f6ff089a976c449632d4bbefca7a202c14aaf506858ae5cae51bc"),
    "nist-official.pdf": ("https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf","e5593d6bb85daecec7e8d9549400c7b3473bcc3f06e469c82218073afa7fba2d"),
}

def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()

def build(directory):
    from pypdf import PdfReader
    from tokenizers import Tokenizer
    tokenizer=Tokenizer.from_file(str(ROOT/"models/minilm/tokenizer.json"))
    for file, (_, checksum) in ARTIFACTS.items():
        if hashlib.sha256((directory/file).read_bytes()).hexdigest() != checksum:
            raise ValueError(f"Unexpected source revision for {file}")
    result = []
    def add(doc, source, title, url, revision, published, section, text, **metadata):
        row=dict(document_id=doc, source=source, title=title, url=url, revision=revision,
                 publication_date=published, section=section, text=text, content_hash=digest(text), **metadata)
        offsets=tokenizer.encode(text,add_special_tokens=False).offsets
        for begin in range(0,len(offsets),180):
            end=min(begin+180,len(offsets))
            chunk=text[offsets[begin][0]:offsets[end-1][1]]
            result.append(dict(row,text=chunk,content_hash=digest(chunk),
                id=doc+"-"+digest(section+"\n"+chunk)[:16]))
    selected={"T1110","T1046","T1059.001","T1098","T1053.005","T1486","T1567","T1543.003"}
    for obj in json.loads((directory/"stix.json").read_text(encoding="utf8"))["objects"]:
        if obj["type"]!="attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref=next((r for r in obj["external_references"] if r["source_name"]=="mitre-attack"),{})
        tid=ref.get("external_id")
        if tid in selected:
            # Use the opening definition; omit procedure examples and external instructions.
            text=re.split(r"(?<=\.)\s+",obj["description"].strip(),maxsplit=1)[0]
            add(tid,"MITRE",obj["name"],ref["url"],"Enterprise v20.1",obj["created"][:10],"Technique definition",text,
                technique=tid, tactics=[x["phase_name"] for x in obj["kill_chain_phases"]],
                stix_id=obj["id"],modified=obj["modified"])
    if {r["technique"] for r in result}!=selected:
        raise ValueError("Selected ATT&CK inventory incomplete")
    for file,doc,source,title,rev,date,page,start in [
        ("cisa-official.pdf","cisa-ir","CISA","Federal Government Cybersecurity Incident and Vulnerability Response Playbooks","November 2021","2021-11",10,"Collect and preserve data for incident verification"),
        ("nist-official.pdf","nist-ir","NIST","Incident Response Recommendations and Considerations for Cybersecurity Risk Management","SP 800-61 Rev. 3","2025-04",37,"Collect and retain evidence from an incident")]:
        text=" ".join(PdfReader(directory/file).pages[page-1].extract_text().split())
        offset=text.index(start)
        excerpt=text[offset:text.index(".",offset)+1]
        add(doc,source,title,ARTIFACTS[file][0]+"#page="+str(page),rev,date,"Evidence preservation · PDF page "+str(page),excerpt)
    playbook=(ROOT/"knowledge/playbooks.md").read_text(encoding="utf8")
    for section in playbook.split("\n## ")[1:]:
        heading,body=section.strip().split("\n",1)
        add("soc-playbook","Project","Autonomous SOC defensive investigation playbooks",
            None,"1.0",None,heading,body.strip())
    return sorted(result,key=lambda r:r["id"])

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("artifacts",type=Path)
    args=parser.parse_args()
    rows=build(args.artifacts)
    (ROOT/"knowledge/passages.json").write_text(json.dumps(rows,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print("Verified passages:",len(rows))
