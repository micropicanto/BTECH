import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.services import cti
from app.services.assessment import assessment
from app.services.indicators import extract


def test_privacy_and_validation(monkeypatch):
    monkeypatch.setenv("CTI_PUBLIC_ORIGINS","https://www.iana.org/")
    src = ("8.8.8.8 8.8.8.8. [2606:4700:4700::1111] 127.0.0.1 224.0.0.1 192.0.2.2 "
           "::ffff:127.0.0.1 3fff::1 fe80::1%eth0 fd12::123 999.1.1.1 "
           "https://www.iana.org/ https://www.iana.org/private?token=private-value "
           "mitre.org " + "a"*64 + " password=" + "b"*64)
    items = extract(src)
    allowed = {value for _,value,ok in items if ok}
    assert allowed == {"8.8.8.8","2606:4700:4700::1111","https://www.iana.org/","a"*64}
    assert "private-value" not in repr(items) and "b"*64 not in repr(items)
    assert ("domain","mitre.org",False) in items


@pytest.mark.parametrize("status,body,expected",[
    (200,{"data":{"attributes":{"last_analysis_stats":{"malicious":1,"suspicious":0}}}},"reported"),
    (200,{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"undetected":4}}}},"no_detections"),
    (404,{"error":{"code":"NotFoundError"}},"unknown"),(429,{},"rate_limited"),(403,{},"unavailable")])
def test_vt_read_only(monkeypatch,status,body,expected):
    def get(url,headers,**options):
        assert url=="https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
        assert headers=={"x-apikey":"test"} and not options["follow_redirects"]
        return httpx.Response(status,json=body,request=httpx.Request("GET",url))
    monkeypatch.setattr(httpx,"get",get)
    assert cti.read_provider("VirusTotal","IPv4","8.8.8.8","test")[0]==expected


def test_shared_cache_quota_and_expiry(tmp_path,monkeypatch):
    engine=create_engine("sqlite:///"+str(tmp_path/"cache.db"))
    cti.Cache.__table__.create(engine)
    cti.Budget.__table__.create(engine)
    monkeypatch.setattr(cti,"engine",engine)
    monkeypatch.setenv("CTI_DAILY_LIMIT","1")
    calls=[]
    def get(url,params,headers,**kwargs):
        assert params["ipAddress"]=="8.8.8.8" and headers["Key"]=="test"
        calls.append(url)
        return httpx.Response(200,json={"data":{"ipAddress":"8.8.8.8","abuseConfidenceScore":0,
            "totalReports":0}},request=httpx.Request("GET",url))
    monkeypatch.setattr(httpx,"get",get)
    args=("AbuseIPDB","IPv4","8.8.8.8","test")
    assert cti.lookup(*args)["status"]=="no_detections"
    assert cti.lookup(*args)["cached"]
    with Session(engine) as db,db.begin():
        db.query(cti.Cache).update({"expires":0})
    assert cti.lookup(*args)["status"]=="rate_limited"
    assert len(calls)==1


def test_assessment_separates_ransomware_evidence_from_transfer_triage():
    result=assessment("Many files were encrypted and a ransom note appeared.",None,"Review transfer logs")
    assert "encryption" in result["recommendation"] and "transfer" not in result["recommendation"]


@pytest.mark.parametrize("length,kind",[(32,"MD5"),(40,"SHA1"),(64,"SHA256")])
def test_hash_at_end_of_sentence(length,kind):
    value = "a"*length
    assert extract(f"Recorded file hash {value}.") == [(kind,value,True)]
