"""Parse observable values without resolving hosts or visiting URLs."""
import ipaddress
import os
import re
from urllib.parse import urlsplit

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = rf"(?:{LABEL}\.)+[a-z]{{2,63}}"
TOKEN = re.compile(
    rf"(?P<url>https?://[^\s<>\"']+)|(?P<email>[\w.+%-]+@{DOMAIN})|"
    rf"(?<![\w.-])(?P<hash>[a-f0-9]{{64}}|[a-f0-9]{{40}}|[a-f0-9]{{32}})(?![\w-]|\.\w)|"
    rf"(?<![\w.:])(?P<v6>(?=[a-f0-9]*:[a-f0-9]*:)[a-f0-9:.]+(?:%[\w.-]+)?)(?![\w:])|"
    rf"(?<![\w.-])(?P<v4>(?:\d{{1,3}}\.){{3}}\d{{1,3}})(?![\w]|\.\w)|"
    rf"(?<![\w.@-])(?P<domain>{DOMAIN})(?![\w-])", re.I)
SPECIAL = ("localhost","local","internal","home","arpa","test","example","invalid","onion",
           "example.com","example.org","example.net")
FILES = {"dll","exe","log","cmd","bat","pdf","doc","docx","txt","ps","sh","zip","json"}
TRANSITION = tuple(ipaddress.ip_network(x) for x in (
    "64:ff9b::/96","64:ff9b:1::/48","2002::/16","2001::/23","3fff::/20",
    "192.0.0.0/24","192.88.99.0/24"))


def public_ip(ip):
    return (ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_loopback
            or ip.is_link_local or ip.is_private or getattr(ip,"ipv4_mapped",None)
            or getattr(ip,"is_site_local",False))
            and not any(ip.version == net.version and ip in net for net in TRANSITION))


def public_domain(host):
    return (len(host) <= 253 and re.fullmatch(DOMAIN,host,re.I)
            and not any(host == name or host.endswith("."+name) for name in SPECIAL))


def approved(name, value):
    return value in {item.strip().lower() for item in os.getenv(name,"").split(",")}


def indicator(kind, raw):
    if kind in ("v4","v6"):
        ip = ipaddress.ip_address(raw.rstrip(".").split("%")[0])
        return f"IPv{ip.version}", str(ip), public_ip(ip) and "%" not in raw
    if kind == "hash":
        return {32:"MD5",40:"SHA1",64:"SHA256"}[len(raw)], raw.lower(), True
    if kind == "domain":
        host = raw.lower()
        if host.split(".")[-1] in FILES:
            return None
        return "domain",host,bool(public_domain(host) and approved("CTI_PUBLIC_DOMAINS",host))
    if kind == "url":
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").lower()
        try:
            ip = ipaddress.ip_address(host)
            safe = public_ip(ip)
            host = f"[{ip}]" if ip.version == 6 else str(ip)
        except ValueError:
            if not re.fullmatch(DOMAIN,host,re.I):
                return None
            safe = public_domain(host)
        origin = f"{parsed.scheme.lower()}://{host}/"
        # Only exact operator-approved public resources can leave the system.
        # Even an approved host never authorizes arbitrary paths or parameters.
        root = raw.lower() in (origin,origin[:-1])
        listed = {u.strip() for u in os.getenv("CTI_PUBLIC_URLS","").split(",") if u.strip()}
        if (safe and not parsed.username and not parsed.password and not parsed.port
                and not parsed.query and not parsed.fragment and raw in listed
                and re.fullmatch(r"/[a-zA-Z0-9/_.~-]*",parsed.path)):
            return "URL",raw,True
        return "URL",origin if root else origin+"[redacted]",bool(root and safe and approved("CTI_PUBLIC_ORIGINS",origin))
    return None


def extract(message):
    from app.services.inference import redact_sensitive_data
    message = redact_sensitive_data(message)
    found = {}
    for match in TOKEN.finditer(message):
        try:
            item = indicator(match.lastgroup, match.group())
        except ValueError:
            continue
        if item:
            found.setdefault(item[:2], item)
    return list(found.values())
