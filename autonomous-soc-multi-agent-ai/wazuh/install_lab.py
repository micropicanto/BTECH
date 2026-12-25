#!/usr/bin/python3
"""Run as root only from a hash-checked, relay-rendered installer."""
import grp
import gzip
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import time
from pathlib import Path

CONFIG = None  # filled in memory by relay
ADAPTER = None  # filled in memory by relay
BASE = Path("/var/ossec")
CONF = BASE / "etc/ossec.conf"
RULE_FILE = BASE / "etc/rules/soc_phase7.xml"
SCRIPT = BASE / "integrations/custom-soc-phase7"
CFG = BASE / "etc/soc-phase7.json"
SOURCE = BASE / "logs/soc-phase7.log"
ALERTS = BASE / "logs/alerts/alerts.json"
RULE_XML = """<group name="soc_phase7,">
  <rule id="110771" level="10">
    <match>^SOC_PHASE7_LAB </match>
    <description>Controlled SOC lab authentication simulation</description>
  </rule>
</group>
"""
BLOCK = """
  <!-- SOC phase7 lab begin -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/soc-phase7.log</location>
  </localfile>
  <integration>
    <name>custom-soc-phase7</name>
    <rule_id>110771</rule_id>
    <alert_format>json</alert_format>
  </integration>
  <!-- SOC phase7 lab end -->
"""


def put(path, data, mode):
    tmp = path.with_name(path.name + ".phase7-new")
    with tmp.open("x") as f:
        f.write(data)
    os.chown(tmp, 0, grp.getgrnam("wazuh").gr_gid)
    os.chmod(tmp, mode)
    tmp.replace(path)


def preflight():
    uuid = subprocess.check_output(["findmnt", "-nro", "UUID", "-M", str(BASE)], text=True).strip()
    if uuid != "61ffedae-8e81-4ecf-881b-0346b4af49e0":
        sys.exit("Unexpected Wazuh mount. Stopped.")
    count = 0
    for path in ALERTS.parent.rglob("*.json*"):
        if path != ALERTS and not path.name.endswith((".json.gz", ".json")):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as stream:
            count += sum(1 for line in stream if line.strip())
    print("Alert lines including rotations:", count, flush=True)
    if count < 212:
        sys.exit("Historical alert count needs review. Stopped.")
    print("Checking manager and waiting for temporary extraction archive to clear...", flush=True)
    for _ in range(90):
        if subprocess.call(["systemctl","is-active","--quiet","wazuh-manager"]):
            sys.exit("Manager not active. Stopped.")
        if not list((BASE / "tmp").glob("vd_*.tar")):
            break
        time.sleep(5)
    else:
        sys.exit("Extraction archive remains. No restart attempted.")
    if shutil.disk_usage(BASE).free < 12 * 1024**3:
        sys.exit("Insufficient working space. Stopped.")
    print("Manager active, archive cleared, storage checks passed.", flush=True)


def main():
    if not CONFIG or not ADAPTER or os.geteuid():
        sys.exit("Use the checked lab installer with sudo.")
    os.umask(0o077)
    preflight()
    before = CONF.read_text()
    if "</ossec_config>" not in before or ("custom-soc-phase7" in before and BLOCK not in before):
        sys.exit("Unexpected manager configuration. No changes applied.")
    for rule in (BASE / "etc/rules").glob("*.xml"):
        if rule != RULE_FILE and re.search(r"""id\s*=\s*['"]110771['"]""", rule.read_text()):
            sys.exit("Local rule ID conflict.")
    disabled = RULE_FILE.with_suffix(".disabled")
    for path in (RULE_FILE, SCRIPT, CFG, SOURCE, disabled):
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid != 0)):
            sys.exit("Unsafe lab path. Stopped.")
    retry = (BLOCK not in before and not RULE_FILE.exists() and disabled.is_file()
             and disabled.read_text() == RULE_XML and SCRIPT.is_file()
             and SCRIPT.read_text() == ADAPTER and CFG.is_file() and SOURCE.is_file()
             and set(json.loads(CFG.read_text())) == {"run", "key"})
    if BLOCK not in before and not retry and any(p.exists() for p in (RULE_FILE, SCRIPT, CFG, SOURCE)):
        sys.exit("Lab file conflict. Check existing installation.")
    if BLOCK in before and (RULE_FILE.read_text() != RULE_XML or SCRIPT.read_text() != ADAPTER):
        sys.exit("Lab files changed. Check before replacing.")
    if not SOURCE.exists():
        put(SOURCE, "", 0o640)
    put(RULE_FILE, RULE_XML, 0o640)
    put(SCRIPT, ADAPTER, 0o750)
    put(CFG, json.dumps(CONFIG), 0o640)
    backup = BASE / ("etc/ossec.conf.before-phase7-" + str(time.time_ns()))
    shutil.copy2(CONF, backup)
    os.chmod(backup, 0o600)
    print("Manager configuration backup:", backup, flush=True)
    try:
        if BLOCK not in before:
            CONF.write_text(before.replace("</ossec_config>", BLOCK + "</ossec_config>", 1))
        for tool in ("wazuh-analysisd", "wazuh-logcollector", "wazuh-integratord"):
            subprocess.run([str(BASE / "bin" / tool), "-t"], check=True, timeout=30)
        subprocess.run(["systemctl", "restart", "wazuh-manager"], check=True, timeout=150)
        time.sleep(6)
        status = subprocess.run([str(BASE / "bin/wazuh-control"), "status"], stdout=subprocess.PIPE, timeout=30).stdout
        if b"wazuh-integratord is running" not in status:
            raise RuntimeError("Integrator not running")
    except Exception:
        CONF.write_text(before)
        if BLOCK not in before:
            RULE_FILE.rename(disabled if not disabled.exists() else RULE_FILE.with_suffix(".disabled-" + str(time.time_ns())))
        if subprocess.call(["systemctl","is-active","--quiet","wazuh-manager"]):
            subprocess.run(["systemctl", "start", "wazuh-manager"], timeout=150)
        sys.exit("Manager check failed. Previous config restored. Check manager status.")
    # Observe only new lines for this exact simulation. The daemon performs the forwarding.
    namespace = runpy.run_path(str(SCRIPT))
    with ALERTS.open() as stream:
        stream.seek(0, 2)
        with SOURCE.open("a") as f:
            f.write(namespace["MESSAGE"] + CONFIG["run"] + "\n")
        print("Lab marker written. Waiting for Wazuh rule 110771.", flush=True)
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            line = stream.readline()
            if not line:
                time.sleep(0.5)
                continue
            if CONFIG["run"] not in line:
                continue
            event = namespace["select_event"](json.loads(line), CONFIG["run"])
            if event:
                print("Manager detected rule 110771. Event ID:", event["id"], "Run:", event["run"])
                return
    sys.exit("No matching manager event within 75 seconds. Do not send historical alerts.")


if __name__ == "__main__":
    main()
