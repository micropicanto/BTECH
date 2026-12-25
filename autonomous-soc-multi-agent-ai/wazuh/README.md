# One controlled Wazuh 4.14 manager event

Use an existing Kali manager with VirtualBox NAT and host loopback reachable at 10.0.2.2. No indexer, dashboard, SSH service or public listener is required. The Windows helper handles one event for up to 30 minutes. Use only a trusted host and VM, without other untrusted guests or local users. The host-only HTTP hop uses a single-run key. It never carries the Vercel or webhook credentials.

1. From the linked Windows repository root confirm the immutable deployment belongs to phase7-final-preview, is Ready and has no Production target. Use a Windows user-protected DPAPI file containing the existing Preview webhook credential outside Git. Start the host helper in PowerShell.

```powershell
vercel.cmd env run -- python -u autonomous-soc-multi-agent-ai/wazuh/lab_relay.py <immutable-preview-hostname> <absolute-path-to-WAZUH_WEBHOOK_TOKEN.dpapi>
```

2. Copy the printed SHA-256 digest, which is specific to this run. In Kali use the following command after substituting the digest. The one-use installer is stored privately in memory. It checks for conflicts, saves a root-only configuration backup, configures the local log, rule and custom integration, validates the manager settings and restarts only the manager. No historical log is submitted.

```bash
( set -e; umask 077; f=$(mktemp /dev/shm/soc.XXXXXX); trap 'rm -f "$f"' EXIT
curl --noproxy '*' -fsS --max-time 10 -H 'X-SOC-Lab: setup' http://10.0.2.2:18771/setup -o "$f"
echo "<digest>  $f" | sha256sum -c -
sudo /usr/bin/python3 -I "$f" )
```

3. The installer writes one harmless text marker after startup. The Wazuh manager must emit rule 110771 from /var/ossec/logs/soc-phase7.log for agent 000. The adapter accepts only that exact marker with the new run ID. It sends only the numeric event ID, time, agent ID, rule, level and run ID. The relay reconstructs the fixed synthetic log with the alias phase7-lab-server and documentation IP 192.0.2.77. No real SSH login, external IP lookup or response action is performed.

4. Compare the Kali event ID and relay output with Alerts → Raw Data, SLM, Agent Execution and the downloaded report. A synthetic marker detected by a real manager tests integration, not a real compromise. A hand-built JSON test never counts as manager verification.

The guest has two three-second delivery attempts. HTTP 202 means a sanitized receipt was saved beside the DPAPI file, not that the graph succeeded. The listener then closes. The host sends over HTTPS using the existing X-Wazuh-Token and a development OIDC identity issued by Vercel. On timeout or incomplete processing it retries once after the 75-second lease expires. For recovery only, append --resume and the exact saved receipt path to the Windows command. Never replay the manager archive. Reusing the same ID and agent preserves deduplication.

To stop collection, remove only the marked SOC phase7 lab block from /var/ossec/etc/ossec.conf, move the dedicated rule file /var/ossec/etc/rules/soc_phase7.xml outside the rules directory and restart the manager. The one-run key has no authority after the listener closes. The adapter and log can remain inactive. Do not overwrite subsequent configuration changes with an older backup.
