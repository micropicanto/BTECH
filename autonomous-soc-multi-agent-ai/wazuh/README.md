# Wazuh 4.x lab delivery

**Genuine manager delivery remains unverified.** A contract POST must include `X-SOC-Contract-Test: 1`. A badge describes authenticated workflow evidence. Possession of the webhook token cannot prove manager provenance. Compare the original Wazuh ID with the saved alert.

Use an authorized isolated Ubuntu 22.04 x86-64 VM with 4 vCPU, 8 GiB RAM and 50 GB disk. Keep the dashboard private. No privileged components are installed by this repository.

1. On a fresh approved VM use the [Wazuh all-in-one installation assistant](https://documentation.wazuh.com/current/quickstart.html). This adapter targets the 4.14 Integrator contract. For that series download `curl -fsSLO https://packages.wazuh.com/4.14/wazuh-install.sh`, review the installer, then `sudo bash ./wazuh-install.sh -a`. Keep installer credentials private. Confirm the manager monitors local sshd via the system journal or /var/log/auth.log.
2. From this directory install the adapter with `sudo install -o root -g wazuh -m 750 custom-soc /var/ossec/integrations/custom-soc`. Use LF line endings. Create a new empty file with `sudo install -o root -g wazuh -m 640 /dev/null /var/ossec/etc/soc.json` only if it does not exist. Use sudoedit to populate a JSON object with three string fields. Set `origin` to the immutable HTTPS team Preview origin without trailing slash, `token` to the matching WAZUH_WEBHOOK_TOKEN and `automation` to an authorized Vercel automation secret for the protected project. Do not put secrets in XML or arguments. Stop if protected machine access is unavailable.
3. Add this block inside an existing ossec_config in /var/ossec/etc/ossec.conf. Use a lab-only manager. This selects invalid user SSH events.

```xml
<integration>
  <name>custom-soc</name>
  <rule_id>5710</rule_id>
  <alert_format>json</alert_format>
</integration>
```

4. Restart with `sudo systemctl restart wazuh-manager`. With an existing local SSH service and verified host key, run `ssh -o BatchMode=yes -o PubkeyAuthentication=no soc-lab-nonexistent@localhost` once. Confirm the resulting rule and event ID in /var/ossec/logs/alerts/alerts.json. If the manager emits a different rule, use that actual rule ID. Do not weaken SSH controls.
5. Compare the ID in Alerts → Raw Data, agent, rule, occurrence time, ingestion, SLM status, graph trace, human review and report. A filtered event is not proof of graph execution.

The sender posts only to the configured Preview, refuses redirects and retries after 5 and 76 seconds. Allow at least 285 seconds for the wrapper if a manager-side timeout is configured. The backend has a 60-second function limit and commits triage before graph execution. On interruption, replay the original single JSON alert with `sudo -u wazuh /var/ossec/integrations/custom-soc /path/to/private-event.json` after 75 seconds. Keep the same event ID and agent name. The authenticated receipt allows failed or abandoned work to resume. There is no background queue. Reconcile delivery errors with the manager archive. Use only sanitized lab data.
