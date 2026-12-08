# Wazuh demonstration integration

The backend exposes `POST /api/integrations/wazuh/webhook`. It accepts a Wazuh alert JSON document, automatically triages it, runs the investigation agents, stores the alert and incident, and returns the verdict.

Configure a Wazuh integration command to POST the alert to:

```text
http://<backend-host>:8000/api/integrations/wazuh/webhook
```

Send the token configured in `backend/.env` as the `X-Wazuh-Token` header. Keep the endpoint private or place it behind HTTPS before using it outside a local demo.






## Test without Wazuh

From PowerShell:

```powershell
$body = @{
  rule = @{ id = "5710"; description = "Multiple SSH authentication failures"; level = 10 }
  agent = @{ id = "001"; name = "demo-endpoint" }
  full_log = "Failed SSH login for admin from 203.0.113.10"
} | ConvertTo-Json -Depth 5

Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/api/integrations/wazuh/webhook" `
  -Method Post `
  -Headers @{ "X-Wazuh-Token" = "change-this-demo-token" } `
  -ContentType "application/json" `
  -Body $body
```
