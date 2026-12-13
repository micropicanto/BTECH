# Autonomous SOC defensive investigation playbooks
Project-authored analyst guidance, revision 1.0. Synthetic training and academic use.

## Authentication failures and brute force
Compare repeated failed sign-ins, password guesses and account lockouts by identity and source. Check whether a successful login followed the failures and whether a misconfigured service used old credentials.

## Network scanning and service discovery
Review connection attempts to many ports or hosts over a short interval. Compare the source, destination range and timing with the approved vulnerability scanner inventory and maintenance schedule.

## Unexpected PowerShell execution
Review the PowerShell process ancestry, script-block logs, script signer and change ticket. Distinguish an approved administration script from unexplained shell activity; preserve the submitted command as untrusted evidence.

## Malware and endpoint detections
Correlate antivirus or endpoint protection detections with the reported file hash, quarantine event and process tree. Verify the alert with endpoint telemetry before drawing a conclusion.

## Privilege escalation and group membership
Check privileged group additions, administrator role grants, account membership history and authorizing tickets. Establish whether the beneficiary requested or approved the access.

## Persistence and recurring tasks
Compare new scheduled tasks, startup entries and services against the approved baseline. Review the creating account, registration timestamp and recurrence after sign-in or restart.

## Potential data exfiltration
Review unusually large outbound transfers, external destination ownership, file sensitivity and egress logs. Check whether an authorized export or backup explains the volume before attributing data theft.

## Ransomware and mass encryption
Correlate bulk file encryption, unexpected extension changes, unreadable documents and ransom notices with the writing process. Check approved encryption jobs and backup status. Encrypted storage alone is insufficient evidence.

## Suspicious administrative changes
Review privileged configuration changes against change-management tickets, the modifying identity and the approved maintenance window. Determine whether the action exceeded its authorization.

## Approved backups and benign administration
Match scheduled backups and routine archive uploads to the registered recovery destination, approved job identity, expected volume and change window. Preserve the benign explanation where those records agree.
