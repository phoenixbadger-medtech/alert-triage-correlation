# Incident Investigation Report

**Incident ID:** INC-2023-9912  
**Analyst:** Security Operations Engineer  
**Date:** 2026-05-08  
**Status:** Escalate to Tier 3 / IR  

## 1. Alert Information
- **Alert Name:** Multiple Failed Logins Followed by Success
- **Trigger Time:** 2023-10-27T08:14:20Z
- **Target Asset:** DB-PROD-01 (High Criticality)
- **Account Involved:** `svc_dbadmin`

## 2. Investigation Notes
**Initial Triage:**
The alert fired due to 5 consecutive failed logins for `svc_dbadmin` originating from an internal IP `192.168.50.15` (Developer Workstation), immediately followed by a successful logon (EventID 4624).

**Log Correlation & Timeline:**
1. **08:14:02 - 08:14:15:** Five failed login attempts (EventID 4625) recorded.
2. **08:14:20:** Successful authentication (EventID 4624) from the same source IP.
3. **08:14:25:** Sysmon EventID 1 recorded `cmd.exe /c whoami` executed by `svc_dbadmin`. This indicates enumeration following access.
4. **08:15:10:** Execution of `powershell.exe` with suspicious flags: `-ExecutionPolicy Bypass -WindowStyle Hidden -Enc`. The `-Enc` parameter suggests a base64 encoded payload.
5. **08:15:15:** Sysmon EventID 3 recorded `powershell.exe` initiating an outbound network connection to external IP `185.15.20.55` over port 443.

**Payload Analysis:**
Decoding the base64 payload from the PowerShell command revealed a script attempting to download a secondary payload into memory (indicative of a Fileless attack/Cobalt Strike beacon).

**Threat Intelligence:**
Checking the destination IP (`185.15.20.55`) against VirusTotal and internal threat intel feeds flagged it as a known malicious C2 (Command and Control) node associated with ransomware affiliates.

## 3. Conclusion
**Verdict:** TRUE POSITIVE. 
This is a confirmed compromise of the `svc_dbadmin` account leading to initial access and subsequent execution of a malicious payload on `DB-PROD-01`.

## 4. Escalation & Response
- Immediate containment required.
- Escalated to Incident Response team.
- Requesting immediate network isolation of `DB-PROD-01` and `192.168.50.15`.
- Requesting global password reset for `svc_dbadmin`.
