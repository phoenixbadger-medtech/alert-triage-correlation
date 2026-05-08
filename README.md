# SIEM Alert Triage & Correlation Lab

## Objective
Simulate the daily workflow of a SOC Analyst investigating a high-severity SIEM alert. The scenario involves a potential brute-force attack followed by suspicious PowerShell activity on a critical Windows database server (`DB-PROD-01`). The goal is to correlate telemetry, validate if the alert is a true positive, and write an investigation report.

## Environment Setup
1. **Prerequisites**: Basic understanding of Splunk SPL, Sysmon Event IDs (Event ID 1: Process Creation, Event ID 3: Network Connection).
2. **Execution**:
   - Review the `data/sysmon_alerts.csv` to understand the raw telemetry triggering the alerts.
   - Analyze the SPL queries in `queries/splunk_queries.spl` used to correlate authentication failures with process creation.
   - Read the final `reports/investigation_report.md` to understand the triage workflow and findings.

## Investigation Workflow
1. **Alert Trigger**: Rule `Multiple Failed Logins Followed by Success` fired for user `svc_dbadmin`.
2. **Data Enrichment**: Correlated Windows Security Event 4625 (Failed Login) with Event 4624 (Successful Login) and Sysmon Event ID 1 (Process Creation).
3. **Hunting**: Discovered that immediately following the successful login, a heavily obfuscated PowerShell command was executed, making an outbound network connection to an unknown external IP.
4. **Triage Decision**: Escalated to Incident Response as a **True Positive** (Likely credential compromise and initial access payload execution).

## Findings & Risk Analysis
- **Impact**: Attacker gained administrative access to a production database server.
- **Risk Level**: CRITICAL (Confidentiality and Integrity of fintech database at risk).
- **Attacker Tactics**: Initial Access (Valid Accounts), Execution (PowerShell), Command and Control.

## Remediation Recommendations
- **Immediate**: Isolate `DB-PROD-01` from the network. Disable the `svc_dbadmin` account and reset credentials.
- **Mid-term**: Implement restricting Logon Hours and Workstations for service accounts.
- **Long-term**: Deploy EDR to auto-block obfuscated PowerShell execution on database servers.

## Interview Talking Points
- *“I created this lab to demonstrate my ability to look past a single alert. By correlating Windows Security events with Sysmon process creation logs, I was able to build a timeline of the attack from initial brute-force to the execution of a malicious payload.”*
- *“When analyzing the PowerShell execution, I didn't just see 'PowerShell.exe'; I extracted the command line arguments and identified the `-enc` flag, which is a classic indicator of Base64 obfuscation used in malicious frameworks.”*

## ATS-Friendly CV Bullet Points
- Conducted complex SIEM log correlation across Windows Security and Sysmon telemetry to triage and investigate high-severity security alerts.
- Analyzed and decoded obfuscated PowerShell payloads to identify Command & Control (C2) infrastructure and document attacker tactics (MITRE ATT&CK).
- Produced comprehensive incident investigation reports, distinguishing false positives from true positives and outlining actionable remediation steps.
