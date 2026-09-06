# Microsoft Sentinel SIEM Lab

## Project Overview

This project demonstrates a hands-on Microsoft Sentinel SOC lab focused on Windows security monitoring, log collection, KQL-based threat detection, analytics rules, and investigation workflows.

The lab was built to simulate common SOC analyst activities such as monitoring failed logons, tracking account and administrator group changes, and investigating suspicious Windows security events.

## Environment

- Microsoft Azure
- Microsoft Sentinel
- Microsoft Defender
- Azure Arc
- Azure Monitor Agent (AMA)
- Data Collection Rules (DCR)
- Windows 11 Lab Machines
- Log Analytics Workspace
- Kusto Query Language (KQL)

---

## Lab Architecture and Log Collection

Windows endpoints were connected to Azure through Azure Arc and configured to send Windows Security Events to Microsoft Sentinel using Azure Monitor Agent.

### Windows Security Events via AMA

![Windows Security Events via AMA](MSVM11.png)

The Windows Security Events connector was configured to collect security logs from Windows endpoints and send them to the Sentinel workspace.

### Data Collection Rule

![Data Collection Rule](MSVM31.png)

A Data Collection Rule was configured to forward Windows Event Logs to the `soc-sentinel-workspace`.

### Log Ingestion Validation

![Security Logs in Sentinel](MSVM33.png)

Security events generated on the SOC-LAB2 endpoint were successfully ingested into Microsoft Sentinel.

---

## Security Event Monitoring

The lab focused on several important Windows Security Event IDs:

- Event ID 4624 — Successful logon
- Event ID 4625 — Failed logon
- Event ID 4720 — User account created
- Event ID 4732 — Member added to a security-enabled local group
- Event ID 4733 — Member removed from a security-enabled local group

### Failed and Successful Logons

![Failed and Successful Logons](MSVM20.png)

Microsoft Sentinel was used to review successful and failed logon activity associated with the SOC test account.

---

## KQL Threat Detection

KQL queries were created to detect repeated failed authentication attempts.

### Repeated Failed Logon Detection

![Repeated Failed Logon Detection](MS5.png)

Example detection logic:

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts=count() by Account, Computer, bin(TimeGenerated, 5m)
| where FailedAttempts >= 3
| order by FailedAttempts desc

SecurityEvent
| where EventID == 4625
| summarize FailedAttempts=count() by Account, Computer
| where FailedAttempts >= 5
| order by FailedAttempts desc

let IncidentTime = datetime(2026-09-04 00:49:38);
SecurityEvent
| where Computer == "SOC-LAB2"
| where TimeGenerated between (IncidentTime - 10m .. IncidentTime + 10m)
| where EventID in (4624, 4634, 4688, 4720, 4726, 4732, 4733)
| project TimeGenerated, EventID, Account, Activity
| sort by TimeGenerated asc

