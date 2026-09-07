# Microsoft Sentinel SIEM Lab

## Project Overview

This project demonstrates a hands-on Microsoft Sentinel SOC lab focused on Windows security monitoring, log collection, KQL-based threat detection, and investigation of Windows security events, with analytics rule functionality explored as part of the lab.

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

### Windows Security Events via AMA

![Windows Security Events via AMA](MSVM11.png)

The Windows Security Events connector was configured to collect Windows security logs and send them to Microsoft Sentinel.

### Data Collection Rule

![Data Collection Rule](MSVM31.png)

A Data Collection Rule was configured to forward Windows Event Logs to the Sentinel workspace.

### Log Ingestion Validation

![Security Logs in Sentinel](MSVM33.png)

Security events generated on the SOC lab endpoint were successfully ingested into Microsoft Sentinel.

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

Microsoft Sentinel was used to review both successful and failed authentication activity.

---

## KQL Threat Detection

### Repeated Failed Logon Detection

![Repeated Failed Logon Detection](MS5.png)
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts=count() by Account, Computer
| where FailedAttempts >= 5
| order by FailedAttempts desc

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts=count() by Account, Computer, bin(TimeGenerated, 5m)
| where FailedAttempts >= 3
| order by FailedAttempts desc
let IncidentTime = datetime(2026-09-04 00:49:38);

SecurityEvent
| where Computer == "SOC-LAB2"
| where TimeGenerated between (IncidentTime - 10m .. IncidentTime + 10m)
| where EventID in (4624, 4634, 4688, 4720, 4726, 4732, 4733)
| project TimeGenerated, EventID, Account, Activity
| sort by TimeGenerated asc
```

## Lab Evidence and Screenshots

The following screenshots document the main stages of the Microsoft Sentinel SIEM lab, from endpoint onboarding and log collection to security monitoring and threat investigation.

### 1. Microsoft Sentinel Environment

![Microsoft Sentinel Environment](MS5.png)

*Microsoft Sentinel environment used for the SOC lab and security monitoring activities.*

---

### 2. Windows Endpoint / Azure Integration

![Windows Endpoint Integration](MSVM11.png)

*Windows lab endpoint configuration used to establish the connection between the local lab environment and Microsoft Azure.*

---

### 3. Azure Arc Connected Machine

![Azure Arc Connected Machine](MSVM19.png)

*Windows endpoint successfully onboarded and managed through Azure Arc.*

---

### 4. Log Collection Configuration

![Log Collection Configuration](MSVM20.png)

*Azure monitoring configuration used to collect Windows security telemetry from the lab endpoint.*

---

### 5. Microsoft Sentinel Security Events

![Microsoft Sentinel Security Events](MSVM31.png)

*Windows Security Events successfully ingested into the Log Analytics / Microsoft Sentinel environment.*

---

### 6. SOC Security Monitoring

![SOC Security Monitoring](MSVM33.png)

*Security event monitoring performed in Microsoft Sentinel to identify authentication and account-related activity.*

---

### 7. KQL Investigation

![KQL Investigation](MSVM40.png)

*Kusto Query Language (KQL) used to investigate Windows security events and analyze activity generated from the SOC-LAB2 endpoint.*

---

### 8. Threat Detection and Investigation Results

![Threat Detection Investigation](MSVM48.png)

*Investigation results demonstrating the use of Microsoft Sentinel and KQL to identify and analyze suspicious Windows security activity.*

---

## Skills Demonstrated

Through this project, I gained hands-on experience with:

* Microsoft Sentinel SIEM
* Microsoft Azure
* Azure Arc
* Azure Monitor Agent (AMA)
* Data Collection Rules (DCR)
* Log Analytics Workspace
* Windows Security Event monitoring
* Kusto Query Language (KQL)
* Failed logon detection
* User account activity monitoring
* Local administrator group monitoring
* Security event investigation
* Basic SOC analyst investigation workflow

## Key Learning Outcomes

This lab demonstrated how a SOC analyst can collect endpoint security logs, validate log ingestion, query security telemetry, identify suspicious authentication activity, and investigate Windows security events using Microsoft Sentinel.

The project also provided practical experience with common Windows Event IDs such as `4624`, `4625`, `4720`, `4732`, and `4733`.

## Future Improvements

Future versions of this lab may include:

* Additional Microsoft Sentinel Analytics Rules
* Automated incident creation
* Incident investigation and entity mapping
* Microsoft Defender integration
* Automated response using playbooks
* Additional attack simulations and detection scenarios

## Challenges and Limitations

During the lab, some Microsoft Sentinel Analytics functionality did not respond consistently in the Azure portal.

The project therefore focused on validating log ingestion, investigating Windows Security Events, and developing KQL-based detection logic.

The analytics and automated incident-generation portion can be expanded in a future version of the lab
## Project Status

✅ Core Microsoft Sentinel SIEM lab completed.

The current project demonstrates log collection, security event monitoring, KQL threat detection, and investigation workflows. Additional SOC automation and advanced analytics capabilities may be added as the lab is expanded.

## Conclusion

This project provided hands-on experience with Microsoft Sentinel, Windows Security Event monitoring, Azure Monitor Agent, Data Collection Rules, Log Analytics, and KQL-based threat detection.

The lab demonstrates a basic SOC workflow:

Endpoint → Windows Security Logs → Microsoft Sentinel → KQL Detection → Investigation

This project will continue to evolve as additional analytics, automation, and incident-response capabilities are added.
