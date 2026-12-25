# INV-003 | LogJammer — Windows Event Log Investigation

## Overview

This investigation examines suspicious activity on a Windows workstation using five offline Windows Event Log (EVTX) files from the retired Hack The Box **LogJammer** Sherlock.

The objective was to reconstruct the available activity, correlate events across multiple log sources, and document evidence of potential discovery, firewall modification, scheduled task creation, and log clearing.

This case also serves as a practical demonstration of **EvTrace**, a Windows event log investigation tool I developed with AI-assisted development to streamline offline EVTX triage, evidence correlation, and incident reporting.

![EvTrace investigation findings](screenshots/25-investigation-findings.png)

## Investigation Scope

| Attribute | Details |
| --- | --- |
| Case ID | INV-003 |
| Evidence source | Hack The Box — LogJammer (retired Sherlock) |
| Investigation type | Windows endpoint forensics |
| Host | `DESKTOP-887GK2L` |
| Account of interest | `CyberJunkie` |
| Primary activity date | March 27, 2023 (UTC) |
| Investigation tool | EvTrace 1.0.0 |
| Outcome | Sherlock completed; nine event-level findings documented |

## Evidence Collection

Five EVTX files were imported into EvTrace. The application opened the files read-only, indexed their events, and recorded SHA-256 hashes for evidence integrity tracking.

| Event log | Events |
| --- | ---: |
| Security.evtx | 115 |
| System.evtx | 2,186 |
| Powershell-Operational.evtx | 578 |
| Windows Defender-Operational.evtx | 444 |
| Windows Firewall-Firewall.evtx | 929 |
| **Total** | **4,252** |

![Imported evidence and recorded hashes](screenshots/01-evidence-import.png)

EvTrace's native investigative leads provided starting points for triage. Each relevant lead was reviewed against the original event fields rather than treated as proof of malicious activity.

![Initial investigative leads](screenshots/02-native-investigative-leads.png)

## Investigation Findings

### 1. Security event log cleared

- **Timestamp:** 14:36:45 UTC
- **Event ID:** 1102
- **Record ID:** 13020
- **Account:** `CyberJunkie`

The Security log recorded an audit log clearing event associated with the CyberJunkie account. This limited visibility into earlier activity and established an important constraint for the investigation.

![Security log clearing evidence](screenshots/23-security-log-clearing-evidence.png)

### 2. Successful interactive authentication

- **Timestamp:** 14:37:09 UTC
- **Event ID:** 4624
- **Record ID:** 13058
- **Logon type:** 2 (interactive)
- **Source address:** `127.0.0.1`
- **Logon ID:** `0x25f28`

Filtering authentication events by the CyberJunkie username identified a successful interactive logon shortly after the Security log was cleared. The account SID and logon ID were retained for correlation with other activity.

![Successful interactive logon](screenshots/04-successful-logon-evidence.png)

**Supporting evidence:** [Authentication search](screenshots/03-authentication-search.png) · [Account SID](screenshots/05-user-sid-evidence.png)

### 3. Microsoft Defender detected SharpHound

- **Timestamp:** 14:42:34 UTC
- **Event ID:** 1116
- **Record IDs:** 440, 441
- **Severity:** High
- **Archive:** `C:\Users\CyberJunkie\Downloads\SharpHound-v1.1.0.zip`

Microsoft Defender recorded two detections associated with the SharpHound executable and PowerShell script within the same archive:

- `HackTool:PowerShell/SharpHound.B`
- `HackTool:MSIL/SharpHound!MSR`

SharpHound is associated with Active Directory enumeration. Its detection establishes the presence of flagged material but does not establish that it executed or collected directory information.

![Defender SharpHound detection](screenshots/14-sharphound-detection-evidence.png)

**Supporting evidence:** [Detection search](screenshots/13-defender-detection-search.png) · [Archive and file path](screenshots/15-sharphound-file-path.png)

### 4. Defender attempted quarantine

- **Timestamp:** 14:42:48 UTC
- **Event ID:** 1117
- **Record IDs:** 443, 444
- **Action:** Quarantine
- **Error code:** `0x80508023`

EvTrace's Trace view surfaced nearby Defender events. Reviewing the original fields identified a shared detection ID linking the alerts with the remediation activity.

Both quarantine action records contained an error indicating that the threat could not be found. A successful quarantine could therefore not be confirmed.

![Defender remediation error](screenshots/18-defender-remediation-error.png)

**Supporting evidence:** [Defender event trace](screenshots/16-defender-event-trace.png) · [Quarantine action](screenshots/17-defender-quarantine-action.png)

### 5. Suspicious outbound firewall rule created

- **Timestamp:** 14:44:43 UTC
- **Event ID:** 2004
- **Record ID:** 1120
- **Rule name:** `Metasploit C2 Bypass`
- **Direction:** Outbound
- **Protocol:** TCP
- **Remote port:** 4444

Pivoting from the account's SID into the firewall log and narrowing the date range isolated the suspicious rule. Its name and configuration warranted investigation for potential command-and-control activity.

The rule's creation is confirmed; an actual C2 connection is not.

![Outbound firewall rule evidence](screenshots/07-firewall-rule-evidence.png)

**Supporting evidence:** [SID-based firewall search](screenshots/06-firewall-rule-search.png)

### 6. System audit policy modified

- **Timestamp:** 14:50:03 UTC
- **Event ID:** 4719
- **Record ID:** 13102
- **Subject:** SYSTEM (`S-1-5-18`)
- **Audit subcategory:** Other Object Access Events

The Security log recorded an audit policy modification under the SYSTEM account. The audit subcategory was identified from its recorded GUID using a reference lookup.

The event confirms a policy change, but the exact change was not established in this investigation. The available evidence does not directly attribute the change to CyberJunkie.

![Audit policy modification](screenshots/09-audit-policy-evidence.png)

**Supporting evidence:** [Audit policy search](screenshots/08-audit-policy-search.png)

### 7. Scheduled task created

- **Timestamp:** 14:51:21 UTC
- **Event ID:** 4698
- **Record ID:** 13103
- **Task name:** `\HTB-AUTOMATION`
- **Account:** `CyberJunkie`
- **Logon ID:** `0x25f28`

The task creation event contained the same logon ID as the successful interactive authentication. Inspection of its original XML revealed the configured action:

```text
C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1
```

The scheduled task represents a possible persistence mechanism. Its creation is confirmed, but malicious intent and successful execution were not established.

![Scheduled task XML and configured script](screenshots/12-scheduled-task-xml.png)

**Supporting evidence:** [Persistence event search](screenshots/10-persistence-search.png) · [Scheduled task details](screenshots/11-scheduled-task-details.png)

### 8. PowerShell file hash command recorded

- **Timestamp:** 14:58:33 UTC
- **Event ID:** 4104
- **Record ID:** 571

Reviewing PowerShell script block logging revealed the following command:

```powershell
Get-FileHash -Algorithm md5 .\Desktop\Automation-HTB.ps1
```

The command references the same script configured in the scheduled task. It requests the script's MD5 hash; it does not establish that the target script executed or reveal the resulting hash.

![PowerShell script block evidence](screenshots/20-powershell-command-evidence.png)

**Supporting evidence:** [PowerShell activity search](screenshots/19-powershell-activity-search.png)

### 9. Windows Firewall event log cleared

- **Timestamp:** 15:01:56 UTC
- **Event ID:** 104
- **Record ID:** 2186
- **Source log:** System.evtx
- **Account:** `CyberJunkie`

Review of log clearing events identified the Windows Firewall event channel being cleared approximately 17 minutes after the suspicious outbound firewall rule was created.

The sequence is consistent with possible defense evasion, although the motive behind the clearing cannot be established from the event alone.

![Windows Firewall log clearing evidence](screenshots/24-firewall-log-clearing-evidence.png)

**Supporting evidence:** [Log clearing lead](screenshots/21-log-clearing-lead.png) · [Cross-log clearing events](screenshots/22-log-clearing-correlation.png)

## Reconstructed Timeline

All timestamps are UTC on March 27, 2023.

| Time | Event ID | Observed activity |
| --- | ---: | --- |
| 14:36:45 | 1102 | Security event log cleared |
| 14:37:09 | 4624 | CyberJunkie logged on interactively |
| 14:42:34 | 1116 | Defender detected SharpHound |
| 14:42:48 | 1117 | Defender attempted quarantine; error recorded |
| 14:44:43 | 2004 | Suspicious outbound firewall rule created |
| 14:50:03 | 4719 | System audit policy modified |
| 14:51:21 | 4698 | HTB-AUTOMATION scheduled task created |
| 14:58:33 | 4104 | PowerShell file hash command recorded |
| 15:01:56 | 104 | Windows Firewall event log cleared |

## Investigation Assessment

The available records show a sequence of suspicious activity involving SharpHound detection, a firewall rule associated by name with C2, audit policy modification, scheduled task creation, and log clearing.

The findings confirm the recorded events, not a fully reconstructed compromise. SharpHound execution, successful quarantine, malicious scheduled task execution, and an active C2 connection remain unverified.

### Evidence limitations

- No Sysmon log was supplied, limiting visibility into process relationships, file activity, and network connections.
- Process creation auditing did not include command-line details.
- Event log clearing limited historical visibility.
- The contents of the scheduled PowerShell script were not established.

### Recommended follow-up

- Verify SharpHound execution and remediation status.
- Recover and review the scheduled PowerShell script.
- Examine additional endpoint and network telemetry for potential C2 activity.

## EvTrace — Practical Tool Validation

This investigation demonstrates using EvTrace to move from a folder of raw EVTX files to a documented forensic investigation.

The workflow exercised:

- Multi-file EVTX ingestion and SHA-256 evidence hashing.
- Native lead generation and cross-log search.
- Filtering by event ID, date, username, SID, and logon ID.
- Inspection of original event fields and XML.
- Event tracing, analyst-confirmed findings, and telemetry gap identification.
- Automated report generation with evidence references and a chronological timeline.

EvTrace was the primary event analysis tool. Interpretation and validation of the evidence were performed manually, supported by reference lookups and AI guidance. Hayabusa was not used for this case.

The value demonstrated here is a consolidated workflow for offline Windows log investigations; no formal time-savings benchmark was performed.

### Incident Report

[View the exported EvTrace incident report (DOCX)](reports/LogJammer-Incident-Report.docx)

The report includes the nine analyst-confirmed findings, a chronological timeline, original event references, evidence limitations, follow-up recommendations, and SHA-256 hashes of all five evidence files. EvTrace generated the report from the investigation records; finding statuses were assigned by the analyst.

![Generated incident report](screenshots/26-generated-report.png)

## Outcome

The LogJammer Sherlock was successfully completed on December 25, 2026. Nine observed findings were documented in EvTrace, along with evidence limitations and recommended follow-up actions.

![LogJammer completion](screenshots/27-sherlock-completion.png)

This investigation uses a retired training scenario, not a live production incident. The repository documents analytical work and selected evidence screenshots rather than redistributing the original challenge EVTX files.
