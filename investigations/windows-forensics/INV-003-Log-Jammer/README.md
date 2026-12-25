# INV-003 | LogJammer — Windows Event Log Investigation

## Overview

This investigation examines suspicious activity on a Windows workstation using five offline Windows Event Log (EVTX) files from the retired Hack The Box **LogJammer** Sherlock.

The objective was to reconstruct the available activity, correlate events across multiple log sources, and document evidence of potential discovery, firewall modification, scheduled task creation, and log clearing.

The investigation was conducted using **[EvTrace](https://github.com/masudur03/EvTrace)**, a Windows event log investigation tool I developed with AI assistance.

![EvTrace investigation findings](screenshots/25-investigation-findings.png)

## Sherlock Scenario

> You have been presented with the opportunity to work as a junior DFIR consultant for a big consultancy. However, they have provided a technical assessment for you to complete. The consultancy Forela-Security would like to gauge your knowledge of Windows Event Log Analysis. Please analyse and report back on the questions they have asked.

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
| Outcome | 12/12 tasks completed; nine event-level findings documented |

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

## Investigation Walkthrough

Related Sherlock questions are grouped by their supporting evidence. Each section documents the search criteria, relevant event fields, analysis, and answers.

All event timestamps below are in UTC on March 27, 2023 unless otherwise stated.

### Task 1 — Identify the first successful logon

> When did the cyberjunkie user first successfully log into his computer? (UTC)

**Investigative approach**

Authentication events were identified in Explorer using EvTrace’s **Authentication** event ID preset, combined with the CyberJunkie username.

| Filter | Value |
| --- | --- |
| Search | `cyberjunkie` |
| Search field | All fields |
| Event ID preset | Authentication |
| Event IDs | `4624, 4625, 4648, 4672` |
| File | All files |

![Authentication event search](screenshots/03-authentication-search.png)

The search returned six authentication events. Event ID 4624 identified the earliest retained successful logon for the account.

<img src="screenshots/04-successful-logon-evidence.png" alt="Original successful logon fields" width="660">

The relevant event (Security record **13058**) recorded:

| Field | Value |
| --- | --- |
| Time | 14:37:09.879 |
| TargetUserName | `CyberJunkie` |
| LogonType | `2` (interactive) |
| IpAddress | `127.0.0.1` |
| TargetLogonId | `0x25f28` |

The username and logon ID provided identifiers for subsequent correlation. This was the earliest successful logon in the supplied Security log.

**Answer:** `27/03/2023 14:37:09`

### Tasks 2–3 — Investigate firewall rule creation

> **Task 2:** The user tampered with firewall settings on the system. Analyze the firewall event logs to find out the Name of the firewall rule added?
>
> **Task 3:** Whats the direction of the firewall rule?

**Investigative approach**

Firewall rule creation was investigated using Event ID 2004 and the account SID, obtained from the `TargetUserSid` field of the successful logon in Task 1:

```text
S-1-5-21-3393683511-3463148672-371912004-1001
```

<img src="screenshots/05-user-sid-evidence.png" alt="Account SID recovered from Event 4624" width="660">

The SID was used to filter firewall rule creation events on the incident date.

| Filter | Value |
| --- | --- |
| Search | CyberJunkie's SID |
| Event ID | `2004` |
| File | Windows Firewall-Firewall.evtx |
| From | `2023-03-27` |

![SID-based firewall rule search](screenshots/06-firewall-rule-search.png)

The search isolated Event ID 2004 at **14:44:43.415** (record **1120**). The original fields identified the rule configuration.

<img src="screenshots/07-firewall-rule-evidence.png" alt="Firewall rule name, direction and remote port" width="660">

| Field | Recorded value |
| --- | --- |
| RuleName | `Metasploit C2 Bypass` |
| Direction | `2` (outbound) |
| Protocol | `6` (TCP) |
| RemotePorts | `4444` |
| Active | `1` |

The rule suggests potential C2 activity; an actual connection was not established.

**Task 2 answer:** `Metasploit C2 Bypass`

**Task 3 answer:** `Outbound`

### Task 4 — Identify the modified audit policy

> The user changed audit policy of the computer. Whats the Subcategory of this changed policy?

**Investigative approach**

Audit policy changes were identified by filtering the Security log for Event ID 4719.

| Filter | Value |
| --- | --- |
| Event ID | `4719` |
| File | Security.evtx |

![Audit policy modification search](screenshots/08-audit-policy-search.png)

The search returned one event at **14:50:03.721** (record **13102**). The original fields recorded the subcategory ID and GUID.

<img src="screenshots/09-audit-policy-evidence.png" alt="Original audit policy fields" width="660">

| Field | Recorded value |
| --- | --- |
| SubjectUserSid | `S-1-5-18` (SYSTEM) |
| SubcategoryId | `%%12804` |
| SubcategoryGuid | `{0cce9227-69ae-11d9-bed3-505054503030}` |
| AuditPolicyChanges | `%%8449` |

A Windows audit policy reference lookup resolved the GUID to **Other Object Access Events**.

The change was recorded under SYSTEM. Direct attribution to CyberJunkie and the exact audit setting change remain unverified.

**Answer:** `Other Object Access Events`

### Tasks 5–7 — Analyze scheduled task creation

> **Task 5:** The user "cyberjunkie" created a scheduled task. Whats the name of this task?
>
> **Task 6:** Whats the full path of the file which was scheduled for the task?
>
> **Task 7:** What are the arguments of the command?

**Investigative approach**

Potential persistence activity was investigated using EvTrace’s **Persistence** event ID preset and the CyberJunkie username.

| Filter | Value |
| --- | --- |
| Search | `cyberjunkie` |
| Event ID preset | Persistence |
| Event IDs | `12, 13, 14, 4697, 4698, 7045` |
| File | All files |

![Persistence-related event search](screenshots/10-persistence-search.png)

Event ID 4698 at **14:51:21.481** (Security record **13103**) identified the scheduled task name, subject account, and logon ID.

<img src="screenshots/11-scheduled-task-details.png" alt="Scheduled task original fields" width="660">

| Field | Value |
| --- | --- |
| TaskName | `\HTB-AUTOMATION` |
| SubjectUserName | `CyberJunkie` |
| SubjectLogonId | `0x25f28` |

The logon ID matched the successful interactive logon from Task 1, connecting the scheduled task creation to that logon session.

The scheduled action and its arguments were identified by examining the embedded TaskContent in the **Original XML** tab.

<img src="screenshots/12-scheduled-task-xml.png" alt="Scheduled task action in original XML" width="660">

The XML recorded the following command and arguments:

```xml
<Command>C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1</Command>
<Arguments>-A cyberjunkie@hackthebox.eu</Arguments>
```

Task creation was confirmed; execution and malicious intent were not established.

**Task 5 answer:** `HTB-AUTOMATION`

**Task 6 answer:** `C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1`

**Task 7 answer:** `-A cyberjunkie@hackthebox.eu`

### Tasks 8–9 — Identify the detected tool and its file path

> **Task 8:** The antivirus running on the system identified a threat and performed actions on it. Which tool was identified as malware by antivirus?
>
> **Task 9:** Whats the full path of the malware which raised the alert?

**Investigative approach**

Microsoft Defender threat detections were identified using Event ID 1116 and the incident date.

| Filter | Value |
| --- | --- |
| Event ID | `1116` |
| From | `2023-03-27` |
| File | All files |

![Defender threat detection search](screenshots/13-defender-detection-search.png)

The results contained two detections at **14:42:34** (Defender records **440** and **441**), associated with two SharpHound threat signatures:

- `HackTool:MSIL/SharpHound!MSR`
- `HackTool:PowerShell/SharpHound.B`

<img src="screenshots/14-sharphound-detection-evidence.png" alt="SharpHound threat name and severity" width="660">

The original `Path` field identified the ZIP archive in the account's Downloads directory and the executable contained within it.

<img src="screenshots/15-sharphound-file-path.png" alt="Defender detection path" width="660">

Both detections referenced the same archive. SharpHound execution and Active Directory enumeration remain unconfirmed.

**Task 8 answer:** `Sharphound`

**Task 9 answer:** `C:\Users\CyberJunkie\Downloads\SharpHound-v1.1.0.zip`

### Task 10 — Determine Defender's remediation action

> What action was taken by the antivirus?

**Investigative approach**

The SharpHound detection was opened in **Trace** to identify nearby Defender remediation events.

![Tracing the SharpHound detection](screenshots/16-defender-event-trace.png)

The Trace view surfaced two Event ID 1117 records. Their original fields and detection ID were compared with the detection event to validate the relationship.

The Event 1117 records (443 and 444) occurred at **14:42:48**, around 14 seconds after detection.

<img src="screenshots/17-defender-quarantine-action.png" alt="Defender quarantine action" width="660">

The `Action Name` field recorded **Quarantine**. Both remediation records contained the same error code.

<img src="screenshots/18-defender-remediation-error.png" alt="Defender remediation error code" width="660">

| Field | Value |
| --- | --- |
| Action Name | `Quarantine` |
| Action ID | `2` |
| Error Code | `0x80508023` |

The error indicates that the threat could not be found. Successful quarantine was not confirmed.

**Answer:** `Quarantine`

### Task 11 — Recover the PowerShell command

> The user used Powershell to execute commands. What command was executed by the user?

**Investigative approach**

PowerShell module and script block logging events were filtered by the incident date.

| Filter | Value |
| --- | --- |
| Event IDs | `4103, 4104` |
| From | `2023-03-27` |
| File | All files |

The search returned 14 events.

![PowerShell module and script block search](screenshots/19-powershell-activity-search.png)

Event ID 4104 was examined for its `ScriptBlockText` field, revealing a command referencing the script from Tasks 5–7.

<img src="screenshots/20-powershell-command-evidence.png" alt="Original PowerShell script block" width="660">

The command appeared at **14:58:33.364** (PowerShell record **571**).

**Answer:**

```powershell
Get-FileHash -Algorithm md5 .\Desktop\Automation-HTB.ps1
```

This command requests the file's MD5 hash, not execution of the script. The resulting hash was not recorded in this event.

### Task 12 — Determine which event log was cleared

> We suspect the user deleted some event logs. Which Event log file was cleared?

**Investigative approach**

The log clearing lead in EvTrace was selected to identify event log clearing activity.

![Native log clearing lead](screenshots/21-log-clearing-lead.png)

**Show in Explorer** displayed the underlying log clearing records, including Event IDs 1102 and 104.

![Cross-log clearing events](screenshots/22-log-clearing-correlation.png)

Event ID 1102 at **14:36:45.307** (Security record **13020**) also confirmed that CyberJunkie cleared the Security log, limiting earlier visibility.

<img src="screenshots/23-security-log-clearing-evidence.png" alt="Security audit log clearing" width="660">

Event ID 104 at **15:01:56.515** (System record **2186**) identified the Windows Firewall log clearing.

<img src="screenshots/24-firewall-log-clearing-evidence.png" alt="Original firewall log clearing fields" width="660">

The `UserData/LogFileCleared/Channel` field identified the cleared event channel, and the username field identified CyberJunkie.

The firewall log was cleared approximately 17 minutes after the rule creation, consistent with possible defense evasion.

**Answer:** `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`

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

## Investigation Tooling

EvTrace 1.0.0 was used for offline EVTX ingestion, event filtering, evidence correlation, and report generation. Findings were validated against original event data with reference lookups and AI guidance. Hayabusa was not used.

### Incident Report

[View the exported EvTrace incident report (DOCX)](reports/LogJammer-Incident-Report.docx)

The report includes the nine analyst-confirmed findings, a chronological timeline, original event references, evidence limitations, follow-up recommendations, and SHA-256 hashes of all five evidence files. EvTrace generated the report from the investigation records; finding statuses were assigned by the analyst.

<img src="screenshots/26-generated-report.png" alt="Generated incident report" width="720">

## Outcome

All 12 LogJammer Sherlock tasks were successfully completed on December 25, 2026. Nine observed findings were documented in EvTrace, along with evidence limitations and recommended follow-up actions.

<img src="screenshots/27-sherlock-completion.png" alt="LogJammer completion" width="720">

This investigation uses a retired training scenario, not a live production incident. The repository documents analytical work and selected evidence screenshots rather than redistributing the original challenge EVTX files.
