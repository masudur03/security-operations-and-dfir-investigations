# INV-003 | LogJammer — Windows Event Log Investigation

## Overview

This investigation examines suspicious activity on a Windows workstation using five offline Windows Event Log (EVTX) files from the retired Hack The Box **LogJammer** Sherlock.

The objective was to reconstruct the available activity, correlate events across multiple log sources, and document evidence of potential discovery, firewall modification, scheduled task creation, and log clearing.

This case also serves as a practical demonstration of **EvTrace**, a Windows event log investigation tool I developed with AI-assisted development to streamline offline EVTX triage, evidence correlation, and incident reporting.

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

The questions below follow the original Sherlock assessment. Related tasks are grouped where the same event answers multiple questions. The investigation was conducted in EvTrace by selecting relevant event IDs, applying search filters, inspecting original fields, and pivoting between evidence sources.

All event timestamps below are in UTC on March 27, 2023 unless otherwise stated.

### Task 1 — Identify the first successful logon

> When did the cyberjunkie user first successfully log into his computer? (UTC)

**Investigative approach**

I began by looking for authentication activity associated with the account rather than searching every Security event individually.

In EvTrace Explorer, I applied the following filters:

| Filter | Value |
| --- | --- |
| Search | `cyberjunkie` |
| Search field | All fields |
| Event IDs | `4624, 4625, 4648, 4672` |
| File | All files |

![Authentication event search](screenshots/03-authentication-search.png)

The search returned six events, including successful logons and explicit credential usage. I focused on Event ID 4624 and examined the earliest retained successful logon for the account.

![Original successful logon fields](screenshots/04-successful-logon-evidence.png)

The relevant event (Security record **13058**) recorded:

| Field | Value |
| --- | --- |
| Time | 14:37:09.879 |
| TargetUserName | `CyberJunkie` |
| LogonType | `2` (interactive) |
| IpAddress | `127.0.0.1` |
| TargetLogonId | `0x25f28` |

I retained the username and logon ID for later correlation. This was the earliest successful logon visible in the supplied Security log, not necessarily the account's first-ever logon.

**Answer:** `27/03/2023 14:37:09`

### Tasks 2–3 — Investigate firewall rule creation

> **Task 2:** The user tampered with firewall settings on the system. Analyze the firewall event logs to find out the Name of the firewall rule added?
>
> **Task 3:** Whats the direction of the firewall rule?

**Investigative approach**

I initially searched the Windows Firewall log for the username `cyberjunkie`. This returned earlier Firefox-related rules dated March 23, rather than the activity of interest on March 27.

Reviewing a firewall record showed that the modifying user was represented by a SID. A username-only search could therefore miss relevant records.

I returned to the successful logon event from Task 1 and located its `TargetUserSid` field:

```text
S-1-5-21-3393683511-3463148672-371912004-1001
```

![Account SID recovered from Event 4624](screenshots/05-user-sid-evidence.png)

Using that SID, I searched for firewall rule creation events and narrowed the results to the incident date.

| Filter | Value |
| --- | --- |
| Search | CyberJunkie's SID |
| Event ID | `2004` |
| File | Windows Firewall-Firewall.evtx |
| From | `2023-03-27` |

![SID-based firewall rule search](screenshots/06-firewall-rule-search.png)

This isolated a single firewall rule creation event at **14:44:43.415** (record **1120**). Opening its original fields revealed the rule configuration.

![Firewall rule name, direction and remote port](screenshots/07-firewall-rule-evidence.png)

| Field | Recorded value |
| --- | --- |
| RuleName | `Metasploit C2 Bypass` |
| Direction | `2` (outbound) |
| Protocol | `6` (TCP) |
| RemotePorts | `4444` |
| Active | `1` |

The rule name and destination port are suspicious in context. However, the creation of the rule does not prove that command-and-control traffic occurred.

**Task 2 answer:** `Metasploit C2 Bypass`

**Task 3 answer:** `Outbound`

### Task 4 — Identify the modified audit policy

> The user changed audit policy of the computer. Whats the Subcategory of this changed policy?

**Investigative approach**

To locate changes to Windows auditing, I filtered the Security log for Event ID 4719.

| Filter | Value |
| --- | --- |
| Event ID | `4719` |
| File | Security.evtx |

![Audit policy modification search](screenshots/08-audit-policy-search.png)

The search returned one event at **14:50:03.721** (record **13102**). Its original fields contained a numeric subcategory identifier and a GUID instead of a descriptive subcategory name.

![Original audit policy fields](screenshots/09-audit-policy-evidence.png)

| Field | Recorded value |
| --- | --- |
| SubjectUserSid | `S-1-5-18` (SYSTEM) |
| SubcategoryId | `%%12804` |
| SubcategoryGuid | `{0cce9227-69ae-11d9-bed3-505054503030}` |
| AuditPolicyChanges | `%%8449` |

I used a Windows audit-policy reference lookup to resolve the subcategory GUID. The resulting subcategory was **Other Object Access Events**.

The event was recorded under SYSTEM, so it establishes a policy modification but does not directly identify CyberJunkie as the person responsible. The exact change represented by the raw AuditPolicyChanges value was not established.

**Answer:** `Other Object Access Events`

### Tasks 5–7 — Analyze scheduled task creation

> **Task 5:** The user "cyberjunkie" created a scheduled task. Whats the name of this task?
>
> **Task 6:** Whats the full path of the file which was scheduled for the task?
>
> **Task 7:** What are the arguments of the command?

**Investigative approach**

I searched across relevant event IDs for potential persistence activity associated with the user, rather than limiting the initial search to scheduled tasks alone.

| Filter | Value |
| --- | --- |
| Search | `cyberjunkie` |
| Event IDs | `12, 13, 14, 4697, 4698, 7045` |
| File | All files |

![Persistence-related event search](screenshots/10-persistence-search.png)

The results contained a scheduled task creation event (Event ID 4698) at **14:51:21.481** (Security record **13103**).

Opening the original fields revealed the task name, subject account, and logon ID.

![Scheduled task original fields](screenshots/11-scheduled-task-details.png)

| Field | Value |
| --- | --- |
| TaskName | `\HTB-AUTOMATION` |
| SubjectUserName | `CyberJunkie` |
| SubjectLogonId | `0x25f28` |

The logon ID matched the successful interactive logon from Task 1, connecting the scheduled task creation to that logon session.

To identify the scheduled file and its arguments, I opened the **Original XML** tab and inspected the action defined in the embedded TaskContent XML.

![Scheduled task action in original XML](screenshots/12-scheduled-task-xml.png)

The XML recorded the following command and arguments:

```xml
<Command>C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1</Command>
<Arguments>-A cyberjunkie@hackthebox.eu</Arguments>
```

The task's creation and configuration are confirmed. This evidence does not establish whether it executed successfully or whether the script was malicious.

**Task 5 answer:** `HTB-AUTOMATION`

**Task 6 answer:** `C:\Users\CyberJunkie\Desktop\Automation-HTB.ps1`

**Task 7 answer:** `-A cyberjunkie@hackthebox.eu`

### Tasks 8–9 — Identify the detected tool and its file path

> **Task 8:** The antivirus running on the system identified a threat and performed actions on it. Which tool was identified as malware by antivirus?
>
> **Task 9:** Whats the full path of the malware which raised the alert?

**Investigative approach**

To find Microsoft Defender detections during the incident, I filtered for its threat detection event ID and narrowed the search to March 27.

| Filter | Value |
| --- | --- |
| Event ID | `1116` |
| From | `2023-03-27` |
| File | All files |

![Defender threat detection search](screenshots/13-defender-detection-search.png)

The results contained two detections at **14:42:34** (Defender records **440** and **441**), associated with two SharpHound threat signatures:

- `HackTool:MSIL/SharpHound!MSR`
- `HackTool:PowerShell/SharpHound.B`

I reviewed the original threat name and severity fields rather than relying solely on EvTrace's displayed event label.

![SharpHound threat name and severity](screenshots/14-sharphound-detection-evidence.png)

To locate the source file, I inspected the `Path` field in the detection record. The field identified an archive in the CyberJunkie Downloads directory and the executable contained within it.

![Defender detection path](screenshots/15-sharphound-file-path.png)

Both detections concerned material in the same ZIP archive. The recorded execution status was unknown, so the presence of SharpHound does not prove that it was successfully run or used to collect Active Directory information.

**Task 8 answer:** `Sharphound`

**Task 9 answer:** `C:\Users\CyberJunkie\Downloads\SharpHound-v1.1.0.zip`

### Task 10 — Determine Defender's remediation action

> What action was taken by the antivirus?

**Investigative approach**

Instead of starting another broad search, I opened the SharpHound detection in EvTrace's **Trace** view to examine events occurring around the detection.

![Tracing the SharpHound detection](screenshots/16-defender-event-trace.png)

The view surfaced another Event 1116 and two Event 1117 records within the same short time window. These were presented as time-based matches, so I manually compared their original fields and detection ID rather than assuming that temporal proximity proved a connection.

The Event 1117 records (443 and 444) occurred at **14:42:48**, around 14 seconds after detection.

![Defender quarantine action](screenshots/17-defender-quarantine-action.png)

The `Action Name` field recorded **Quarantine**. I also checked the error code in both remediation records.

![Defender remediation error code](screenshots/18-defender-remediation-error.png)

| Field | Value |
| --- | --- |
| Action Name | `Quarantine` |
| Action ID | `2` |
| Error Code | `0x80508023` |

The error description indicated the threat could not be found. Therefore, quarantine was the recorded action, but successful remediation was not confirmed.

**Answer:** `Quarantine`

### Task 11 — Recover the PowerShell command

> The user used Powershell to execute commands. What command was executed by the user?

**Investigative approach**

I searched for PowerShell module logging and script block logging events within the incident date.

| Filter | Value |
| --- | --- |
| Event IDs | `4103, 4104` |
| From | `2023-03-27` |
| File | All files |

An initial username search was too restrictive for locating the desired script block. Removing the keyword while retaining the event ID and date filters returned 14 relevant events.

![PowerShell module and script block search](screenshots/19-powershell-activity-search.png)

I focused on Event ID 4104, because the `ScriptBlockText` field records PowerShell script block content. Among the results was a command referencing the same script identified in the scheduled task.

![Original PowerShell script block](screenshots/20-powershell-command-evidence.png)

The command appeared at **14:58:33.364** (PowerShell record **571**).

**Answer:**

```powershell
Get-FileHash -Algorithm md5 .\Desktop\Automation-HTB.ps1
```

The command requests an MD5 hash of the scheduled PowerShell script. It does not prove that Automation-HTB.ps1 itself was executed, nor does the record show the resulting hash.

### Task 12 — Determine which event log was cleared

> We suspect the user deleted some event logs. Which Event log file was cleared?

**Investigative approach**

I returned to EvTrace's native investigative leads and selected the log clearing lead.

![Native log clearing lead](screenshots/21-log-clearing-lead.png)

Using **Show in Explorer**, I reviewed the underlying log clearing records across the indexed evidence, including Event IDs 1102 and 104.

![Cross-log clearing events](screenshots/22-log-clearing-correlation.png)

The results included historical Sysmon log clearing events, the Security audit log clearing event, and a later firewall log clearing event.

The Security log clearing at **14:36:45.307** (Event ID 1102, Security record **13020**) was a relevant finding in its own right. It was attributed to CyberJunkie and explained why earlier Security events were unavailable.

![Security audit log clearing](screenshots/23-security-log-clearing-evidence.png)

However, it was not the expected answer to this Sherlock question. I inspected the later Event ID 104 at **15:01:56.515** (System record **2186**).

![Original firewall log clearing fields](screenshots/24-firewall-log-clearing-evidence.png)

The `UserData/LogFileCleared/Channel` field identified the cleared event channel, and the username field identified CyberJunkie.

The firewall log was cleared approximately 17 minutes after the suspicious firewall rule was created. This is consistent with possible defense evasion; the user's motive is not established by the event alone.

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

All 12 LogJammer Sherlock tasks were successfully completed on December 25, 2026. Nine observed findings were documented in EvTrace, along with evidence limitations and recommended follow-up actions.

![LogJammer completion](screenshots/27-sherlock-completion.png)

This investigation uses a retired training scenario, not a live production incident. The repository documents analytical work and selected evidence screenshots rather than redistributing the original challenge EVTX files.
