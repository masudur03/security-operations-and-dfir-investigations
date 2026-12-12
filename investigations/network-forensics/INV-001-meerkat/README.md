\# INV-001 — Meerkat: Web Application Compromise \& SSH Persistence



\## Investigation Overview



Investigated a suspected compromise of Forela's business management platform through IDS alert analysis, network traffic analysis, and open-source intelligence (OSINT).



The investigation identified credential stuffing, unauthorized authentication, web application exploitation associated with CVE-2022-25237, remote command activity, and an attempted SSH key-based persistence mechanism.



| Case Information | Details |

|---|---|

| Platform | Hack The Box — Meerkat |

| Category | Network Forensics |

| Incident Date | January 19, 2023 |

| Severity Assessment | High |

| Analyst | Masudur Rahman |

| Tools | Wireshark, TShark, jq, Wayback Machine |



\## Evidence Sources



\- `meerkat.pcap` — Network packet capture

\- `meerkat-alerts.json` — IDS alert records

\- Wayback Machine — Archived attacker-hosted content



\## Technical Investigation



\### 1. IDS Alert Triage



Aggregated IDS alert signatures using jq to identify suspicious activity and establish investigative priorities.



```bash

jq -r '.\[].alert.signature' meerkat-alerts.json | sort | uniq -c | sort -nr

```



| Alert Signature | Count |

|---|---:|

| Python Requests User-Agent | 134 |

| Default User Login Attempt | 59 |

| Bonitasoft Authorization Bypass | 12 |

| Successful Default User Login Attempt | 4 |

| Authorization Bypass and RCE Upload | 4 |



Multiple related Bonitasoft exploitation signatures provided the primary investigative lead.



!\[IDS Alert Triage](screenshots/01-alert-triage.png)



\### 2. Application Identification



Filtered HTTP traffic in Wireshark to corroborate the IDS findings.



```wireshark

http contains "bonita"

```



Identified the Bonitasoft application running on `172.31.6.44:8080` and repeated authentication requests originating from `156.146.62.213`.



!\[Application Identification](screenshots/02-application-identification.png)



\### 3. Credential Stuffing



HTTP stream analysis revealed repeated login attempts using different username and password combinations, including default application credentials and employee accounts.



The Python Requests User-Agent, recurring login requests, and HTTP 401 responses supported the assessment of automated credential stuffing.



TShark was used to extract decoded HTTP form values and identify unique credential submissions.



!\[Credential Stuffing](screenshots/03-credential-stuffing.png)



\### 4. Successful Authentication



Filtered HTTP responses associated with the authentication endpoint to exclude failed login attempts.



```wireshark

http.request.full\_uri contains "loginservice" \&\& http.response.code \&\& http.response.code != 401

```



Identified four HTTP 204 responses associated with two suspicious external IP addresses.



!\[Successful Authentication](screenshots/04-successful-authentication.png)



Further HTTP stream analysis revealed successful authentication using a Forela employee account. The issuance of a session identifier and API token provided strong evidence of account compromise.



!\[Account Compromise](screenshots/05-account-compromise.png)



\### 5. Web Application Exploitation



Identified suspicious API requests containing path modifications consistent with CVE-2022-25237, a Bonitasoft authorization bypass vulnerability.



The application returned HTTP 200 responses to the suspicious requests.



!\[Authorization Bypass](screenshots/06-authorization-bypass.png)



HTTP stream analysis revealed the transmission of a suspicious archive named `rce\_api\_extension.zip`, corroborating the IDS alerts associated with remote code execution.



!\[RCE Archive Upload](screenshots/07-rce-upload.png)



\### 6. Remote Command Activity



Identified a remote command requesting the download of externally hosted content from `pastes.io`.



DNS analysis revealed that the affected server subsequently resolved the domain to `66.29.132.145`.



Correlation of the API request, DNS activity, and HTTP response provided strong evidence consistent with remote command execution.



!\[Remote Command Execution](screenshots/08-remote-command-execution.png)



\### 7. SSH Persistence



Recovered a historical Bash script through the Wayback Machine that was associated with the external paste resource.



The script was designed to append an externally hosted SSH public key to the Ubuntu user's authorized keys file.



This behavior was mapped to MITRE ATT\&CK T1098.004 — SSH Authorized Keys.



Successful modification of the file and subsequent SSH authentication could not be independently verified.



!\[SSH Persistence](screenshots/09-ssh-persistence.png)



\## Attack Chain



```mermaid

flowchart TD

&#x20;   A\[Credential Stuffing] --> B\[Account Compromise]

&#x20;   B --> C\[API Authorization Bypass]

&#x20;   C --> D\[Suspicious Archive Upload]

&#x20;   D --> E\[Remote Command Activity]

&#x20;   E --> F\[External Payload Staging]

&#x20;   F --> G\[SSH Persistence Attempt]

```



\## Incident Timeline



Timestamps are relative to the beginning of the packet capture.



| Time | Packet | Activity |

|---|---:|---|

| 100.890s | 2134 | Application access |

| 116.943s | 2158 | Authentication attempt |

| 333.372s | 2903 | Successful authentication |

| 333.716s | 2918 | Suspicious archive upload |

| 547.356s | 3553 | Successful authentication from second external host |

| 562.041s | 3652 | Remote download command |

| 562.078s | 3653 | External DNS query |

| 562.625s | 3675 | Application response following command request |



\## Indicators of Compromise



| Type | Indicator | Context |

|---|---|---|

| IPv4 | `156.146.62.213` | Credential attacks and exploitation |

| IPv4 | `138.199.59.221` | Exploitation and remote command activity |

| Domain | `pastes.io` | External payload staging |

| IPv4 | `66.29.132.145` | Resolved staging domain address |

| Filename | `rce\_api\_extension.zip` | Suspicious uploaded archive |



The external domain and its resolved IP address are contextual indicators and are not inherently malicious.



\## MITRE ATT\&CK Mapping



| Tactic | Technique | ID |

|---|---|---|

| Credential Access | Credential Stuffing | T1110.004 |

| Initial Access | Valid Accounts | T1078 |

| Initial Access | Exploit Public-Facing Application | T1190 |

| Execution | Unix Shell | T1059.004 |

| Command and Control | Ingress Tool Transfer | T1105 |

| Persistence | SSH Authorized Keys | T1098.004 |



Execution, tool transfer, and persistence mappings include attempted or inferred behavior rather than independently verified host-level outcomes.



\## Remediation Recommendations



\- Isolate the affected server and preserve forensic evidence.

\- Reset compromised credentials and invalidate active sessions.

\- Remediate CVE-2022-25237.

\- Remove unauthorized application extensions.

\- Audit SSH authorized keys and authentication logs.

\- Implement stronger authentication and outbound traffic controls.



\## Detection Opportunities



| Detection | Data Source |

|---|---|

| Repeated login failures followed by successful authentication | Application logs |

| Suspicious API path modifications | IDS / HTTP logs |

| Unexpected application archive uploads | Web application logs |

| Web application processes spawning shells | EDR / Linux audit logs |

| Unauthorized SSH key modifications | File integrity monitoring |



\## Conclusion



Correlation of IDS alerts, HTTP traffic, DNS activity, and historical OSINT established strong evidence of unauthorized application access and exploitation.



The investigation also identified an intended SSH key-based persistence mechanism. Limited endpoint visibility prevented confirmation of successful persistence and the full extent of host-level impact.



\---



\*This investigation was conducted in an authorized Hack The Box simulated environment for defensive security training and professional development.\*

