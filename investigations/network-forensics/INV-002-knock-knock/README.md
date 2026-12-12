# INV-002 — Hack The Box Knock Knock | Network Forensics, Credential Exposure & Ransomware Investigation

## Investigation Overview

Investigated the simulated compromise of Forela's internet-exposed development server through network traffic analysis, artifact recovery, and open-source intelligence (OSINT).

The investigation identified TCP port scanning, FTP password spraying, unauthorized authentication, access to a protected FTP service, and sensitive file transfers. Historical Git commits revealed exposed SSH credentials, while subsequent network traffic contained a GonnaCry ransomware archive.

| Case Information | Details |
|---|---|
| Platform | Hack The Box — Knock Knock |
| Category | Network Forensics |
| Incident Date | March 21, 2023 |
| Severity Assessment | High |
| Analyst | Masudur Rahman |
| Tools | Wireshark, TShark, Linux command-line utilities, GitHub, LibreOffice |

## Evidence Sources

- `Capture.pcap` — Network packet capture
- Recovered FTP and HTTP objects — Configuration files, internal documents, and malware archive
- GitHub — Historical source code associated with the simulated environment

## Technical Investigation

### 1. Network Reconnaissance

Reviewed IPv4 conversation statistics in Wireshark and identified unusually high traffic volume between `3.109.209.43` and `172.31.39.46`.

![Anomalous Network Conversation](screenshots/01-anomalous-network-conversation.png)

Sequential TCP SYN requests and RST/ACK responses indicated port scanning. Examining SYN/ACK responses during the initial scan identified five open TCP ports: 21, 22, 3306, 6379, and 8086.

![Sequential Port Scan](screenshots/02-sequential-port-scan.png)
![Open Port Enumeration](screenshots/03-open-port-enumeration.png)

The earliest observed scan packet was frame 76081 at 10:42:23 UTC.

![Attack Start Timestamp](screenshots/04-attack-start-timestamp.png)

### 2. FTP Password Spraying and Successful Authentication

Examined FTP traffic associated with the suspicious source and identified repeated password patterns across multiple user accounts, consistent with password spraying.

![FTP Password Spraying — First Account](screenshots/05a-ftp-password-spraying.png)
![FTP Password Spraying — Second Account](screenshots/05b-ftp-password-spraying.png)

Filtered FTP responses to distinguish successful authentication from failed attempts.

```wireshark
ftp.response.code == 230
```

Two successful logins were observed at 10:50:20 and 10:51:04 UTC. FTP stream analysis confirmed unauthorized access to the development server.

![Successful FTP Logins](screenshots/06-successful-ftp-logins.png)
![Compromised FTP Account](screenshots/07-compromised-ftp-account.png)

### 3. FTP Artifact Recovery

Identified file retrieval commands followed by successful transfer responses. Recovered `.backup` and `fetch.sh` using Wireshark's FTP-DATA object export feature.

![FTP File Retrieval](screenshots/08-ftp-file-retrieval.png)
![FTP Object Recovery](screenshots/09-ftp-object-recovery.png)

Analysis of the recovered files revealed a protected FTP service configuration and hardcoded credentials. These findings provided the next investigative lead and established additional credential exposure.

![Recovered Configuration Analysis](screenshots/10-recovered-configuration-analysis.png)

### 4. Protected FTP Service Access

Correlated the recovered configuration with subsequent network traffic. A matching port-knocking pattern was observed at 10:58:50 UTC, followed by communication with a previously protected FTP service.

![Port Knocking Evidence](screenshots/11-port-knocking-evidence.png)
![Protected FTP Authentication](screenshots/12-protected-ftp-authentication.png)

Used Wireshark's Decode As feature to interpret the nonstandard service traffic as FTP, allowing application-layer commands and responses to be examined.

![Nonstandard FTP Protocol Decoding](screenshots/13-nonstandard-ftp-protocol-decoding.png)

### 5. Sensitive File Retrieval and Artifact Analysis

Examined file retrieval commands and server responses to distinguish completed transfers from failed access attempts.

```wireshark
ftp.request.command == "RETR" || ftp.response.code == 226 || ftp.response.code == 550
```

![Sensitive File Retrieval](screenshots/14-sensitive-file-exfiltration.png)
![Protected FTP Object Recovery](screenshots/15-protected-ftp-object-recovery.png)

| Recovered Artifact | Finding |
|---|---|
| `.archived.sql` | Stored cloud account information and credentials |
| `Tasks to get Done.docx` | Internal business and hiring deadlines |
| `reminder.txt` | Executive travel and business information |
| `/etc/passwd` | Local Linux account information |
| `.reminder` | Reference to a potential source code leak |

Retrieval of `/etc/shadow` failed. Cloud account compromise was not established.

![Cloud Credential Exposure](screenshots/16-aws-credential-exposure.png)
![Sensitive Business Document](screenshots/17-sensitive-business-document.png)
![Internal Business Information](screenshots/18-internal-business-information.png)

### 6. Filesystem Analysis and OSINT

Analysis of the recovered Linux account file identified a local account associated with subsequent credential exposure. FTP directory navigation and retrieval commands were used to reconstruct the location of a hidden reminder.

![Linux Account Enumeration](screenshots/19-linux-account-enumeration.png)
![Filesystem Path Reconstruction](screenshots/20-filesystem-path-reconstruction.png)

The reminder referenced a potential GitHub information leak. Investigation of the lab-associated source code established that sensitive authentication information remained exposed in historical commits, despite being removed from the current version.

![GitHub Leak Discovery](screenshots/21-github-leak-discovery.png)
![Historical Credential Exposure](screenshots/22-git-history-credential-exposure.png)

### 7. SSH Communication

Returned to the packet capture to correlate the credential exposure with subsequent SSH activity.

```wireshark
ip.addr == 3.109.209.43 && ssh
```

Identified SSH negotiation at 11:25:42 UTC, followed by encrypted communication. The historical credential exposure provides a plausible explanation for subsequent access, but successful authentication and the credential used could not be independently verified.

![SSH Session Identification](screenshots/23-ssh-session-identification.png)

### 8. Ransomware Delivery and Identification

Examined outbound HTTP requests from the affected server following the SSH activity.

```wireshark
ip.src == 172.31.39.46 && http.request.method == "GET"
```

Identified a request for a suspicious ZIP archive associated with ransomware delivery.

![Ransomware Download Request](screenshots/24-ransomware-download-request.png)
![HTTP Request Analysis](screenshots/25-ransomware-http-request-analysis.png)

When Wireshark became unstable during HTTP stream analysis, TShark was used to recover HTTP objects from the capture.

![HTTP Artifact Recovery](screenshots/26-http-artifact-recovery.png)

Inspection of the recovered archive's README identified **GonnaCry**, a Linux ransomware project. The archive was analyzed without executing its contents. Ransomware execution and file encryption were not established.

![GonnaCry Ransomware Identification](screenshots/27-gonnacry-ransomware-identification.png)

## Attack Chain

```mermaid
flowchart TD
    A[TCP Port Scanning] --> B[FTP Password Spraying]
    B --> C[Unauthorized FTP Access]
    C --> D[Configuration and Credential Exposure]
    D --> E[Protected FTP Access]
    E --> F[Sensitive File Retrieval]
    F --> G[Historical Credential Exposure]
    G -. Suspected relationship .-> H[Subsequent SSH Communication]
    H -. Temporal association .-> I[Ransomware Archive Transfer]
```

Dashed connections represent inferred relationships rather than verified causation.

## Incident Timeline

All timestamps are UTC on March 21, 2023.

| Time | Activity |
|---|---|
| 10:42:23 | Initial TCP port scan |
| 10:50:20–10:51:04 | Successful FTP logins |
| 10:52:03–10:55:13 | Configuration and script files transferred |
| 10:58:50 | Port-knocking activity observed |
| 10:59:57 | Protected FTP session initiated |
| Following protected FTP access | Sensitive documents and Linux account information retrieved |
| 11:25:42 | Subsequent SSH negotiation observed |
| After SSH negotiation | Ransomware archive requested and recovered |

## Indicators of Compromise

| Type | Indicator | Context |
|---|---|---|
| IPv4 | `3.109.209[.]43` | Source of observed attack traffic |
| IPv4 | `172.31.39.46` | Affected development server |
| IPv4 | `13.233.179[.]35` | Archive download source |
| Filename | `Ransomware2_server.zip` | Recovered archive |
| Malware | GonnaCry | Identified from archive documentation |
| User-Agent | `Wget/1.21.2` | Associated HTTP request |

External addresses are historical, contextual indicators and are not inherently malicious.

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Discovery | Network Service Discovery | T1046 |
| Credential Access | Password Spraying | T1110.003 |
| Initial Access | Valid Accounts | T1078 |
| Credential Access | Credentials In Files | T1552.001 |
| Discovery | File and Directory Discovery | T1083 |
| Collection | Data from Local System | T1005 |
| Command and Control | Ingress Tool Transfer | T1105 |

Mappings describe observed activity or behavior consistent with the technique. SSH authentication and ransomware execution were not independently confirmed.

## Remediation Recommendations

- Isolate the affected server and preserve forensic evidence.
- Rotate exposed FTP, SSH, database, and cloud credentials.
- Replace plaintext FTP with secure file transfer and restrict administrative access.
- Remediate exposed secrets in source control and implement secret scanning.
- Review SSH authentication, cloud audit, and endpoint logs to establish the full impact.

## Detection Opportunities

| Detection | Data Source |
|---|---|
| Sequential connection attempts across numerous ports | Firewall / IDS logs |
| Repeated FTP login failures followed by success | FTP authentication logs |
| Unexpected access to restricted services | Firewall / network logs |
| Sensitive file retrieval from unusual external sources | FTP transfer logs |
| Unusual SSH activity following credential exposure | SSH authentication logs |
| Suspicious outbound archive downloads | Proxy / IDS / EDR telemetry |

## Conclusion

Correlation of network traffic, recovered files, and historical source code established unauthorized FTP access and significant sensitive data exposure. The investigation also identified subsequent SSH communication and ransomware delivery, although limited endpoint visibility prevented confirmation of authenticated SSH access, malware execution, or encryption.

---

*This investigation was conducted in an authorized Hack The Box simulated environment for defensive security training and professional development. Public evidence images should have sensitive credentials and direct malware download locations redacted.*
