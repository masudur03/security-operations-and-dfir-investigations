# INV-002 | Knock Knock — Network Forensics & OSINT

## Executive Summary

This investigation examines a simulated compromise of Forela's internet-exposed development server in the Hack The Box Knock Knock Sherlock. Analysis of the supplied packet capture revealed network reconnaissance, FTP password spraying, successful authentication, sensitive file transfers, and access to a protected FTP service. Recovered artifacts led to a public Git repository containing historical SSH credentials. Subsequent encrypted SSH traffic and the recovery of a GonnaCry ransomware archive indicated potential further compromise.

The investigation combined packet analysis, file recovery, filesystem reconstruction, OSINT, and static malware identification. Successful FTP access and sensitive file transfers were confirmed; SSH authentication, ransomware execution, and file encryption could not be independently verified from the available evidence.

| Investigation details | Value |
|---|---|
| Platform | Hack The Box Sherlock — Knock Knock |
| Incident date | March 21, 2023 (UTC) |
| Evidence | `Capture.pcap` and recovered artifacts |
| Tools | Wireshark, TShark, Linux command-line utilities, GitHub, LibreOffice |
| Focus | Network forensics, credential exposure, OSINT, malware identification |
| Status | Investigation completed |

## Investigation Methodology

### 1. Reconnaissance and service discovery

I began by reviewing IPv4 conversation statistics in Wireshark. One conversation stood out: `3.109.209.43` communicated with `172.31.39.46` across 134,231 total packets, with 65,740 packets visible under the active filter.

Filtering on the suspicious IP revealed rapid, sequential TCP SYN requests and RST/ACK responses, consistent with port scanning. The earliest observed scan packet was frame 76081 at 10:42:23 UTC. I then isolated SYN/ACK responses from the victim to identify open ports during the initial scan.

```wireshark
ip.addr == 3.109.209.43
```

```wireshark
ip.dst == 3.109.209.43 && ip.src == 172.31.39.46 && tcp.flags.syn == 1 && tcp.flags.ack == 1
```

**Open TCP ports identified:** 21, 22, 3306, 6379, and 8086.

![Anomalous IPv4 conversation](screenshots/01-anomalous-network-conversation.png)
![Open ports identified through SYN/ACK responses](screenshots/03-open-port-enumeration.png)

<details>
<summary>Additional reconnaissance evidence</summary>

![Sequential TCP port scan](screenshots/02-sequential-port-scan.png)
![Initial scan timestamp](screenshots/04-attack-start-timestamp.png)

</details>

### 2. FTP credential attack and initial access

I filtered FTP traffic originating from the suspicious IP and observed repeated seasonal password attempts against `alonzo.spire` and `tony.shephard`. The repeated password patterns across accounts were consistent with password spraying.

```wireshark
ip.src == 3.109.209.43 && ftp
```

To distinguish attempts from successful access, I filtered for FTP response code `230`. Two successful logins appeared at 10:50:20 and 10:51:04 UTC. Following TCP stream 77842 confirmed successful authentication as `tony.shephard` on a vsFTPd 3.0.5 service.

```wireshark
ip.dst == 3.109.209.43 && ftp.response.code == 230
```

![Successful FTP authentication responses](screenshots/06-successful-ftp-logins.png)

<details>
<summary>Credential attack and session evidence</summary>

![Password attempts against Alonzo](screenshots/05a-ftp-password-spraying.png)
![Password attempts against Tony](screenshots/05b-ftp-password-spraying.png)
![Successful Tony FTP session](screenshots/07-compromised-ftp-account.png)

</details>

### 3. FTP artifact recovery and configuration analysis

The reconstructed FTP session revealed `RETR` commands for `.backup` and `fetch.sh`, followed by `226 Transfer complete` responses. Using **File → Export Objects → FTP-DATA**, I recovered both files for offline analysis.

```wireshark
ip.addr == 3.109.209.43 && ftp-data
```

| Artifact | Finding |
|---|---|
| `.backup` | Port-knocking configuration, firewall access rule, and hardcoded FTP credentials |
| `fetch.sh` | Database connection information and hardcoded database credentials |

The backup configuration provided the next investigative lead: a protected FTP service on TCP port 24456. The database credentials represented additional exposure, but database compromise was not established.

![Recovered FTP objects](screenshots/09-ftp-object-recovery.png)
![Recovered configuration and script analysis](screenshots/10-recovered-configuration-analysis.png)

<details>
<summary>FTP transfer evidence</summary>

![FTP retrieval and completion responses](screenshots/08-ftp-file-retrieval.png)

</details>

### 4. Port knocking and protected FTP access

I correlated the recovered configuration with subsequent TCP SYN traffic. At 10:58:50 UTC, the attacker sent packets matching the configured knock sequence in the correct order and within the configured timeout. This differed from the earlier sequential scan.

A subsequent connection to TCP port 24456 was observed. Following stream 77913 confirmed successful FTP authentication as `abdullah.yasin`, using credentials consistent with the recovered backup file.

Because FTP was running on a nonstandard port, I used Wireshark's **Decode As** feature to interpret TCP port 24456 as FTP. This made the commands, responses, and additional file transfers available for analysis.

![Port-knocking traffic correlation](screenshots/11-port-knocking-evidence.png)
![Protected FTP authentication](screenshots/12-protected-ftp-authentication.png)

<details>
<summary>Protocol decoding evidence</summary>

![Manual FTP protocol decoding](screenshots/13-nonstandard-ftp-protocol-decoding.png)

</details>

### 5. Sensitive data exposure and filesystem analysis

I isolated retrieval commands and transfer responses in the protected FTP session to determine which files were accessed and which attempts failed.

```wireshark
tcp.stream == 77913 && (ftp.request.command == "RETR" || ftp.response.code == 226 || ftp.response.code == 550)
```

![Sensitive file retrieval and failed access attempts](screenshots/14-sensitive-file-exfiltration.png)

| Recovered artifact | Security significance |
|---|---|
| `.archived.sql` | AWS account identifiers and stored passwords |
| `Tasks to get Done.docx` | Internal project and hiring deadlines |
| `reminder.txt` | Internal business expansion and executive travel information |
| `/etc/passwd` | Local account and login shell information |
| `whoami` | Retrieved Linux executable; execution not established |
| `.reminder` | Reference to a potential GitHub information leak |

The attacker also attempted to retrieve `/etc/shadow`, but the server returned `550 Failed to open file`. This was recorded as a failed attempt, not successful credential extraction.

Inspecting the recovered `/etc/passwd` file identified the local account `cyberjunkie`. Reviewing FTP directory navigation and retrieval commands established the location of the hidden reminder as `/opt/reminders/.reminder`.

<details>
<summary>Recovered artifacts and filesystem evidence</summary>

![Recovered protected FTP objects](screenshots/15-protected-ftp-object-recovery.png)
![SQL archive containing sensitive account information](screenshots/16-aws-credential-exposure.png)
![Recovered internal business document](screenshots/17-sensitive-business-document.png)
![Recovered internal business reminder](screenshots/18-internal-business-information.png)
![Linux account enumeration](screenshots/19-linux-account-enumeration.png)
![FTP directory path reconstruction](screenshots/20-filesystem-path-reconstruction.png)

</details>

### 6. OSINT and historical credential exposure

The recovered `.reminder` file referenced sensitive information potentially leaked through GitHub. I investigated the scenario-associated `forela-dev` repository and identified an Ansible playbook, `internal-dev.yaml`, referencing the same `cyberjunkie` account found in `/etc/passwd`.

The current file referenced an SSH password variable but did not contain its value. Reviewing historical commits revealed that a hardcoded password had previously been removed from the playbook but remained visible in Git history.

![Recovered reminder referencing a GitHub leak](screenshots/21-github-leak-discovery.png)
![Historical commit demonstrating credential exposure](screenshots/22-git-history-credential-exposure.png)

I returned to the PCAP and filtered for SSH traffic associated with the attacker.

```wireshark
ip.addr == 3.109.209.43 && ssh
```

At 11:25:42 UTC, the client and server exchanged OpenSSH banners and negotiated an encrypted SSH session. Subsequent encrypted traffic was consistent with continued communication. The exposed credential provides a plausible explanation for access, but the encrypted capture does not independently establish successful authentication or the password used.

![Subsequent SSH negotiation and encrypted communication](screenshots/23-ssh-session-identification.png)

### 7. Ransomware delivery and identification

To investigate activity following SSH negotiation, I examined outbound HTTP requests from the victim. Frame 213543 contained a GET request for `Ransomware2_server.zip` to `13.233.179.35`, using the user agent `Wget/1.21.2`.

```wireshark
ip.src == 172.31.39.46 && http.request.method == "GET"
```

The HTTP request details identified the download source. Because following the HTTP stream caused Wireshark to crash, I switched to TShark to recover HTTP objects directly from the capture.

```bash
tshark -r Capture.pcap --export-objects http,http-objects -q
```

Examining the recovered ZIP archive's README identified **GonnaCry**, a Linux ransomware project. This established the identity of the recovered archive without relying on its filename alone. The evidence does not establish that ransomware was executed or that files were encrypted.

![Ransomware archive request](screenshots/24-ransomware-download-request.png)
![GonnaCry identified from the recovered archive README](screenshots/27-gonnacry-ransomware-identification.png)

<details>
<summary>HTTP request details and recovery methodology</summary>

![HTTP request metadata](screenshots/25-ransomware-http-request-analysis.png)
![TShark HTTP object recovery](screenshots/26-http-artifact-recovery.png)

</details>

## Incident Timeline

All timestamps are UTC on March 21, 2023.

| Time | Observed activity |
|---|---|
| 10:42:23 | Initial TCP port scan |
| 10:49:44 | FTP password attempts observed |
| 10:50:20–10:51:04 | Two successful FTP logins |
| 10:52:03–10:55:13 | `.backup` and `fetch.sh` transferred |
| 10:58:50 | Configured port-knocking sequence observed |
| 10:59:57 | Protected FTP session initiated |
| 11:02:07–11:02:23 | SQL archive and internal documents retrieved |
| 11:03:18 | `/etc/passwd` retrieved |
| 11:03:30 | `/etc/shadow` retrieval failed |
| 11:05:58 | Hidden `.reminder` file retrieved |
| 11:25:42 | SSH negotiation observed |
| After SSH negotiation | Ransomware archive requested and recovered from HTTP traffic |

## Key Indicators and Artifacts

| Type | Indicator | Context |
|---|---|---|
| IP address | `3.109.209[.]43` | Source of observed attack activity |
| IP address | `172.31.39.46` | Affected development server |
| IP address | `13.233.179[.]35` | Ransomware archive download source |
| TCP port | `24456` | Protected FTP service |
| Account | `cyberjunkie` | Local account associated with historical SSH credential exposure |
| File | `Ransomware2_server.zip` | Recovered ransomware archive |
| Malware | GonnaCry | Identified through archive documentation |
| User agent | `Wget/1.21.2` | Associated HTTP request |

These indicators are specific to the historical lab capture and are not assertions about current ownership or reputation of the IP addresses.

## MITRE ATT&CK Mapping

| Technique | Observed behavior |
|---|---|
| T1046 — Network Service Discovery | TCP port scanning and service discovery |
| T1110.003 — Password Spraying | Repeated password patterns across FTP accounts |
| T1078 — Valid Accounts | Successful FTP authentication using valid credentials |
| T1552.001 — Credentials In Files | Plaintext credentials in recovered files and historical source code |
| T1083 — File and Directory Discovery | FTP directory navigation and listings |
| T1005 — Data from Local System | Retrieval of local files and internal documents |
| T1105 — Ingress Tool Transfer | HTTP transfer of the ransomware archive |

SSH remote access is a suspected follow-on activity rather than independently confirmed authenticated access. Data encryption (T1486) is not mapped as observed behavior because execution and encryption were not established.

## Impact and Recommendations

Confirmed impact includes unauthorized FTP access and exposure of configuration files, credentials, local account information, and internal business documents. Potential additional impact includes SSH compromise, cloud account abuse, and ransomware execution; these require further evidence.

Recommended actions for the simulated incident:

- Isolate the affected server and preserve network, authentication, and endpoint evidence.
- Rotate exposed FTP, SSH, database, and cloud credentials; revoke affected keys and sessions as appropriate.
- Remove unnecessary public services and replace plaintext FTP with appropriately secured file transfer.
- Restrict administrative access through network segmentation and strong authentication rather than relying on port knocking alone.
- Review Git history, remediate exposed secrets, and implement secret scanning and secure credential storage.
- Investigate SSH authentication logs, endpoint process activity, file changes, cloud audit logs, and outbound traffic to establish the full impact.

## Conclusion

This investigation demonstrated how network evidence and recovered artifacts can be correlated to reconstruct a multi-stage incident. The most valuable investigative lesson was recognizing the limits of encrypted traffic analysis and using independent OSINT evidence to investigate credential exposure. Switching from Wireshark to TShark also allowed artifact recovery to continue when the graphical interface became unstable.

*This report documents an authorized, simulated Hack The Box investigation for educational and portfolio purposes. Sensitive values should be redacted in public evidence images; raw credentials and malware artifacts are not included in this report.*
