# Security Operations & Digital Forensics Investigations

## Overview

This repository showcases my hands-on security operations, digital forensics, and incident response (DFIR) investigations conducted through Hack The Box Sherlocks.

The portfolio covers network and Windows endpoint forensics, with an emphasis on evidence correlation, incident timeline reconstruction, and actionable security findings. Each investigation applies forensic analysis and investigative methodologies to document evidence-supported findings.

## Investigation Portfolio

| ID | Investigation | Focus Area | Status |
|---|---|---|---|
| INV-001 | [Meerkat](investigations/network-forensics/INV-001-meerkat/README.md) | Web Application Compromise & SSH Persistence | Completed |
| INV-002 | [Knock Knock](investigations/network-forensics/INV-002-knock-knock/README.md) | Network Forensics, Credential Exposure & Ransomware Investigation | Completed |
| INV-003 | [LogJammer](investigations/windows-forensics/INV-003-Log-Jammer/README.md) | Windows Event Log Forensics, Defense Evasion & Evidence Correlation | Completed |

## Technical Competencies

- Network traffic and protocol analysis
- Windows event log (EVTX) analysis
- Authentication, scheduled task, PowerShell, and endpoint security event correlation
- Evidence integrity tracking and telemetry gap identification
- Security incident investigation and attack timeline reconstruction
- Network-based artifact recovery and analysis
- Credential attack and exposure analysis
- Open-source intelligence (OSINT)
- Static malware identification
- Indicators of compromise (IOC) analysis
- MITRE ATT&CK mapping
- Detection and remediation recommendations

## Tools & Technologies

| Category | Tools |
|---|---|
| Network Forensics | Wireshark, TShark |
| Windows Forensics | EvTrace |
| Artifact Analysis | Linux command-line utilities |
| OSINT | GitHub, Git commit history |
| Threat Analysis | MITRE ATT&CK |
| Investigation Environment | Kali Linux, VMware |
| Documentation | Markdown, Mermaid, Git |

## Investigation Methodology

1. **Evidence Collection** — Identify and examine available forensic artifacts.
2. **Technical Analysis** — Analyze relevant network traffic, event logs, files, and system artifacts.
3. **Evidence Correlation** — Connect findings across multiple evidence sources.
4. **Attack Reconstruction** — Establish the sequence of observed attacker activity and distinguish confirmed findings from inferred activity.
5. **Threat Mapping** — Map observed techniques to MITRE ATT&CK where applicable.
6. **Detection & Remediation** — Identify opportunities to detect and mitigate similar attacks.
7. **Documentation** — Produce evidence-supported investigation reports.

## Repository Structure

```text
investigations/
├── network-forensics/
│   ├── INV-001-meerkat/
│   │   ├── README.md
│   │   └── screenshots/
│   └── INV-002-knock-knock/
│       ├── README.md
│       └── screenshots/
└── windows-forensics/
    └── INV-003-Log-Jammer/
        ├── README.md
        ├── screenshots/
        └── reports/
```

Each investigation contains a technical write-up and supporting screenshots, with timelines, findings, limitations, and recommendations as applicable.

## Disclaimer

All investigations are conducted using authorized cybersecurity training environments and simulated incidents provided by Hack The Box. Public write-ups are intended to comply with Hack The Box's disclosure guidelines.

## Author

**Masudur Rahman**  
