# Cybersecurity Investigations Portfolio

This repository is a central collection of my cybersecurity investigations completed across CyberRange and lab environments. It serves as a structured record of hands-on **DFIR, SIEM investigation, threat hunting, memory, disk, and network forensics** work.

Current investigations:

- **CyberDefenders** — 9 investigations: artifact-driven challenges centered on real-world memory, endpoint, and network forensics  
- **Security Blue Team (BTLO)** — 1 investigation: operationally-focused labs simulating real-world SOC environments  

All investigations follow a consistent methodology, typically including:

- Case objectives and scenario background  
- Evidence collection and structured forensic analysis  
- Detection logic and log analysis (**Splunk SPL, KQL, Zeek, Suricata**; Sigma rule concepts and logic outlines)  
- Timeline reconstruction, IOCs, and attacker TTP mapping  
- Final findings and remediation recommendations  

## Investigation Index

| Case | Investigation | Platform | Status | Final Report | Timeline | IOCs |
|:---|:---|:---|:---|:---|:---|:---|
| 001 | [Macro Malware Data Exfiltration – Network Forensics](cyber_range_investigations/001-macro-malware-data-exfiltration/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/001-macro-malware-data-exfiltration/reports/final-report.md) | [Timeline](cyber_range_investigations/001-macro-malware-data-exfiltration/analysis/timeline-utc.md) | [IOCs](cyber_range_investigations/001-macro-malware-data-exfiltration/iocs/network-iocs.md) |
| 002 | [Web Upload Abuse → Cobalt Strike C2 → Lateral Movement & Attempted Exfiltration](cyber_range_investigations/002-web-upload-cobalt-strike-lateral-exfiltration/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/002-web-upload-cobalt-strike-lateral-exfiltration/reports/final-report.md) | [Timeline](cyber_range_investigations/002-web-upload-cobalt-strike-lateral-exfiltration/analysis/timeline-utc.md) | [IOCs](cyber_range_investigations/002-web-upload-cobalt-strike-lateral-exfiltration/iocs/network-iocs.md) |
| 003 | [HR Webshell → AD Enum → LSASS Dump → Tunnel Pivot → SMB Enumeration](cyber_range_investigations/003-hr-webshell-ad-enum-lsass-dump-tunnel-smb-exfil/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/003-hr-webshell-ad-enum-lsass-dump-tunnel-smb-exfil/reports/final-report.md) | [Timeline](cyber_range_investigations/003-hr-webshell-ad-enum-lsass-dump-tunnel-smb-exfil/README.md#5-timeline-utc) | [IOCs](cyber_range_investigations/003-hr-webshell-ad-enum-lsass-dump-tunnel-smb-exfil/README.md#6-indicators-of-compromise-iocs) |
| 004 | [Office RTF (Equation Editor) → PowerShell Persistence → C2](cyber_range_investigations/004-office-rtf-eqn-editor-powershell-c2/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/004-office-rtf-eqn-editor-powershell-c2/reports/final-report.md) | [Timeline](cyber_range_investigations/004-office-rtf-eqn-editor-powershell-c2/case-notes/timeline.md) | [IOCs](cyber_range_investigations/004-office-rtf-eqn-editor-powershell-c2/evidence-metadata/artifacts-of-interest.md) |
| 005 | [Disk Forensics — Telegram, Covenant, mimikatz masquerade, and persistence artifacts](cyber_range_investigations/005-telegram-covenant-mimikatz-persistence/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/005-telegram-covenant-mimikatz-persistence/reports/final-report.md) | [Timeline](cyber_range_investigations/005-telegram-covenant-mimikatz-persistence/analysis/timeline-utc.md) | — |
| 006 | [WmiPrvSE-Spawned PowerShell and a Masqueraded LSASS Dump Invocation](cyber_range_investigations/006-memory-forensics-wmi-powershell-lsass-dump/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/006-memory-forensics-wmi-powershell-lsass-dump/reports/final-report.md) | [Timeline](cyber_range_investigations/006-memory-forensics-wmi-powershell-lsass-dump/analysis/timeline-reconstruction.md) | [IOCs](cyber_range_investigations/006-memory-forensics-wmi-powershell-lsass-dump/analysis/iocs.md) |
| 007 | [Memory EVTX Extraction, RDP Intrusion, WMIC Lateral Movement, Recovered LSASS Dump Command](cyber_range_investigations/007-memory-evtx-extraction-rdp-wmic-lsass-dump/README.md) | CyberDefenders | Complete | [Final Report](cyber_range_investigations/007-memory-evtx-extraction-rdp-wmic-lsass-dump/reports/final-report.md) | [Timeline](cyber_range_investigations/007-memory-evtx-extraction-rdp-wmic-lsass-dump/analysis/timeline.md) | [IOCs](cyber_range_investigations/007-memory-evtx-extraction-rdp-wmic-lsass-dump/README.md#5-indicators-of-compromise-defanged) |
| 008 | [SSH Brute-Force, Authentication Abuse, and Post-Exploitation](cyber_range_investigations/008-ssh-bruteforce-auth-abuse-post-exploitation/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/008-ssh-bruteforce-auth-abuse-post-exploitation/reports/final-report.md) | [Timeline](cyber_range_investigations/008-ssh-bruteforce-auth-abuse-post-exploitation/analysis/timeline-utc.md) | [IOCs](cyber_range_investigations/008-ssh-bruteforce-auth-abuse-post-exploitation/iocs/network-iocs.md) |
| 009 | [OSK Hijack Persistence and Cerber Botnet Activity](cyber_range_investigations/009-osk-hijack-cerber-botnet/README.md) | Security Blue Team | Complete | [Report](cyber_range_investigations/009-osk-hijack-cerber-botnet/reports/final-report.md) | [Timeline](cyber_range_investigations/009-osk-hijack-cerber-botnet/analysis/timeline-utc.md) | [IOCs](cyber_range_investigations/009-osk-hijack-cerber-botnet/iocs/network-iocs.md) |
| 010 | [TeamCity APT Ransomware – Lateral Movement & Data Exfiltration](cyber_range_investigations/010-teamcity-apt-ransomware-lateral-movement/README.md) | CyberDefenders | Complete | [Report](cyber_range_investigations/010-teamcity-apt-ransomware-lateral-movement/reports/final-report.md) | [Timeline](cyber_range_investigations/010-teamcity-apt-ransomware-lateral-movement/analysis/timeline-utc.md) | [IOCs](cyber_range_investigations/010-teamcity-apt-ransomware-lateral-movement/iocs/network-iocs.md) |

Cases 003 and 007 record their indicators within the case README rather than a
dedicated IOC document; those links point to the relevant section. Case 003's
timeline is likewise recorded in its README. Case 005 has no observed-indicator
document.

## Investigation Methodology

Each investigation follows a structured, analyst-driven workflow:

- Data acquisition and initial triage  
- Log and artifact analysis (Splunk, endpoint, network, memory)  
- Query development and iterative refinement (SPL, KQL, etc.)  
- Event correlation and timeline reconstruction  
- Identification of suspicious patterns and attacker behavior  
- Validation of findings with supporting evidence  
- Documentation of results, including queries, reasoning, and conclusions  

> **Note:** Case evidence and scenario data in the current repository content come
> from cyber-range lab environments. The Owner's name is intentionally published
> as author/analyst attribution. Range-local values such as hostnames, user
> accounts and credentials belong to those cyber-range environments; they are not
> Owner-system identifiers or real-world client data.

For the standard case-report structure, see the
[Investigation Report Template](TEMPLATE_Investigation_Report.md).
Document structure, metadata, terminology and evidence-attribution rules are
specified in [docs/SCHEMA.md](docs/SCHEMA.md).

## Case Status

- **Complete** — the cyber-range exercise was finished, its final question
  answered, and the portfolio report and supporting documentation finalized.
- **In Progress** — the exercise, analysis, evidence collection, or portfolio
  documentation remains unfinished.

Status describes the state of this repository's documentation, not a formal
closure process within the range platform.

## Date Fields

Documentation timestamps describe when the portfolio case study was written.
They are not investigation timestamps. Where the date of the underlying
range activity was not recorded, it is stated as such rather than inferred.

## Indicator Handling Convention

Indicators of compromise in this repository are **defanged** in prose, IOC
tables and inline references (`192[.]168[.]1[.]1`, `hxxp://`). Indicators
inside fenced code blocks are left in their original form so that documented
queries and filters remain directly runnable - re-fang deliberately before
reuse.

For current content and future publication, no complete credential value and no
intentional literal fragment of one is published: credential values are replaced
with `<REDACTED>`. Non-secret properties, such as length, composition or recovery
method, are described where they are analytically relevant. This rule governs
current and future content; earlier commits in the repository's history may
contain cyber-range lab credentials, which are range data, not real-world
credentials.

## Validation

The validators require Python 3 and use only its standard library;
`verify-audit.sh` also requires Bash. Run them from the repository root:

```bash
./verify-audit.sh                       # hygiene, links, schema (strict), publication safety
python3 -m unittest discover -s tests   # validator unit tests
```

Each check can also be run on its own: `check-schema.py --strict`,
`check-links.py`, `check-publication-safety.py` and `check-hygiene.py`. The
hygiene check's denylist scan reads a local file that is not tracked in the
repository (`.local/sensitive-denylist.txt`); when the file is absent the scan is
reported as not run, and `--require-denylist` makes its absence a failure.

## Known Limitations

- **No continuous integration.** The repository contains no CI configuration,
  and none exists anywhere in its history; the validators are run locally.
- **The validators are finite pattern checks.** They enforce document
  structure, link integrity and publication-safety patterns. They do not
  establish that a claim is supported by evidence, and they cannot guarantee
  that every sensitive value is detected (see
  [docs/SCHEMA.md](docs/SCHEMA.md), section 10).
- **ATT&CK mappings are not version-tracked.** Technique mappings reflect the
  framework as it stood when each case was written. Only Case 006 states the
  ATT&CK version it was mapped against, and mappings are not re-validated as
  the framework changes.

## Repository Structure

```text
cybersecurity-investigations-portfolio/
├── README.md
├── TEMPLATE_Investigation_Report.md
├── docs/
│   └── SCHEMA.md
├── check-hygiene.py
├── check-links.py
├── check-publication-safety.py
├── check-schema.py
├── verify-audit.sh
├── tests/
└── cyber_range_investigations/
    ├── 001-macro-malware-data-exfiltration/
    └── ...
```
