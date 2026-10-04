# Investigation Report – Case 003: HR Webshell → AD Enum → LSASS Dump → Tunnel Pivot → SMB Enumeration

**Document Type:** Case Overview  
**Case Title:** HR Webshell → AD Enum → LSASS Dump → Tunnel Pivot → SMB Enumeration  
**Case ID:** 003-hr-webshell-ad-enum-lsass-dump-tunnel-smb-exfil  
**Documentation Started:** 2026-01-08  
**Documentation Last Updated:** 2026-10-03  
**Author:** Ryan Valera  
**Time Standard:** UTC  
**Source Platform:** CyberDefenders CyberRange  

## Case Contents

### Analysis

- [Alert Triage Signatures and Filters](analysis/001-alert-triage-signatures-and-filters.md)
- [Network Scan and Recon Attribution](analysis/002-network-scan-and-recon-attribution.md)
- [Webshell Upload and HTTP Exploitation](analysis/003-webshell-upload-and-http-exploitation.md)
- [Webshell Authentication and Command Execution](analysis/004-webshell-authentication-and-command-execution.md)
- [Active Directory Enumeration (PowerShell)](analysis/005-active-directory-enumeration-powershell.md)
- [Internal Host Targeting and SMB Discovery](analysis/006-internal-host-targeting-and-smb-discovery.md)
- [LSASS Dump and Credential Access](analysis/007-lsass-dump-and-credential-access.md)
- [LSASS Dump Retrieval and Offline Credential Extraction](analysis/008-lsass-dump-retrieval-and-offline-credential-extraction.md)
- [Authenticated SMB Access and Lateral Movement](analysis/009-authenticated-smb-access-and-lateral-movement.md)
- [SMB Share Enumeration and Sensitive Data Discovery](analysis/010-smb-share-enumeration-and-sensitive-data-discovery.md)
- [SMB Share Enumeration and File Discovery](analysis/011-smb-share-enumeration-and-file-discovery.md)
- [Impact Assessment and Investigation Summary](analysis/012-impact-assessment-and-investigation-summary.md)

### Case Notes

- [Initial Scope and Alert Triage](case-notes/initial-scope-and-alert-triage.md)

### Evidence Metadata

- [Evidence Handling and Limitations](evidence-metadata/evidence-handling-and-limitations.md)
- [Evidence Register](evidence-metadata/evidence-register.md)

### Reports

- [Final Report](reports/final-report.md)

### Supporting Directories

Evidence-handling notes for artifacts excluded from version control: [pcaps](pcaps/README.md).

## 1. Overview

### Objective
Investigate initial access via the HR job application portal, identify attacker activity (reconnaissance, exploitation, credential access), trace lateral movement into the internal network, and determine which internal directories and filenames were exposed through SMB enumeration.

### Scenario Summary
The website `hr[.]compliantsecure[.]store`, used for handling job applications, was exploited via an unrestricted file upload vulnerability. The attacker uploaded a hidden webshell, performed Active Directory enumeration, dumped LSASS process memory, initiated a tunnel-related connection to a remote host, and authenticated to an internal file server over SMB. Subsequent SMB responses listed directories and filenames.

### Key Focus Areas
- Network forensics (PCAP-based analysis)
- Web exploitation and webshell activity
- Active Directory enumeration via PowerView
- Credential access (LSASS dump parsing and cracking)
- Tunnel-related connection and pivot activity
- SMB authentication, share enumeration, and file discovery

## 2. Environment & Tools Used

### Environment Description
- HR website: `hr[.]compliantsecure[.]store`
- Compromised web server: `HRWEBSERVER` (Microsoft-IIS/10.0, ASP.NET) — `10[.]10[.]3[.]115`
- Active Directory domain: `AD` / `ad[.]compliantsecure[.]store`
- Domain Controller: `DC01[.]ad[.]compliantsecure[.]store`
- File server targeted: `FILESERVER01[.]ad[.]compliantsecure[.]store` — `10[.]10[.]11[.]216`
- Attacker source IP: `3[.]68[.]76[.]39`
- Remote host: `52[.]59[.]195[.]223`

### Attacker-Used / Attributed Tooling
- Nmap (attacker reconnaissance activity)
- PowerShell (execution via webshell)
- PowerView.ps1 / PowerSploit (Active Directory enumeration)
- `rundll32.exe` + `comsvcs.dll` (LSASS MiniDump technique)
- Ligolo-NG (tunneling and network pivoting framework) — identification based on VirusTotal enrichment of `agent.exe`

### Investigator-Used Tools
- Suricata (ET / GPL alert signatures)
- Zeek (files.log, SMB metadata, HTTP transactions)
- Brim / Zui (log pivoting and correlation)
- Wireshark (stream inspection, protocol analysis, HTTP object extraction)
- Pypykatz (credential extraction from LSASS dump)
- John the Ripper with `rockyou.txt` (offline password cracking)
- VirusTotal (malware classification and reputation)

## 3. Evidence Collected

### Evidence Register (Summary)
| Evidence ID | Description | Source | Format | Hash | Notes |
|------------|-------------|--------|--------|------|------|
| E-001 | Network traffic capture (primary dataset) | CyberDefenders CyberRange | PCAP | N/A | Accessed in CyberRange VM only |
| E-002 | Webshell upload artifact | Derived from PCAP analysis | HTTP | N/A | Observed via Suricata, Zeek, and Wireshark |
| E-003 | LSASS process memory dump | Compromised host | DMP | N/A | Extracted and analyzed within range |
| E-004 | Credential extraction output | Analyst-generated | TXT | N/A | Derived from LSASS dump |
| E-005 | Malicious payload | Remote host | EXE | See Artifact Hashes | `agent.exe` |

Detailed evidence handling, integrity notes, and platform constraints are documented in `evidence-metadata/`.

### Chain-of-Custody & Integrity Notes
- Raw PCAP data was **not exportable** from the CyberDefenders CyberRange.
- All network analysis was performed **in situ** using Zeek, Brim/Zui, and Wireshark.
- Evidence was not modified outside the controlled lab environment.
- All timestamps referenced throughout the investigation are normalized to **UTC**.

## 4. Analysis & Findings

### 4.1 Initial Attacker IP (Q1)

`3[.]68[.]76[.]39`

### 4.2 Reconnaissance Scanning Tool (Q2)

`nmap`

### 4.3 Uploaded Webshell (Q3)

`mycv.aspx`

### 4.4 Webshell Authentication Cookie (Q4)

`shell_pass=<REDACTED>`

### 4.5 First Command via Webshell (Q5)

Range-reported: `ipconfig /all` — not evidenced by the surviving notes

### 4.6 AD Enumeration Tool (Q6)

In-memory: `PowerView.ps1`

### 4.7 AD Reconnaissance Protocol (Q7)

Range-reported: `LDAP` — consistent with PowerView's behaviour; no LDAP traffic is preserved in the notes

### 4.8 Targeted File Server (Q8)

`FILESERVER01[.]ad[.]compliantsecure[.]store`

### 4.9 LSASS Dump Technique (Q9)

`rundll32.exe` with `comsvcs.dll`

### 4.10 LSASS Dump Download (Q10)

`2025-05-20 18:48Z`

### 4.11 Malicious Payload URL (Q12)

`hxxp://52[.]59[.]195[.]223/agent.exe`

### 4.12 Payload Identification (Q13)

Ligolo-NG (VirusTotal enrichment)

### 4.13 Tunnel-Related Connection Initiated (Q14)

`2025-05-20 19:07:43Z`

### 4.14 Authenticated SMB Access (Michael) (Q15)

`2025-05-20 19:14Z`

### 4.15 Sensitive Directories Discovered (Q16)

`Documents`, `Finance`, `HR`, `IT`, `Programs`

### 4.16 First PDF Observed in the Share Listing (Q17)

`company_policy_manual.pdf`

## 5. Timeline (UTC)

- **2025-05-20 18:15Z** — Directory enumeration against HR web server from `3[.]68[.]76[.]39`
- **2025-05-20 18:28Z** — Webshell uploaded (`mycv.aspx`)
- **2025-05-20 18:48Z** — LSASS dump (`lsass.dmp`) downloaded via webshell
- **2025-05-20 19:07:43Z** — Tunnel-related connection initiated from `10[.]10[.]3[.]115` to `52[.]59[.]195[.]223`
- **2025-05-20 19:14Z** — Authenticated SMB access to `FILESERVER01`
- **2025-05-20 19:15Z** — SMB share enumeration and directory listing observed

## 6. Indicators of Compromise (IOCs)

### Network
- Attacker IP: `3[.]68[.]76[.]39`
- Remote host: `52[.]59[.]195[.]223`
- Malicious URL: `hxxp://52[.]59[.]195[.]223/agent.exe`

### Web
- Webshell file: `mycv.aspx`
- Authentication cookie: `shell_pass=<REDACTED>`

### Credential Access
- LSASS dump method: `rundll32.exe` + `comsvcs.dll`
- Dump file: `lsass.dmp`

### Lateral Movement & Discovery
- SMB target: `FILESERVER01[.]ad[.]compliantsecure[.]store` (`10[.]10[.]11[.]216`)
- Share accessed: `\\10[.]10[.]11[.]216\Shares`

## 7. Case Status

**Status:** Complete
