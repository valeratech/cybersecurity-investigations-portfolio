# Investigation Report – Case 002: Web Upload Abuse → Cobalt Strike C2 → Lateral Movement & Attempted Exfiltration

**Document Type:** Case Overview  
**Case Title:** Web Upload Abuse → Cobalt Strike C2 → Lateral Movement & Attempted Exfiltration  
**Case ID:** 002-web-upload-cobalt-strike-lateral-exfiltration  
**Documentation Started:** 2026-01-08  
**Documentation Last Updated:** 2026-10-03  
**Author:** Ryan Valera  
**Time Standard:** UTC  
**Source Platform:** CyberDefenders CyberRange  

## Case Contents

### Analysis

- [Alert Triage Signatures and Filters](analysis/alert-triage-signatures-and-filters.md)
- [Findings Summary](analysis/findings-summary.md)
- [Timeline (UTC)](analysis/timeline-utc.md)
- [Tools and Artifacts Used](analysis/tools-and-artifacts-used.md)

### Case Notes

- [Alert Triage Initial Scope](case-notes/alert-triage-initial-scope.md)
- [Initial Scope and Alert](case-notes/initial-scope-and-alert.md)

### Evidence Metadata

- [Evidence Inventory](evidence-metadata/evidence-inventory.md)

### Indicators of Compromise

- [Network IOCs](iocs/network-iocs.md)

### Reports

- [Final Report](reports/final-report.md)

### Supporting Directories

Evidence-handling notes for artifacts excluded from version control: [pcaps](pcaps/README.md), [screenshots](screenshots/README.md).

## 1. Overview

### Objective
The objective of this investigation is to analyze a suspected compromise originating from a public-facing web application. The investigation focuses on identifying the initial access vector, malicious payload delivery, command-and-control (C2) activity, internal lateral movement, and attempted data exfiltration through detailed network forensic analysis.

### Scenario Summary
This investigation is based on a CyberDefenders CyberRange scenario in which an organization operates a public website with a contact-us form used to receive customer inquiries. An Endpoint Detection and Response (EDR) alert was triggered on the web server, indicating the presence of a malicious file within the upload directory associated with the contact form.

A network packet capture (PCAP) was provided for analysis to determine how the attacker gained access, what payload was delivered, how command-and-control was established, and what activity occurred within the internal network following the compromise.

### Key Focus Areas
- Network Forensics  
- Web Application Abuse  
- Malware Delivery & Execution  
- Command-and-Control (C2) Analysis  
- Lateral Movement & Attempted Exfiltration  

## 2. Environment & Tools Used

### Environment Description
- Source Platform: CyberDefenders CyberRange  
- Evidence Type: Network packet capture (PCAP)  
- Affected Systems:
  - Public-facing web server
  - Internal Windows endpoints
- Network Context:
  - Private internal address space
  - External attacker-controlled infrastructure

### Tools & Frameworks
A complete inventory of tools, platforms, protocols, commands, and file artifacts used during this investigation is documented in:

[`analysis/tools-and-artifacts-used.md`](analysis/tools-and-artifacts-used.md)

## 3. Evidence Collected

### Evidence Artifacts
- Network packet capture (PCAP)
- IDS/IPS alert telemetry (Suricata)
- Zeek HTTP, DNS, and connection logs
- Extracted malicious payload artifacts (ISO, LNK, EXE)
- Hashes and metadata for extracted files

Detailed acquisition notes, hashes, and usage tracking are maintained in:

[`evidence-metadata/evidence-inventory.md`](evidence-metadata/evidence-inventory.md)

## 4. Analysis & Findings

Analysis is documented incrementally and supported by detailed case notes and analytical artifacts.

### 4.1 Initial Access via Web Application Upload (Q2)

HTTP traffic analysis identified a POST request to:

`http[:]//www[.]mindtech[.]net/contact[.]php`

The request used `multipart/form-data` to upload a file.

Source: [Findings Summary](analysis/findings-summary.md), Finding 1.

### 4.2 Malicious Payload Delivery (ISO File) (Q3)

The uploaded file was identified as:

- Filename: `Urgent Support.iso`  
- MIME Type: `application/x-cd-image`  

Source: [Findings Summary](analysis/findings-summary.md), Finding 2.

### 4.3 Execution via LNK and PowerShell (Q4)

The ISO contained a Windows shortcut file (`DOCUMENT.LNK`) with an embedded PowerShell command:

`Set-MpPreference -DisableRealtimeMonitoring 1; D:\ADOBE.exe`

Source: [Findings Summary](analysis/findings-summary.md), Finding 3.

### 4.4 Command-and-Control (C2) Beaconing (Q1, Q5, Q6)

High-frequency HTTP traffic was observed between an internal host and:

`113[.]26[.]232[.]2`

Repeated requests followed a consistent pattern:

- URI: `/en_US/all.js`  
- Response: `HTTP/1.1 200 OK` with minimal or zero content  

- High-volume external destination identified: `113[.]26[.]232[.]2` over TCP port 80

The network behaviour is consistent with Cobalt Strike Beacon activity.

Sources: [Findings Summary](analysis/findings-summary.md), Finding 4; [Alert Triage – Initial Scope](case-notes/alert-triage-initial-scope.md).

### 4.5 Identification of Compromised Internal Host (Q7)

Outbound C2 communication originated from:

`10[.]0[.]128[.]130`

The internal host `10[.]0[.]128[.]130` is confirmed as the initially compromised endpoint.

Source: [Findings Summary](analysis/findings-summary.md), Finding 5.

### 4.6 Lateral Movement via SMB and RDP (Q8)

Network activity indicates internal communication between hosts using:

- SMB / SMB2 protocols  
- RDP sessions  

Associated alerts include:

- ET POLICY SMB2 NT Create AndX Request For a DLL File  
- NETBIOS SMB IPC$ access alerts  

Source: [Findings Summary](analysis/findings-summary.md), Finding 6.

### 4.7 Internal Transfer for Attempted Exfiltration (Q9)

SMB traffic indicates access to the web server directory:

`\\WWW\wwwroot`

Wireshark SMB object evidence showed the compromised endpoint accessing content
under this path on the web server. The CyberRange confirms that data was
transferred over SMB to the compromised endpoint for attempted exfiltration.

Source: [Findings Summary](analysis/findings-summary.md), Finding 7.

### 4.8 Final RDP Session Duration (Q10)

The final RDP session duration was approximately 137 seconds.

Source: [Final Report](reports/final-report.md).

### 4.9 Analysis Overview

#### Initial Indicators
Initial alert triage revealed high-volume outbound HTTP traffic flagged by IDS signatures consistent with Cobalt Strike Beacon activity. Alerts predominantly involved repeated connections to an external destination over TCP port 80, along with additional TCP stream anomalies and SMB-related alerts suggesting potential internal lateral movement.

#### Timeline Reconstruction
See: [`analysis/timeline-utc.md`](analysis/timeline-utc.md)

#### Host-Based Analysis
Host-based forensic analysis is limited in this scenario due to the absence of disk or memory images. Findings are inferred through network telemetry and protocol-level inspection.

#### Network Analysis
Network analysis focuses on:
- HTTP-based command-and-control beaconing
- Malicious file upload via web application POST request
- Internal SMB activity indicative of lateral movement
- RDP session activity between compromised internal systems

Supporting queries, filters, and packet-level evidence are documented in the `analysis/` directory.

#### Memory Analysis
Not applicable. No memory artifacts were provided.

#### Malware Behavior
Malware behavior analysis includes:
- Delivery via ISO file upload
- Embedded PowerShell execution
- Disabling of Windows Defender real-time protection
- Execution of secondary payloads
- Establishment of persistent C2 communication

Detailed findings are documented in the `analysis/` and `case-notes/` directories.

## 5. Indicators of Compromise

Confirmed and normalized IOCs are documented in:

[`iocs/network-iocs.md`](iocs/network-iocs.md)

## 6. Current Assessment

- Initial access achieved via malicious file upload through web application
- Payload delivery via ISO archive
- Cobalt Strike Beacon established over HTTP (port 80)
- Evidence of internal lateral movement via SMB and RDP
- Internal SMB transfer of web server content for attempted exfiltration

## 7. Evidence Limitations

- The retained evidence establishes an internal SMB transfer for attempted
  exfiltration but does not establish that data left the network.
- Exact timestamps were not recovered for every event; see
  [`analysis/timeline-utc.md`](analysis/timeline-utc.md).
- The packet capture is not retained in this repository, and unresolved details are not
  validated beyond the analyst's notes.

## 8. Optional Future Enhancements

The following could be authored from the retained analyst notes without access
to the original range environment:

- MITRE ATT&CK mapping
- Detection and prevention opportunities
- Key takeaways for blue team operations

## 9. Case Status

**Status:** Complete  
