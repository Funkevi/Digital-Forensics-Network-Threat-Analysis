# Digital Forensics & Network Threat Analysis Report
**Incident ID:** INC-2026-DFIR-001  
**Severity:** CRITICAL  
**Target System:** DFIR-INVESTIGATION-WKS01  

## Executive Summary
Forensic investigation identified 1 attacker IP(s), 3 suspicious domain(s), and 5 potentially exfiltrated data artifact(s) on target system 'DFIR-INVESTIGATION-WKS01'.

## 1. Isolated Attacker IPs
| Attacker IP | Threat Score | Risk Level | Volume (Bytes) | Target Ports | Attack Vectors |
| --- | --- | --- | --- | --- | --- |
| `203.0.113.89` | 65.0/100 | **HIGH** | 1,920 | 30 | Port Scanning / Network Reconnaissance, SYN Flood / TCP Connection Exhaustion |
| `198.51.100.45` | 25.0/100 | **MEDIUM** | 7,500,000 | 1 | High Volume Data Transfer / Exfiltration |

## 2. Network Volume & Traffic Anomalies
| Metric | Observed Value | Baseline Mean | Z-Score | Severity | Description |
| --- | --- | --- | --- | --- | --- |
| port_scan | 30.0 | 1.0 | 15.0 | HIGH | Port sweep/reconnaissance activity from 203.0.113.89: 30 distinct ports targeted |

## 3. Browser Forensics & Suspicious Domains
| Timestamp (UTC) | Domain | Type | Title | Reason |
| --- | --- | --- | --- | --- |
| 2026-04-07 03:46:40 UTC | `198.51.100.45` | VISIT | Direct IP Connection | Direct IP web connection detected: 198.51.100.45 |
| 2026-04-07 04:46:40 UTC | `pastebin.com` | VISIT | Pastebin Raw Payload | Suspicious exfiltration / host domain keyword matched: 'pastebin' |
| 2026-04-07 05:46:40 UTC | `anonfiles.com` | VISIT | AnonFiles Exfil Storage | Suspicious exfiltration / host domain keyword matched: 'anonfiles' |
| 2026-04-07 04:00:00 UTC | `198.51.100.45` | DOWNLOAD | Download: invoice_2026.pdf.exe | Direct IP web connection detected: 198.51.100.45 |
| 2026-04-07 05:56:40 UTC | `198.51.100.45` | DOWNLOAD | Download: stolen_database_backup.zip | Direct IP web connection detected: 198.51.100.45 |

## 4. Hardware & System Metadata
- **Hostname:** `DFIR-INVESTIGATION-WKS01`
- **System UUID:** `A89F-4412-BC90-7812DF912401`
- **OS Version:** Windows 11 Enterprise x64 (10.0.22631 Build 22631)
- **Hardware:** x86_64, 32.0 GB RAM

### Mounted USB Storage History
- `Kingston Technology DataTraveler 3.0 Flash Drive` (S/N: `00187D0F1B9C`) - Last connected: 2026-08-10 10:15:44 UTC

## 5. Exfiltration Timeline
- **[2026-04-07 03:46:40 UTC]** (`Browser Forensics`) Access to 198.51.100.45 - Direct IP Connection [VISIT]
- **[2026-04-07 04:46:40 UTC]** (`Browser Forensics`) Access to pastebin.com - Pastebin Raw Payload [VISIT]
- **[2026-04-07 05:46:40 UTC]** (`Browser Forensics`) Access to anonfiles.com - AnonFiles Exfil Storage [VISIT]
- **[2026-04-07 04:00:00 UTC]** (`Browser Forensics`) Access to 198.51.100.45 - Download: invoice_2026.pdf.exe [DOWNLOAD]
- **[2026-04-07 05:56:40 UTC]** (`Browser Forensics`) Access to 198.51.100.45 - Download: stolen_database_backup.zip [DOWNLOAD]
- **[t=1770630025.0s]** (`Network Threat Analyzer`) PORT_SCAN Anomaly: Port sweep/reconnaissance activity from 203.0.113.89: 30 distinct ports targeted (Z-Score: 15.0)
- **[2026-08-10 10:15:44 UTC]** (`Disk Hardware Forensics`) USB Storage Device mounted: Kingston Technology DataTraveler 3.0 Flash Drive