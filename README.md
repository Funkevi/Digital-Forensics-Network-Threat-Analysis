# Digital Forensics & Network Threat Analysis Platform

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)](tests/)

An end-to-end Python forensic investigation and network threat analysis toolkit. This platform analyzes captured network traffic (PCAP/JSON) for volume anomalies, isolates exact attacker IP addresses, parses browser SQLite databases for malware/exfiltration artifacts, extracts system hardware metadata from disk images, and reconstructs unified data exfiltration timelines into executive HTML/Markdown incident reports.

---

## Key Features

- **Network Threat & Anomaly Detection**:
  - Statistical volume anomaly detection using Z-scores and moving time window metrics.
  - Identification of traffic volume bursts, packet rate spikes, and reconnaissance sweeps.
- **Attacker IP Isolation & Profiling**:
  - Scoring engine evaluating connection rates, TCP flag anomalies (SYN floods, NULL scans), target port counts, and volume thresholds to isolate malicious external IPs.
- **Browser Forensics (SQLite Examiner)**:
  - Parses Chrome, Edge, and Firefox SQLite databases (`History`, `Downloads`, `moz_places`).
  - WebKit and Epoch timestamp conversion to UTC.
  - Detection and flagging of suspicious domain endpoints (e.g. pastebins, dynamic DNS, exfiltration hosts, raw IP connection URLs).
- **Disk Image & Hardware Metadata Extraction**:
  - Forensic extraction of system UUID, hostname, CPU/RAM specs, mounted USB storage histories, network adapter MAC addresses, and user accounts.
- **Exfiltration Timeline Reconstruction & Reporting**:
  - Cross-domain event correlation to produce chronological incident timelines.
  - Automated generation of executive reports in HTML, Markdown, and JSON.

---

## Directory Structure

```
digital-forensics-threat-analysis/
├── network_analyzer/          # PCAP parser, volume anomaly detector, attacker IP isolator
│   ├── pcap_parser.py
│   ├── anomaly_detector.py
│   └── ip_isolator.py
├── forensics/                 # SQLite browser history parser, hardware metadata, exfiltration tracer
│   ├── browser_parser.py
│   ├── hardware_metadata.py
│   └── exfiltration_tracer.py
├── reporting/                 # Executive report generators (HTML / Markdown / JSON)
│   └── report_generator.py
├── sample_data/               # Generated test artifacts (PCAP JSON, SQLite DB, Disk Metadata)
├── tests/                     # Unit test suite
│   └── test_forensics.py
├── cli.py                     # Command Line Interface
├── sample_data_generator.py   # Synthetic evidence generator
├── requirements.txt           # Project dependencies
└── README.md                  # Project documentation
```

---

## Quick Start

### 1. Installation

Clone the repository and install the dependencies:

```bash
git clone https://github.com/Funkevi/Digital-Forensics-Network-Threat-Analysis.git
cd Digital-Forensics-Network-Threat-Analysis
pip install -r requirements.txt
```

### 2. Generate Sample Evidence

Create synthetic network traffic capture, Chrome history SQLite database, and disk metadata:

```bash
python cli.py generate-sample
```

### 3. Run Analysis Pipeline

Execute the forensic analysis and generate incident reports:

```bash
python cli.py analyze \
  --pcap sample_data/network_traffic.json \
  --browser sample_data/chrome_history.sqlite \
  --disk sample_data/disk_metadata.json \
  --out-html forensic_report.html \
  --out-md forensic_report.md
```

### 4. Run Unit Tests

Verify suite functionality:

```bash
python -m unittest discover -s tests
```

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
