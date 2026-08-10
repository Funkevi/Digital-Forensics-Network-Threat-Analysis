import json
import os
from typing import List, Optional
from network_analyzer import TrafficAnomaly, AttackerProfile
from forensics import BrowserArtifact, DiskMetadata, ExfiltrationIncident

class ReportGenerator:
    def __init__(
        self,
        incident: ExfiltrationIncident,
        attacker_profiles: List[AttackerProfile],
        anomalies: List[TrafficAnomaly],
        browser_artifacts: List[BrowserArtifact],
        disk_metadata: Optional[DiskMetadata] = None
    ):
        self.incident = incident
        self.attacker_profiles = attacker_profiles
        self.anomalies = anomalies
        self.browser_artifacts = browser_artifacts
        self.disk_metadata = disk_metadata

    def generate_json(self, output_filepath: str):
        report_data = {
            "incident_id": self.incident.incident_id,
            "severity": self.incident.severity,
            "summary": self.incident.summary,
            "target_host": self.disk_metadata.hostname if self.disk_metadata else "N/A",
            "attacker_ips": [a.__dict__ for a in self.attacker_profiles],
            "anomalies": [an.__dict__ for an in self.anomalies],
            "suspicious_browser_artifacts": [b.__dict__ for b in self.browser_artifacts if b.is_suspicious],
            "timeline": self.incident.timeline_events
        }
        with open(output_filepath, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)

    def generate_markdown(self, output_filepath: str):
        md = []
        md.append(f"# Digital Forensics & Network Threat Analysis Report")
        md.append(f"**Incident ID:** {self.incident.incident_id}  ")
        md.append(f"**Severity:** {self.incident.severity}  ")
        md.append(f"**Target System:** {self.disk_metadata.hostname if self.disk_metadata else 'N/A'}  \n")

        md.append(f"## Executive Summary")
        md.append(f"{self.incident.summary}\n")

        md.append(f"## 1. Isolated Attacker IPs")
        if self.attacker_profiles:
            md.append("| Attacker IP | Threat Score | Risk Level | Volume (Bytes) | Target Ports | Attack Vectors |")
            md.append("| --- | --- | --- | --- | --- | --- |")
            for a in self.attacker_profiles:
                vectors = ", ".join(a.attack_vectors) if a.attack_vectors else "N/A"
                md.append(f"| `{a.ip_address}` | {a.threat_score}/100 | **{a.risk_level}** | {a.total_bytes_sent:,} | {a.distinct_target_ports} | {vectors} |")
        else:
            md.append("_No hostile attacker IPs isolated._")
        md.append("")

        md.append(f"## 2. Network Volume & Traffic Anomalies")
        if self.anomalies:
            md.append("| Metric | Observed Value | Baseline Mean | Z-Score | Severity | Description |")
            md.append("| --- | --- | --- | --- | --- | --- |")
            for an in self.anomalies:
                md.append(f"| {an.metric} | {an.observed_value:,.1f} | {an.baseline_mean:,.1f} | {an.z_score} | {an.severity} | {an.description} |")
        else:
            md.append("_No network traffic volume anomalies detected._")
        md.append("")

        md.append(f"## 3. Browser Forensics & Suspicious Domains")
        suspicious_list = [b for b in self.browser_artifacts if b.is_suspicious]
        if suspicious_list:
            md.append("| Timestamp (UTC) | Domain | Type | Title | Reason |")
            md.append("| --- | --- | --- | --- | --- |")
            for b in suspicious_list:
                md.append(f"| {b.timestamp_utc} | `{b.domain}` | {b.artifact_type} | {b.title} | {b.suspicious_reason} |")
        else:
            md.append("_No suspicious browser domains or malware downloads detected._")
        md.append("")

        md.append(f"## 4. Hardware & System Metadata")
        if self.disk_metadata:
            meta = self.disk_metadata
            md.append(f"- **Hostname:** `{meta.hostname}`")
            md.append(f"- **System UUID:** `{meta.system_uuid}`")
            md.append(f"- **OS Version:** {meta.os_name} ({meta.os_version})")
            md.append(f"- **Hardware:** {meta.cpu_architecture}, {meta.total_ram_gb} GB RAM")
            if meta.usb_history:
                md.append("\n### Mounted USB Storage History")
                for u in meta.usb_history:
                    md.append(f"- `{u.vendor_name} {u.product_name}` (S/N: `{u.serial_number}`) - Last connected: {u.last_connected}")
        else:
            md.append("_Hardware metadata unavailable._")
        md.append("")

        md.append(f"## 5. Exfiltration Timeline")
        for event in self.incident.timeline_events:
            md.append(f"- **[{event['timestamp']}]** (`{event['source']}`) {event['event']}")

        content = "\n".join(md)
        with open(output_filepath, "w", encoding="utf-8") as f:
            f.write(content)

    def generate_html(self, output_filepath: str):
        sev = self.incident.severity.upper()
        if sev == "CRITICAL":
            badge_class = "badge-critical"
        elif sev == "HIGH":
            badge_class = "badge-high"
        elif sev == "MEDIUM":
            badge_class = "badge-medium"
        else:
            badge_class = "badge-low"

        suspicious_list = [b for b in self.browser_artifacts if b.is_suspicious]

        attacker_rows = []
        for a in self.attacker_profiles:
            risk_clr = "#ef4444" if a.risk_level == "CRITICAL" else ("#f97316" if a.risk_level == "HIGH" else "#eab308")
            vectors_str = ", ".join(a.attack_vectors) if a.attack_vectors else "N/A"
            attacker_rows.append(f"""
                <tr>
                    <td><code>{a.ip_address}</code></td>
                    <td>{a.threat_score}/100</td>
                    <td><span class="risk-pill" style="background-color: {risk_clr}22; color: {risk_clr}; border: 1px solid {risk_clr}66;">{a.risk_level}</span></td>
                    <td>{a.total_bytes_sent:,}</td>
                    <td>{a.distinct_target_ports}</td>
                    <td>{vectors_str}</td>
                </tr>
            """)
        attacker_table_body = "\n".join(attacker_rows) if attacker_rows else '<tr><td colspan="6" style="text-align:center;">No hostile attacker IPs isolated</td></tr>'

        anomaly_rows = []
        for an in self.anomalies:
            anom_clr = "#ef4444" if an.severity == "CRITICAL" else ("#f97316" if an.severity == "HIGH" else "#eab308")
            anomaly_rows.append(f"""
                <tr>
                    <td><code>{an.metric}</code></td>
                    <td>{an.observed_value:,.1f}</td>
                    <td>{an.baseline_mean:,.1f}</td>
                    <td>{an.z_score}</td>
                    <td><span class="risk-pill" style="background-color: {anom_clr}22; color: {anom_clr}; border: 1px solid {anom_clr}66;">{an.severity}</span></td>
                    <td>{an.description}</td>
                </tr>
            """)
        anomaly_table_body = "\n".join(anomaly_rows) if anomaly_rows else '<tr><td colspan="6" style="text-align:center;">No volume anomalies detected</td></tr>'

        browser_rows = []
        for b in suspicious_list:
            browser_rows.append(f"""
                <tr>
                    <td>{b.timestamp_utc}</td>
                    <td><code>{b.domain}</code></td>
                    <td><span class="type-pill">{b.artifact_type}</span></td>
                    <td>{b.title}</td>
                    <td><span style="color:#ef4444;">{b.suspicious_reason}</span></td>
                </tr>
            """)
        browser_table_body = "\n".join(browser_rows) if browser_rows else '<tr><td colspan="5" style="text-align:center;">No suspicious browser activities flagged</td></tr>'

        timeline_items = []
        for e in self.incident.timeline_events:
            timeline_items.append(f"""
                <div class="timeline-item">
                    <div class="timeline-time">{e['timestamp']}</div>
                    <div class="timeline-source">{e['source']}</div>
                    <div class="timeline-event">{e['event']}</div>
                </div>
            """)
        timeline_html = "\n".join(timeline_items)

        usb_items_html = ""
        if self.disk_metadata and self.disk_metadata.usb_history:
            u_list = []
            for u in self.disk_metadata.usb_history:
                u_list.append(f"""
                    <div class="meta-subcard">
                        <strong>🔌 {u.vendor_name} {u.product_name}</strong><br>
                        Serial Number: <code>{u.serial_number}</code> | Drive: <code>{u.drive_letter or 'N/A'}</code><br>
                        First Connected: {u.first_connected} | Last Connected: {u.last_connected}
                    </div>
                """)
            usb_items_html = f"<h4>Mounted USB Storage Devices</h4>" + "\n".join(u_list)

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Digital Forensics & Network Threat Analysis Report</title>
    <style>
        :root {{
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --inner-bg: #0f172a;
            --primary: #38bdf8;
            --accent: #818cf8;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --border-color: #334155;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-main);
            margin: 0;
            padding: 2rem 1rem;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1100px;
            margin: 0 auto;
            background-color: var(--card-bg);
            border-radius: 16px;
            padding: 2.5rem;
            box-shadow: 0 20px 40px rgba(0,0,0,0.6);
            border: 1px solid var(--border-color);
        }}
        .header {{
            border-bottom: 2px solid var(--border-color);
            padding-bottom: 1.5rem;
            margin-bottom: 2rem;
        }}
        h1 {{
            color: var(--primary);
            margin: 0 0 1rem 0;
            font-size: 2rem;
            font-weight: 700;
        }}
        .meta-bar {{
            display: flex;
            flex-wrap: wrap;
            gap: 1.5rem;
            align-items: center;
            font-size: 0.95rem;
            color: var(--text-muted);
        }}
        .badge {{
            display: inline-block;
            padding: 0.35rem 0.85rem;
            border-radius: 9999px;
            font-weight: 700;
            font-size: 0.85rem;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }}
        .badge-critical {{ background: linear-gradient(135deg, #ef4444, #dc2626); color: #ffffff; }}
        .badge-high {{ background: linear-gradient(135deg, #f97316, #ea580c); color: #ffffff; }}
        .badge-medium {{ background: linear-gradient(135deg, #eab308, #ca8a04); color: #ffffff; }}
        .badge-low {{ background: linear-gradient(135deg, #22c55e, #16a34a); color: #ffffff; }}

        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.25rem;
            margin-bottom: 2rem;
        }}
        .stat-card {{
            background-color: var(--inner-bg);
            border-radius: 12px;
            padding: 1.25rem;
            border: 1px solid var(--border-color);
        }}
        .stat-card .val {{
            font-size: 1.8rem;
            font-weight: 700;
            color: var(--primary);
            margin-top: 0.25rem;
        }}
        .stat-card .lbl {{
            font-size: 0.85rem;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}

        .exec-summary {{
            background-color: var(--inner-bg);
            border-left: 4px solid var(--primary);
            padding: 1.25rem 1.5rem;
            border-radius: 8px;
            margin-bottom: 2.5rem;
            font-size: 1.05rem;
        }}

        h2 {{
            color: var(--accent);
            font-size: 1.35rem;
            margin-top: 2.5rem;
            margin-bottom: 1rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 2rem;
            background-color: var(--inner-bg);
            border-radius: 10px;
            overflow: hidden;
            border: 1px solid var(--border-color);
        }}
        th, td {{
            padding: 0.85rem 1.1rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
            font-size: 0.92rem;
        }}
        th {{
            background-color: #334155;
            color: var(--text-muted);
            text-transform: uppercase;
            font-size: 0.75rem;
            letter-spacing: 0.06em;
            font-weight: 600;
        }}
        tr:hover {{
            background-color: rgba(56, 189, 248, 0.04);
        }}
        code {{
            background-color: #334155;
            color: var(--primary);
            padding: 0.2rem 0.4rem;
            border-radius: 4px;
            font-family: SFMono-Regular, Consolas, 'Liberation Mono', Menlo, monospace;
            font-size: 0.88rem;
        }}

        .risk-pill {{
            padding: 0.2rem 0.6rem;
            border-radius: 6px;
            font-weight: 700;
            font-size: 0.75rem;
            display: inline-block;
        }}
        .type-pill {{
            background-color: #334155;
            color: var(--primary);
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
        }}

        .meta-card {{
            background-color: var(--inner-bg);
            border-radius: 10px;
            padding: 1.5rem;
            border: 1px solid var(--border-color);
            margin-bottom: 2rem;
        }}
        .meta-subcard {{
            background-color: #1e293b;
            padding: 1rem;
            border-radius: 8px;
            margin-top: 0.75rem;
            border: 1px solid var(--border-color);
            font-size: 0.9rem;
        }}

        .timeline-container {{
            position: relative;
            padding-left: 1.5rem;
            border-left: 2px solid var(--accent);
            margin-left: 0.5rem;
            margin-bottom: 2rem;
        }}
        .timeline-item {{
            position: relative;
            margin-bottom: 1.25rem;
            background-color: var(--inner-bg);
            padding: 1rem 1.25rem;
            border-radius: 8px;
            border: 1px solid var(--border-color);
        }}
        .timeline-item::before {{
            content: '';
            position: absolute;
            left: -1.95rem;
            top: 1.3rem;
            width: 10px;
            height: 10px;
            border-radius: 50%;
            background-color: var(--primary);
            box-shadow: 0 0 0 3px var(--card-bg);
        }}
        .timeline-time {{
            font-weight: 700;
            color: var(--primary);
            font-size: 0.88rem;
        }}
        .timeline-source {{
            font-size: 0.78rem;
            color: var(--text-muted);
            text-transform: uppercase;
            margin-bottom: 0.25rem;
        }}
        .timeline-event {{
            font-size: 0.95rem;
            color: var(--text-main);
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Digital Forensics & Network Threat Analysis</h1>
            <div class="meta-bar">
                <span><strong>Incident ID:</strong> <code>{self.incident.incident_id}</code></span>
                <span class="badge {badge_class}">{self.incident.severity} SEVERITY</span>
                <span><strong>Target Host:</strong> <code>{self.disk_metadata.hostname if self.disk_metadata else 'Host'}</code></span>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="lbl">Attacker IPs Isolated</div>
                <div class="val">{len(self.attacker_profiles)}</div>
            </div>
            <div class="stat-card">
                <div class="lbl">Volume Anomalies</div>
                <div class="val">{len(self.anomalies)}</div>
            </div>
            <div class="stat-card">
                <div class="lbl">Suspicious Domains</div>
                <div class="val">{len(suspicious_list)}</div>
            </div>
            <div class="stat-card">
                <div class="lbl">Exfiltrated Artifacts</div>
                <div class="val">{len(self.incident.exfiltrated_artifacts)}</div>
            </div>
        </div>

        <div class="exec-summary">
            <strong style="color: var(--primary);">Executive Summary:</strong><br>
            {self.incident.summary}
        </div>

        <h2>1. Isolated Attacker IP Scorecard</h2>
        <table>
            <thead>
                <tr>
                    <th>Attacker IP</th>
                    <th>Threat Score</th>
                    <th>Risk Level</th>
                    <th>Volume (Bytes)</th>
                    <th>Target Ports</th>
                    <th>Attack Vectors</th>
                </tr>
            </thead>
            <tbody>
                {attacker_table_body}
            </tbody>
        </table>

        <h2>2. Network Volume & Traffic Anomalies</h2>
        <table>
            <thead>
                <tr>
                    <th>Metric</th>
                    <th>Observed</th>
                    <th>Baseline</th>
                    <th>Z-Score</th>
                    <th>Severity</th>
                    <th>Description</th>
                </tr>
            </thead>
            <tbody>
                {anomaly_table_body}
            </tbody>
        </table>

        <h2>3. Browser Forensics & Flagged Domains</h2>
        <table>
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Domain</th>
                    <th>Type</th>
                    <th>Title</th>
                    <th>Flagged Reason</th>
                </tr>
            </thead>
            <tbody>
                {browser_table_body}
            </tbody>
        </table>

        <h2>4. Hardware & System Metadata</h2>
        <div class="meta-card">
            <div><strong>System Hostname:</strong> <code>{self.disk_metadata.hostname if self.disk_metadata else 'N/A'}</code></div>
            <div><strong>System UUID:</strong> <code>{self.disk_metadata.system_uuid if self.disk_metadata else 'N/A'}</code></div>
            <div><strong>OS Details:</strong> {self.disk_metadata.os_name if self.disk_metadata else 'N/A'} ({self.disk_metadata.os_version if self.disk_metadata else ''})</div>
            <div><strong>Hardware Specs:</strong> {self.disk_metadata.cpu_architecture if self.disk_metadata else ''}, {self.disk_metadata.total_ram_gb if self.disk_metadata else ''} GB RAM</div>
            {usb_items_html}
        </div>

        <h2>5. Forensic Exfiltration Timeline</h2>
        <div class="timeline-container">
            {timeline_html}
        </div>
    </div>
</body>
</html>
"""
        with open(output_filepath, "w", encoding="utf-8") as f:
            f.write(html_content)
