from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from network_analyzer import TrafficAnomaly, AttackerProfile
from .browser_parser import BrowserArtifact
from .hardware_metadata import DiskMetadata, USBDeviceArtifact

@dataclass
class ExfiltrationIncident:
    incident_id: str
    severity: str
    summary: str
    attacker_ips: List[str]
    suspicious_domains: List[str]
    exfiltrated_artifacts: List[str]
    usb_vectors: List[str]
    timeline_events: List[Dict[str, str]]

class ExfiltrationTracer:
    def correlate(
        self,
        anomalies: List[TrafficAnomaly],
        attacker_profiles: List[AttackerProfile],
        browser_artifacts: List[BrowserArtifact],
        disk_metadata: Optional[DiskMetadata] = None
    ) -> ExfiltrationIncident:

        attacker_ips = [a.ip_address for a in attacker_profiles if a.is_attacker or a.threat_score >= 40.0]

        suspicious_domains = list(set([
            b.domain for b in browser_artifacts if b.is_suspicious and b.domain
        ]))

        exfiltrated_artifacts = []
        for b in browser_artifacts:
            if b.artifact_type == "DOWNLOAD" and b.download_path:
                exfiltrated_artifacts.append(f"Downloaded file: {b.download_path} ({b.file_size_bytes or 0:,} bytes)")
            elif b.is_suspicious:
                exfiltrated_artifacts.append(f"Suspicious URL access: {b.url} ({b.suspicious_reason or 'Flagged domain'})")

        usb_vectors = []
        if disk_metadata and disk_metadata.usb_history:
            for usb in disk_metadata.usb_history:
                usb_vectors.append(
                    f"USB Device '{usb.product_name}' ({usb.vendor_name}, S/N: {usb.serial_number}) "
                    f"connected on drive {usb.drive_letter or 'N/A'} at {usb.last_connected}"
                )

        timeline: List[Dict[str, str]] = []

        for b in browser_artifacts:
            if b.is_suspicious or b.artifact_type == "DOWNLOAD":
                timeline.append({
                    "timestamp": b.timestamp_utc,
                    "source": "Browser Forensics",
                    "event": f"Access to {b.domain or b.url} - {b.title} [{b.artifact_type}]"
                })

        for a in anomalies:
            timeline.append({
                "timestamp": f"t={round(a.window_start, 2)}s",
                "source": "Network Threat Analyzer",
                "event": f"{a.metric.upper()} Anomaly: {a.description} (Z-Score: {a.z_score})"
            })

        if disk_metadata:
            for usb in disk_metadata.usb_history:
                timeline.append({
                    "timestamp": usb.last_connected,
                    "source": "Disk Hardware Forensics",
                    "event": f"USB Storage Device mounted: {usb.vendor_name} {usb.product_name}"
                })

        if attacker_ips and suspicious_domains:
            severity = "CRITICAL"
        elif attacker_ips or suspicious_domains or len(anomalies) >= 2:
            severity = "HIGH"
        elif anomalies or browser_artifacts:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        summary = (
            f"Forensic investigation identified {len(attacker_ips)} attacker IP(s), "
            f"{len(suspicious_domains)} suspicious domain(s), and {len(exfiltrated_artifacts)} potentially "
            f"exfiltrated data artifact(s) on target system '{disk_metadata.hostname if disk_metadata else 'Host'}'."
        )

        return ExfiltrationIncident(
            incident_id="INC-2026-DFIR-001",
            severity=severity,
            summary=summary,
            attacker_ips=attacker_ips,
            suspicious_domains=suspicious_domains,
            exfiltrated_artifacts=exfiltrated_artifacts,
            usb_vectors=usb_vectors,
            timeline_events=timeline
        )
