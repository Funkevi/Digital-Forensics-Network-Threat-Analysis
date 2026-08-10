import argparse
import sys
import os
from network_analyzer import PCAPParser, AnomalyDetector, IPIsolator
from forensics import BrowserForensicsParser, HardwareMetadataExtractor, ExfiltrationTracer
from reporting import ReportGenerator
from sample_data_generator import generate_sample_data

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    console = Console()
    HAS_RICH = True
except ImportError:
    HAS_RICH = False

def main():
    parser = argparse.ArgumentParser(
        description="Digital Forensics & Network Threat Analysis Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", help="Sub-commands")

    subparsers.add_parser("generate-sample", help="Generate sample PCAP, browser DB, and disk metadata for testing")

    analyze_parser = subparsers.add_parser("analyze", help="Run full forensic and network threat analysis")
    analyze_parser.add_argument("--pcap", type=str, required=True, help="Path to packet capture file (.pcap or .json)")
    analyze_parser.add_argument("--browser", type=str, required=False, help="Path to browser SQLite database or JSON export")
    analyze_parser.add_argument("--disk", type=str, required=False, default="live", help="Path to disk/system metadata JSON file or 'live'")
    analyze_parser.add_argument("--out-html", type=str, default="forensic_report.html", help="HTML report output path")
    analyze_parser.add_argument("--out-md", type=str, default="forensic_report.md", help="Markdown report output path")
    analyze_parser.add_argument("--out-json", type=str, default="forensic_report.json", help="JSON report output path")

    args = parser.parse_args()

    if args.command == "generate-sample":
        generate_sample_data()
        return

    if args.command == "analyze":
        run_analysis(args)
        return

    parser.print_help()

def run_analysis(args):
    print("=" * 70)
    print(" DIGITAL FORENSICS & NETWORK THREAT ANALYSIS ENGINE")
    print("=" * 70)

    print(f"\n[*] Parsing packet capture from: {args.pcap}")
    pcap_parser = PCAPParser(args.pcap)
    packets = pcap_parser.parse()
    print(f"[+] Loaded {len(packets):,} network packets.")

    print("[*] Running statistical volume anomaly detection...")
    detector = AnomalyDetector(window_size_seconds=5.0, z_threshold=2.0)
    anomalies = detector.detect_anomalies(packets)
    print(f"[+] Detected {len(anomalies)} traffic anomaly event(s).")

    print("[*] Evaluating threat metrics & isolating attacker IP addresses...")
    isolator = IPIsolator()
    attacker_profiles = isolator.isolate_attackers(packets)
    print(f"[+] Isolated {len(attacker_profiles)} high-threat IP address(es).")

    browser_artifacts = []
    if args.browser and os.path.exists(args.browser):
        print(f"\n[*] Parsing browser history database: {args.browser}")
        b_parser = BrowserForensicsParser(args.browser)
        browser_artifacts = b_parser.parse()
        susp_count = sum(1 for b in browser_artifacts if b.is_suspicious)
        print(f"[+] Extracted {len(browser_artifacts)} browser artifacts ({susp_count} flagged suspicious/malicious).")

    print(f"\n[*] Extracting disk & hardware metadata ({args.disk})...")
    hw_extractor = HardwareMetadataExtractor(args.disk)
    disk_metadata = hw_extractor.extract()
    print(f"[+] Extracted metadata for target system '{disk_metadata.hostname}' (UUID: {disk_metadata.system_uuid}).")

    print("\n[*] Correlating cross-domain evidence & reconstructing exfiltration timeline...")
    tracer = ExfiltrationTracer()
    incident = tracer.correlate(anomalies, attacker_profiles, browser_artifacts, disk_metadata)
    print(f"[+] Incident Summary: Severity={incident.severity} | Attacker IPs={len(incident.attacker_ips)} | Suspicious Domains={len(incident.suspicious_domains)}")

    _print_terminal_summary(attacker_profiles, anomalies, browser_artifacts, incident)

    print(f"\n[*] Generating executive HTML report: {args.out_html}")
    reporter = ReportGenerator(incident, attacker_profiles, anomalies, browser_artifacts, disk_metadata)
    reporter.generate_html(args.out_html)

    print(f"[*] Generating executive Markdown report: {args.out_md}")
    reporter.generate_markdown(args.out_md)

    if args.out_json:
        print(f"[*] Generating executive JSON report: {args.out_json}")
        reporter.generate_json(args.out_json)

    print("\n[+] Forensic investigation completed successfully.")

def _print_terminal_summary(attacker_profiles, anomalies, browser_artifacts, incident):
    if HAS_RICH:
        table = Table(title="Isolated Attacker IP Scorecard", show_header=True, header_style="bold magenta")
        table.add_column("Attacker IP", style="cyan")
        table.add_column("Threat Score", justify="right")
        table.add_column("Risk Level", style="bold red")
        table.add_column("Bytes Sent", justify="right")
        table.add_column("Target Ports")
        table.add_column("Attack Vectors")

        for a in attacker_profiles:
            table.add_row(
                a.ip_address,
                f"{a.threat_score}/100",
                a.risk_level,
                f"{a.total_bytes_sent:,}",
                str(a.distinct_target_ports),
                ", ".join(a.attack_vectors)
            )
        console.print(table)

        if anomalies:
            anom_table = Table(title="Traffic Volume Anomalies", show_header=True, header_style="bold yellow")
            anom_table.add_column("Metric", style="cyan")
            anom_table.add_column("Observed Value", justify="right")
            anom_table.add_column("Z-Score", justify="right")
            anom_table.add_column("Severity", style="bold red")
            anom_table.add_column("Description")
            for an in anomalies:
                anom_table.add_row(
                    an.metric,
                    f"{an.observed_value:,.1f}",
                    str(an.z_score),
                    an.severity,
                    an.description
                )
            console.print(anom_table)
    else:
        print("\n--- Isolated Attacker IP Scorecard ---")
        for a in attacker_profiles:
            print(f"IP: {a.ip_address} | Score: {a.threat_score}/100 | Risk: {a.risk_level} | Vectors: {', '.join(a.attack_vectors)}")

if __name__ == "__main__":
    main()
