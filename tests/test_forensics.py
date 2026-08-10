import unittest
import os
import tempfile
import json
import sqlite3
from network_analyzer import PCAPParser, PacketHeader, AnomalyDetector, IPIsolator
from forensics import BrowserForensicsParser, HardwareMetadataExtractor, ExfiltrationTracer
from reporting import ReportGenerator

class TestDigitalForensics(unittest.TestCase):

    def test_pcap_json_parser(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([
                {"timestamp": 100.0, "src_ip": "1.2.3.4", "dst_ip": "192.168.1.10", "src_port": 1234, "dst_port": 80, "protocol": "TCP", "length": 500, "flags": ["SYN"]}
            ], f)
            filepath = f.name

        try:
            parser = PCAPParser(filepath)
            packets = parser.parse()
            self.assertEqual(len(packets), 1)
            self.assertEqual(packets[0].src_ip, "1.2.3.4")
            self.assertEqual(packets[0].protocol, "TCP")
        finally:
            os.remove(filepath)

    def test_anomaly_detection(self):
        packets = []
        for w in range(5):
            base_t = w * 5.0
            for i in range(10):
                packets.append(PacketHeader(
                    timestamp=base_t + i * 0.1,
                    src_ip="10.0.0.1",
                    dst_ip="192.168.1.1",
                    src_port=100 + i,
                    dst_port=80,
                    protocol="TCP",
                    length=100
                ))

        burst_t = 25.0
        for i in range(50):
            packets.append(PacketHeader(
                timestamp=burst_t + i * 0.01,
                src_ip="198.51.100.45",
                dst_ip="192.168.1.1",
                src_port=500,
                dst_port=80,
                protocol="TCP",
                length=100000
            ))

        detector = AnomalyDetector(window_size_seconds=5.0, z_threshold=1.5)
        anomalies = detector.detect_anomalies(packets)
        self.assertTrue(len(anomalies) > 0)

    def test_attacker_ip_isolation_and_xmas_scan(self):
        packets = [
            PacketHeader(timestamp=1.0 + (port * 0.1), src_ip="203.0.113.89", dst_ip="192.168.1.1", src_port=50000, dst_port=port, protocol="TCP", length=64, flags=["SYN"])
            for port in range(1, 30)
        ]
        packets.append(PacketHeader(
            timestamp=5.0, src_ip="203.0.113.89", dst_ip="192.168.1.1", src_port=50000, dst_port=80, protocol="TCP", length=64, flags=["FIN", "URG", "PSH"]
        ))

        isolator = IPIsolator()
        attackers = isolator.isolate_attackers(packets)
        self.assertEqual(len(attackers), 1)
        self.assertEqual(attackers[0].ip_address, "203.0.113.89")
        self.assertTrue(attackers[0].is_attacker)
        self.assertIn("TCP Xmas Tree Scan Detection", attackers[0].attack_vectors)

    def test_browser_sqlite_parser(self):
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
            db_path = f.name

        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        cursor.execute("CREATE TABLE urls (url TEXT, title TEXT, visit_count INT, typed_count INT, last_visit_time INT)")
        cursor.execute("INSERT INTO urls VALUES ('https://pastebin.com/raw/exfil', 'Pastebin Raw', 1, 0, 13420000000000000)")
        conn.commit()
        conn.close()

        try:
            parser = BrowserForensicsParser(db_path)
            artifacts = parser.parse()
            self.assertEqual(len(artifacts), 1)
            self.assertTrue(artifacts[0].is_suspicious)
            self.assertEqual(artifacts[0].domain, "pastebin.com")
        finally:
            os.remove(db_path)

    def test_live_hardware_metadata_extraction(self):
        extractor = HardwareMetadataExtractor("live")
        metadata = extractor.extract()
        self.assertIsNotNone(metadata.hostname)
        self.assertIsNotNone(metadata.system_uuid)
        self.assertTrue(len(metadata.network_adapters) > 0)

    def test_report_generation(self):
        tracer = ExfiltrationTracer()
        incident = tracer.correlate([], [], [])
        reporter = ReportGenerator(incident, [], [], [], None)

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f_json:
            json_path = f_json.name
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f_html:
            html_path = f_html.name
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as f_md:
            md_path = f_md.name

        try:
            reporter.generate_json(json_path)
            reporter.generate_html(html_path)
            reporter.generate_markdown(md_path)

            self.assertTrue(os.path.getsize(json_path) > 0)
            self.assertTrue(os.path.getsize(html_path) > 0)
            self.assertTrue(os.path.getsize(md_path) > 0)
        finally:
            for p in [json_path, html_path, md_path]:
                if os.path.exists(p):
                    os.remove(p)

if __name__ == "__main__":
    unittest.main()
