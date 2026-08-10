import os
import json
import sqlite3
import random
import time

def generate_sample_data(output_dir: str = "sample_data"):
    os.makedirs(output_dir, exist_ok=True)

    pcap_json_path = os.path.join(output_dir, "network_traffic.json")
    packets = []
    base_time = 1770630000.0

    for i in range(100):
        t = base_time + (i * 0.1)
        packets.append({
            "timestamp": t,
            "src_ip": "192.168.1.105",
            "dst_ip": "142.250.190.46",
            "src_port": 52140 + (i % 10),
            "dst_port": 443,
            "protocol": "TCP",
            "length": random.randint(120, 1500),
            "flags": ["ACK", "PSH"],
            "payload_summary": "HTTPS Request"
        })

    for i in range(50):
        t = base_time + 15.0 + (i * 0.05)
        packets.append({
            "timestamp": t,
            "src_ip": "198.51.100.45",
            "dst_ip": "192.168.1.105",
            "src_port": 4444,
            "dst_port": 8080,
            "protocol": "TCP",
            "length": 150000,
            "flags": ["ACK", "PSH"],
            "payload_summary": "Exfiltrated Data Stream Chunk"
        })

    for port in range(20, 50):
        t = base_time + 25.0 + (port * 0.02)
        packets.append({
            "timestamp": t,
            "src_ip": "203.0.113.89",
            "dst_ip": "192.168.1.105",
            "src_port": 61200,
            "dst_port": port * 10,
            "protocol": "TCP",
            "length": 64,
            "flags": ["SYN"],
            "payload_summary": "TCP SYN Sweep Probe"
        })

    with open(pcap_json_path, "w", encoding="utf-8") as f:
        json.dump(packets, f, indent=2)
    print(f"[+] Created synthetic network capture: {pcap_json_path}")

    sqlite_path = os.path.join(output_dir, "chrome_history.sqlite")
    if os.path.exists(sqlite_path):
        os.remove(sqlite_path)

    conn = sqlite3.connect(sqlite_path)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url TEXT,
            title TEXT,
            visit_count INTEGER,
            typed_count INTEGER,
            last_visit_time INTEGER
        )
    """)

    cursor.execute("""
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            target_path TEXT,
            start_time INTEGER,
            received_bytes INTEGER,
            referrer TEXT,
            site_url TEXT
        )
    """)

    webkit_base = 13420000000000000

    urls_data = [
        ("https://www.google.com/search?q=cybersecurity", "Google Search", 12, 5, webkit_base),
        ("https://github.com/Funkevi", "GitHub - Funkevi", 8, 3, webkit_base + 3600000000),
        ("http://198.51.100.45/exfil_portal", "Direct IP Connection", 2, 1, webkit_base + 7200000000),
        ("https://pastebin.com/raw/malicious_script_v2", "Pastebin Raw Payload", 1, 0, webkit_base + 10800000000),
        ("https://anonfiles.com/download/exfil_data.zip", "AnonFiles Exfil Storage", 3, 1, webkit_base + 14400000000)
    ]
    cursor.executemany("INSERT INTO urls VALUES (NULL, ?, ?, ?, ?, ?)", urls_data)

    downloads_data = [
        ("C:\\Users\\Victim\\Downloads\\invoice_2026.pdf.exe", webkit_base + 8000000000, 4850000, "https://anonfiles.com/download/payload", "http://198.51.100.45/payload.exe"),
        ("C:\\Users\\Victim\\Downloads\\stolen_database_backup.zip", webkit_base + 15000000000, 245000000, "http://198.51.100.45/exfil", "http://198.51.100.45/exfil_data.zip")
    ]
    cursor.executemany("INSERT INTO downloads VALUES (NULL, ?, ?, ?, ?, ?)", downloads_data)

    conn.commit()
    conn.close()
    print(f"[+] Created synthetic Chrome history SQLite: {sqlite_path}")

    disk_json_path = os.path.join(output_dir, "disk_metadata.json")
    disk_data = {
        "hostname": "DFIR-INVESTIGATION-WKS01",
        "system_uuid": "A89F-4412-BC90-7812DF912401",
        "os_name": "Windows 11 Enterprise x64",
        "os_version": "10.0.22631 Build 22631",
        "cpu_architecture": "x86_64",
        "total_ram_gb": 32.0,
        "disk_drives": [
            {"device": "\\\\.\\PhysicalDrive0", "model": "NVMe Samsung SSD 980 PRO 1TB", "size_gb": 1000.2},
            {"device": "\\\\.\\PhysicalDrive1", "model": "Kingston DataTraveler 3.0 USB", "size_gb": 64.0}
        ],
        "usb_history": [
            {
                "device_id": "USB\\VID_0951&PID_1666\\00187D0F1B9C",
                "vendor_name": "Kingston Technology",
                "product_name": "DataTraveler 3.0 Flash Drive",
                "serial_number": "00187D0F1B9C",
                "first_connected": "2026-08-01 14:22:10 UTC",
                "last_connected": "2026-08-10 10:15:44 UTC",
                "drive_letter": "E:"
            }
        ],
        "network_adapters": [
            {
                "interface_name": "Ethernet Adapter (Intel I219-LM)",
                "mac_address": "00:1A:2B:3C:4D:5E",
                "ip_addresses": ["192.168.1.105"],
                "dhcp_enabled": True
            }
        ],
        "user_accounts": [
            {"username": "Administrator", "sid": "S-1-5-21-34981-500", "role": "Domain Admin"},
            {"username": "VictimUser", "sid": "S-1-5-21-34981-1001", "role": "Standard User"}
        ]
    }

    with open(disk_json_path, "w", encoding="utf-8") as f:
        json.dump(disk_data, f, indent=2)
    print(f"[+] Created synthetic disk metadata JSON: {disk_json_path}")

if __name__ == "__main__":
    generate_sample_data()
