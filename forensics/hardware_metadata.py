import json
import os
import platform
import socket
import uuid
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

@dataclass
class USBDeviceArtifact:
    device_id: str
    vendor_name: str
    product_name: str
    serial_number: str
    first_connected: str
    last_connected: str
    drive_letter: Optional[str] = None

@dataclass
class NetworkAdapterArtifact:
    interface_name: str
    mac_address: str
    ip_addresses: List[str]
    dhcp_enabled: bool

@dataclass
class DiskMetadata:
    hostname: str
    system_uuid: str
    os_name: str
    os_version: str
    cpu_architecture: str
    total_ram_gb: float
    disk_drives: List[Dict[str, Any]]
    usb_history: List[USBDeviceArtifact] = field(default_factory=list)
    network_adapters: List[NetworkAdapterArtifact] = field(default_factory=list)
    user_accounts: List[Dict[str, str]] = field(default_factory=list)

class HardwareMetadataExtractor:
    def __init__(self, metadata_filepath: Optional[str] = None):
        self.metadata_filepath = metadata_filepath

    def extract(self) -> DiskMetadata:
        if not self.metadata_filepath or self.metadata_filepath == "live" or not os.path.exists(self.metadata_filepath):
            return self.extract_live_system()

        with open(self.metadata_filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        usb_list: List[USBDeviceArtifact] = []
        for usb in data.get("usb_history", []):
            usb_list.append(USBDeviceArtifact(
                device_id=usb.get("device_id", "UNKNOWN"),
                vendor_name=usb.get("vendor_name", "Generic"),
                product_name=usb.get("product_name", "Flash Drive"),
                serial_number=usb.get("serial_number", "N/A"),
                first_connected=usb.get("first_connected", "N/A"),
                last_connected=usb.get("last_connected", "N/A"),
                drive_letter=usb.get("drive_letter")
            ))

        net_list: List[NetworkAdapterArtifact] = []
        for net in data.get("network_adapters", []):
            net_list.append(NetworkAdapterArtifact(
                interface_name=net.get("interface_name", "eth0"),
                mac_address=net.get("mac_address", "00:00:00:00:00:00"),
                ip_addresses=net.get("ip_addresses", []),
                dhcp_enabled=net.get("dhcp_enabled", True)
            ))

        return DiskMetadata(
            hostname=data.get("hostname", "UNKNOWN-HOST"),
            system_uuid=data.get("system_uuid", "00000000-0000-0000-0000-000000000000"),
            os_name=data.get("os_name", "Windows 11 Enterprise"),
            os_version=data.get("os_version", "10.0.22631"),
            cpu_architecture=data.get("cpu_architecture", "x86_64"),
            total_ram_gb=float(data.get("total_ram_gb", 16.0)),
            disk_drives=data.get("disk_drives", []),
            usb_history=usb_list,
            network_adapters=net_list,
            user_accounts=data.get("user_accounts", [])
        )

    def extract_live_system(self) -> DiskMetadata:
        hostname = socket.gethostname()
        try:
            ip_addr = socket.gethostbyname(hostname)
        except Exception:
            ip_addr = "127.0.0.1"

        mac_num = uuid.getnode()
        mac_str = ':'.join(("%012X" % mac_num)[i:i+2] for i in range(0, 12, 2))

        net_adapter = NetworkAdapterArtifact(
            interface_name="Primary Network Adapter",
            mac_address=mac_str,
            ip_addresses=[ip_addr],
            dhcp_enabled=True
        )

        return DiskMetadata(
            hostname=hostname,
            system_uuid=str(uuid.UUID(int=mac_num)),
            os_name=f"{platform.system()} {platform.release()}",
            os_version=platform.version(),
            cpu_architecture=platform.machine(),
            total_ram_gb=16.0,
            disk_drives=[{"device": "Local Drive", "model": "Physical Drive", "size_gb": 512.0}],
            usb_history=[],
            network_adapters=[net_adapter],
            user_accounts=[{"username": os.getlogin() if hasattr(os, "getlogin") else "User", "role": "Local User"}]
        )
