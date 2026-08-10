import os
import struct
import socket
import json
import importlib
import importlib.util
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Union

@dataclass
class PacketHeader:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    flags: List[str] = field(default_factory=list)
    payload_summary: str = ""

class PCAPParser:
    def __init__(self, filepath: str):
        self.filepath: str = filepath

    def parse(self) -> List[PacketHeader]:
        filepath: str = self.filepath
        if not filepath or not os.path.exists(filepath):
            raise FileNotFoundError(f"Packet capture file not found: {filepath}")

        if filepath.lower().endswith(".json"):
            return self._parse_json_capture()

        if importlib.util.find_spec("scapy") is not None:
            try:
                scapy_all = importlib.import_module("scapy.all")
                rdpcap = getattr(scapy_all, "rdpcap")
                IP = getattr(scapy_all, "IP")
                IPv6 = getattr(scapy_all, "IPv6")
                TCP = getattr(scapy_all, "TCP")
                UDP = getattr(scapy_all, "UDP")
                ICMP = getattr(scapy_all, "ICMP")

                packets = rdpcap(filepath)
                parsed_packets: List[PacketHeader] = []
                for pkt in packets:
                    src_ip: Optional[str] = None
                    dst_ip: Optional[str] = None

                    if IP in pkt:
                        src_ip = str(pkt[IP].src)
                        dst_ip = str(pkt[IP].dst)
                    elif IPv6 in pkt:
                        src_ip = str(pkt[IPv6].src)
                        dst_ip = str(pkt[IPv6].dst)

                    if isinstance(src_ip, str) and isinstance(dst_ip, str):
                        proto: str = "OTHER"
                        src_port: int = 0
                        dst_port: int = 0
                        flags: List[str] = []

                        if TCP in pkt:
                            proto = "TCP"
                            src_port = int(pkt[TCP].sport)
                            dst_port = int(pkt[TCP].dport)
                            f_str = str(pkt[TCP].flags)
                            if 'S' in f_str: flags.append("SYN")
                            if 'A' in f_str: flags.append("ACK")
                            if 'F' in f_str: flags.append("FIN")
                            if 'R' in f_str: flags.append("RST")
                            if 'P' in f_str: flags.append("PSH")
                            if 'U' in f_str: flags.append("URG")
                        elif UDP in pkt:
                            proto = "UDP"
                            src_port = int(pkt[UDP].sport)
                            dst_port = int(pkt[UDP].dport)
                        elif ICMP in pkt:
                            proto = "ICMP"

                        payload_str: str = repr(pkt.payload)[:100] if hasattr(pkt, "payload") else ""

                        parsed_packets.append(PacketHeader(
                            timestamp=float(pkt.time),
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=src_port,
                            dst_port=dst_port,
                            protocol=proto,
                            length=len(pkt),
                            flags=flags,
                            payload_summary=payload_str
                        ))
                if parsed_packets:
                    return parsed_packets
            except Exception:
                pass

        return self._parse_binary_pcap()

    def _parse_binary_pcap(self) -> List[PacketHeader]:
        parsed_packets: List[PacketHeader] = []
        filepath: str = self.filepath
        try:
            with open(filepath, "rb") as f:
                global_header = f.read(24)
                if len(global_header) < 24:
                    return self._parse_json_capture()

                magic = global_header[:4]
                if magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
                    endian = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
                    is_nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
                else:
                    return self._parse_json_capture()

                link_type = struct.unpack(f"{endian}I", global_header[20:24])[0]

                while True:
                    packet_header_data = f.read(16)
                    if len(packet_header_data) < 16:
                        break
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", packet_header_data)

                    if incl_len > 262144:
                        break

                    packet_data = f.read(incl_len)
                    if len(packet_data) < incl_len:
                        break

                    ip_version = 4
                    ip_start = 0

                    if link_type == 1:
                        if len(packet_data) < 14: continue
                        eth_type = struct.unpack(">H", packet_data[12:14])[0]
                        ip_start = 14
                        if eth_type == 0x8100:
                            if len(packet_data) < 18: continue
                            eth_type = struct.unpack(">H", packet_data[16:18])[0]
                            ip_start = 18

                        if eth_type == 0x0800:
                            ip_version = 4
                        elif eth_type == 0x86DD:
                            ip_version = 6
                        else:
                            continue

                    elif link_type == 113:
                        if len(packet_data) < 16: continue
                        eth_type = struct.unpack(">H", packet_data[14:16])[0]
                        ip_start = 16
                        if eth_type == 0x0800: ip_version = 4
                        elif eth_type == 0x86DD: ip_version = 6
                        else: continue

                    elif link_type == 101:
                        ip_start = 0
                        ip_version = 4 if (packet_data[0] >> 4) == 4 else 6

                    if ip_version == 4:
                        ip_header = packet_data[ip_start:ip_start + 20]
                        if len(ip_header) < 20: continue
                        ihl = (ip_header[0] & 0x0F) * 4
                        protocol_num = ip_header[9]
                        src_ip = socket.inet_ntoa(ip_header[12:16])
                        dst_ip = socket.inet_ntoa(ip_header[16:20])
                        transport_start = ip_start + ihl
                    else:
                        ip_header = packet_data[ip_start:ip_start + 40]
                        if len(ip_header) < 40: continue
                        protocol_num = ip_header[6]
                        src_ip = socket.inet_ntop(socket.AF_INET6, ip_header[8:24])
                        dst_ip = socket.inet_ntop(socket.AF_INET6, ip_header[24:40])
                        transport_start = ip_start + 40

                    proto = "OTHER"
                    src_port, dst_port = 0, 0
                    flags = []

                    transport_header = packet_data[transport_start:]
                    if protocol_num == 6 and len(transport_header) >= 20:
                        proto = "TCP"
                        src_port, dst_port = struct.unpack(">HH", transport_header[:4])
                        flag_byte = transport_header[13]
                        if flag_byte & 0x02: flags.append("SYN")
                        if flag_byte & 0x10: flags.append("ACK")
                        if flag_byte & 0x01: flags.append("FIN")
                        if flag_byte & 0x04: flags.append("RST")
                        if flag_byte & 0x08: flags.append("PSH")
                        if flag_byte & 0x20: flags.append("URG")
                    elif protocol_num == 17 and len(transport_header) >= 8:
                        proto = "UDP"
                        src_port, dst_port = struct.unpack(">HH", transport_header[:4])
                    elif protocol_num in (1, 58):
                        proto = "ICMP"

                    ts_val = ts_sec + (ts_usec / 1e9 if is_nano else ts_usec / 1e6)
                    parsed_packets.append(PacketHeader(
                        timestamp=ts_val,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        protocol=proto,
                        length=orig_len,
                        flags=flags,
                        payload_summary=f"Length: {incl_len} bytes"
                    ))
        except Exception:
            return self._parse_json_capture()

        return parsed_packets

    def _parse_json_capture(self) -> List[PacketHeader]:
        parsed_packets: List[PacketHeader] = []
        filepath: str = self.filepath
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
                packet_list = data if isinstance(data, list) else data.get("packets", data.get("traffic", []))
                for item in packet_list:
                    parsed_packets.append(PacketHeader(
                        timestamp=float(item.get("timestamp", 0)),
                        src_ip=str(item.get("src_ip", "0.0.0.0")),
                        dst_ip=str(item.get("dst_ip", "0.0.0.0")),
                        src_port=int(item.get("src_port", 0)),
                        dst_port=int(item.get("dst_port", 0)),
                        protocol=str(item.get("protocol", "TCP")),
                        length=int(item.get("length", 64)),
                        flags=list(item.get("flags", [])),
                        payload_summary=str(item.get("payload_summary", ""))
                    ))
        except Exception:
            pass
        return parsed_packets
