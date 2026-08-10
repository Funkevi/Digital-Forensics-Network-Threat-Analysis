import ipaddress
from dataclasses import dataclass, field
from typing import List, Dict, Any, Set
from .pcap_parser import PacketHeader

@dataclass
class AttackerProfile:
    ip_address: str
    threat_score: float
    risk_level: str
    total_bytes_sent: int
    total_packets_sent: int
    distinct_target_ports: int
    flag_anomalies: List[str]
    attack_vectors: List[str]
    is_attacker: bool = False

class IPIsolator:
    def __init__(self, internal_subnet: str = "192.168.0.0/16"):
        self.internal_subnet = internal_subnet

    def isolate_attackers(self, packets: List[PacketHeader]) -> List[AttackerProfile]:
        profiles_map: Dict[str, Dict[str, Any]] = {}

        for p in packets:
            src = p.src_ip
            if src not in profiles_map:
                profiles_map[src] = {
                    "bytes": 0,
                    "packets": 0,
                    "target_ports": set(),
                    "syn_count": 0,
                    "ack_count": 0,
                    "rst_count": 0,
                    "null_scan": 0,
                    "xmas_scan": 0,
                    "attack_vectors": set()
                }

            p_entry = profiles_map[src]
            p_entry["bytes"] += p.length
            p_entry["packets"] += 1
            if p.dst_port > 0:
                p_entry["target_ports"].add(p.dst_port)

            flags_set = set(p.flags)
            if "SYN" in flags_set and "ACK" not in flags_set:
                p_entry["syn_count"] += 1
            if "ACK" in flags_set:
                p_entry["ack_count"] += 1
            if "RST" in flags_set:
                p_entry["rst_count"] += 1
            if not flags_set:
                p_entry["null_scan"] += 1
            if {"FIN", "URG", "PSH"}.issubset(flags_set):
                p_entry["xmas_scan"] += 1

        attacker_list: List[AttackerProfile] = []

        for ip, stats in profiles_map.items():
            if ip in ("0.0.0.0", "255.255.255.255", "127.0.0.1"):
                continue

            threat_score = 0.0
            attack_vectors: Set[str] = set()
            flag_anomalies: List[str] = []

            is_external = True
            try:
                ip_obj = ipaddress.ip_address(ip)
                if ip_obj.is_private or ip_obj.is_loopback:
                    is_external = False
            except ValueError:
                pass

            unique_ports = len(stats["target_ports"])
            if unique_ports >= 15:
                threat_score += 35.0
                attack_vectors.add("Port Scanning / Network Reconnaissance")
            elif unique_ports >= 5:
                threat_score += 15.0

            syns = stats["syn_count"]
            acks = stats["ack_count"]
            if syns >= 15 and (acks == 0 or syns / (acks + 1) >= 4.0):
                threat_score += 30.0
                attack_vectors.add("SYN Flood / TCP Connection Exhaustion")
                flag_anomalies.append("Unanswered SYN requests")

            total_bytes = stats["bytes"]
            if total_bytes > 5_000_000:
                threat_score += 25.0
                attack_vectors.add("High Volume Data Transfer / Exfiltration")

            if stats["null_scan"] > 0:
                threat_score += 20.0
                attack_vectors.add("TCP Null Scan Detection")
                flag_anomalies.append("Empty TCP flags")
            if stats["xmas_scan"] > 0:
                threat_score += 25.0
                attack_vectors.add("TCP Xmas Tree Scan Detection")
                flag_anomalies.append("FIN+URG+PSH TCP flags set")

            if is_external and threat_score > 0:
                threat_score += 10.0

            final_score = min(round(threat_score, 1), 100.0)

            risk_level = "LOW"
            is_attacker = False
            if final_score >= 70.0:
                risk_level = "CRITICAL"
                is_attacker = True
            elif final_score >= 40.0:
                risk_level = "HIGH"
                is_attacker = True
            elif final_score >= 20.0:
                risk_level = "MEDIUM"

            if is_attacker or final_score >= 20.0:
                attacker_list.append(AttackerProfile(
                    ip_address=ip,
                    threat_score=final_score,
                    risk_level=risk_level,
                    total_bytes_sent=total_bytes,
                    total_packets_sent=stats["packets"],
                    distinct_target_ports=unique_ports,
                    flag_anomalies=flag_anomalies,
                    attack_vectors=list(attack_vectors),
                    is_attacker=is_attacker
                ))

        attacker_list.sort(key=lambda a: a.threat_score, reverse=True)
        return attacker_list
