import math
from dataclasses import dataclass, field
from typing import List, Dict, Any, Tuple
from .pcap_parser import PacketHeader

@dataclass
class TrafficAnomaly:
    window_start: float
    window_end: float
    metric: str
    observed_value: float
    baseline_mean: float
    z_score: float
    severity: str
    description: str
    affected_ips: List[str] = field(default_factory=list)

class AnomalyDetector:
    def __init__(self, window_size_seconds: float = 5.0, z_threshold: float = 2.0):
        self.window_size = window_size_seconds
        self.z_threshold = z_threshold

    def detect_anomalies(self, packets: List[PacketHeader]) -> List[TrafficAnomaly]:
        if not packets:
            return []

        sorted_packets = sorted(packets, key=lambda p: p.timestamp)
        start_time = sorted_packets[0].timestamp
        end_time = sorted_packets[-1].timestamp

        windows_map: Dict[int, Dict[str, Any]] = {}

        for p in sorted_packets:
            w_idx = int((p.timestamp - start_time) / self.window_size)
            if w_idx not in windows_map:
                w_start = start_time + (w_idx * self.window_size)
                windows_map[w_idx] = {
                    "start": w_start,
                    "end": w_start + self.window_size,
                    "bytes": 0,
                    "count": 0,
                    "packets": [],
                    "src_ports_map": {}
                }

            w = windows_map[w_idx]
            w["bytes"] += p.length
            w["count"] += 1
            w["packets"].append(p)
            if p.dst_port > 0:
                w["src_ports_map"].setdefault(p.src_ip, set()).add(p.dst_port)

        windows = [windows_map[k] for k in sorted(windows_map.keys())]
        if not windows:
            return []

        anomalies: List[TrafficAnomaly] = []

        bytes_list = [w["bytes"] for w in windows]
        mean_bytes, std_bytes = self._calc_stats(bytes_list)

        for w in windows:
            val = w["bytes"]
            z = (val - mean_bytes) / std_bytes if std_bytes > 0 else 0
            if z >= self.z_threshold:
                severity = "CRITICAL" if z >= 4.0 else ("HIGH" if z >= 3.0 else "MEDIUM")
                active_ips = list(set(p.src_ip for p in w["packets"]))
                anomalies.append(TrafficAnomaly(
                    window_start=w["start"],
                    window_end=w["end"],
                    metric="byte_volume",
                    observed_value=float(val),
                    baseline_mean=float(mean_bytes),
                    z_score=float(round(z, 2)),
                    severity=severity,
                    description=f"Traffic volume spike detected: {val:,} bytes ({round(z, 2)} std devs above mean)",
                    affected_ips=active_ips
                ))

        count_list = [w["count"] for w in windows]
        mean_cnt, std_cnt = self._calc_stats(count_list)

        for w in windows:
            val = w["count"]
            z = (val - mean_cnt) / std_cnt if std_cnt > 0 else 0
            if z >= self.z_threshold:
                severity = "CRITICAL" if z >= 4.0 else ("HIGH" if z >= 3.0 else "MEDIUM")
                active_ips = list(set(p.src_ip for p in w["packets"]))
                anomalies.append(TrafficAnomaly(
                    window_start=w["start"],
                    window_end=w["end"],
                    metric="packet_rate",
                    observed_value=float(val),
                    baseline_mean=float(mean_cnt),
                    z_score=float(round(z, 2)),
                    severity=severity,
                    description=f"High packet burst detected: {val} packets ({round(z, 2)} std devs above mean)",
                    affected_ips=active_ips
                ))

        for w in windows:
            for src_ip, unique_ports in w["src_ports_map"].items():
                if len(unique_ports) >= 10:
                    anomalies.append(TrafficAnomaly(
                        window_start=w["start"],
                        window_end=w["end"],
                        metric="port_scan",
                        observed_value=float(len(unique_ports)),
                        baseline_mean=1.0,
                        z_score=float(len(unique_ports) / 2.0),
                        severity="HIGH",
                        description=f"Port sweep/reconnaissance activity from {src_ip}: {len(unique_ports)} distinct ports targeted",
                        affected_ips=[src_ip]
                    ))

        return anomalies

    @staticmethod
    def _calc_stats(values: List[float]) -> Tuple[float, float]:
        if not values:
            return 0.0, 0.0
        n = len(values)
        mean = sum(values) / n
        variance = sum((x - mean) ** 2 for x in values) / n
        std = math.sqrt(variance)
        return mean, std
