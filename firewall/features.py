"""Feature extraction shared by live detection (sentinel.py), data
collection (record.py) and training (ml/train.py).

For every remote IP ("peer") talking to the protected host we keep the last
WINDOW seconds of packets in both directions and summarise them as a fixed
vector of numbers. The same code produces training rows and live rows, so the
model sees exactly the same kind of input in the lab and in the demo.
"""
from collections import defaultdict, deque

from scapy.all import IP

WINDOW = 2.0  # seconds of traffic summarised per row

FEATURES = [
    "pkts_in",           # packets from peer
    "bytes_in",          # bytes from peer
    "mean_len_in",       # average packet size from peer
    "syn_in",            # TCP SYN (no ACK): connection attempts
    "syn_ratio",         # syn_in / pkts_in
    "stealth_in",        # TCP with no SYN/ACK/RST: FIN / NULL / XMAS probes
    "rst_in",            # TCP RST from peer
    "ack_in",            # bare ACKs with no data (ACK scans look like this)
    "payload_in",        # TCP packets from peer carrying data (real requests)
    "udp_in",
    "icmp_in",
    "dports",            # distinct destination ports touched
    "pkts_out",          # packets we sent back
    "synack_out",        # SYN-ACKs we sent (open port answered)
    "rst_out",           # RSTs we sent (closed port / refused)
    "icmp_unreach_out",  # ICMP unreachable we sent (closed UDP port)
    "handshake_ratio",   # payload_in / syn_in: ~1 for real clients, ~0 for scans/floods
]

TCP_P, UDP_P, ICMP_P = 6, 17, 1


class Tracker:
    """Sliding-window per-peer packet summary. Not thread-safe: callers lock."""

    def __init__(self, my_ip: str, window: float = WINDOW):
        self.my_ip = my_ip
        self.window = window
        self.events: dict[str, deque] = defaultdict(deque)

    def add(self, pkt, now: float) -> None:
        if IP not in pkt:
            return
        ip = pkt[IP]
        if ip.src == self.my_ip:
            peer, out = ip.dst, True
        elif ip.dst == self.my_ip:
            peer, out = ip.src, False
        else:
            return

        l4 = ip.payload
        flags = dport = payload = 0
        icmp_type = -1
        if ip.proto == TCP_P and hasattr(l4, "flags"):
            flags, dport = int(l4.flags), l4.dport
            # use header lengths, not len(payload): ethernet padding is not data
            payload = max(0, ip.len - ip.ihl * 4 - l4.dataofs * 4)
        elif ip.proto == UDP_P and hasattr(l4, "dport"):
            dport = l4.dport
        elif ip.proto == ICMP_P and hasattr(l4, "type"):
            icmp_type = l4.type

        self.events[peer].append((now, out, ip.proto, flags, dport, payload, ip.len, icmp_type))

    def snapshot(self, now: float) -> dict[str, dict]:
        """Prune old packets; return {peer: features} for peers that sent us traffic."""
        cutoff = now - self.window
        result = {}
        for peer in list(self.events):
            dq = self.events[peer]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self.events[peer]
                continue
            f = compute(dq)
            if f["pkts_in"] > 0:
                result[peer] = f
        return result


def compute(events) -> dict:
    f = dict.fromkeys(FEATURES, 0)
    ports = set()
    for _, out, proto, flags, dport, payload, length, icmp_type in events:
        if out:
            f["pkts_out"] += 1
            if proto == TCP_P:
                if flags & 0x12 == 0x12:
                    f["synack_out"] += 1
                if flags & 0x04:
                    f["rst_out"] += 1
            elif proto == ICMP_P and icmp_type == 3:
                f["icmp_unreach_out"] += 1
            continue

        f["pkts_in"] += 1
        f["bytes_in"] += length
        if proto == TCP_P:
            ports.add(dport)
            if flags & 0x12 == 0x02:
                f["syn_in"] += 1
            elif not flags & 0x16:
                f["stealth_in"] += 1
            if flags & 0x04:
                f["rst_in"] += 1
            if flags == 0x10 and not payload:
                f["ack_in"] += 1
            if payload:
                f["payload_in"] += 1
        elif proto == UDP_P:
            ports.add(dport)
            f["udp_in"] += 1
        elif proto == ICMP_P:
            f["icmp_in"] += 1

    n = f["pkts_in"]
    f["mean_len_in"] = round(f["bytes_in"] / n, 2) if n else 0
    f["syn_ratio"] = round(f["syn_in"] / n, 4) if n else 0
    f["dports"] = len(ports)
    f["handshake_ratio"] = round(f["payload_in"] / max(f["syn_in"], 1), 4)
    return f
