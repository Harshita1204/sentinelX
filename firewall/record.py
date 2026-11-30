"""Record labelled training rows from live lab traffic.

Runs in the victim's network namespace (like sentinel) and writes one feature
row per second for a single peer IP, tagged with a label and a group id.
Used by ml/collect.sh — not part of the live engine.
"""
import argparse
import csv
import os
import subprocess
import threading
import time

from scapy.all import AsyncSniffer, get_if_addr

from features import FEATURES, Tracker

p = argparse.ArgumentParser()
p.add_argument("--label", required=True)
p.add_argument("--group", required=True, help="scenario id, used for honest train/test splits")
p.add_argument("--seconds", type=float, required=True)
p.add_argument("--peer", default="172.30.0.66")
p.add_argument("--out", required=True)
p.add_argument("--iface", default="eth0")
args = p.parse_args()

# make sure no leftover sentinel block distorts the traffic we record
subprocess.run(["nft", "delete", "table", "inet", "sentinelx"], capture_output=True)

lock = threading.Lock()
tracker = Tracker(get_if_addr(args.iface))


def on_packet(pkt):
    with lock:
        tracker.add(pkt, time.time())


sniffer = AsyncSniffer(iface=args.iface, filter="ip", prn=on_packet, store=False)
sniffer.start()
time.sleep(0.5)
open("/tmp/recorder-ready", "w").close()

new_file = not os.path.exists(args.out)
rows = 0
with open(args.out, "a", newline="") as fh:
    w = csv.writer(fh)
    if new_file:
        w.writerow(["label", "group", *FEATURES])
    end = time.time() + args.seconds
    while time.time() < end:
        time.sleep(1)
        with lock:
            snap = tracker.snapshot(time.time())
        f = snap.get(args.peer)
        if f:
            w.writerow([args.label, args.group, *(f[k] for k in FEATURES)])
            rows += 1

sniffer.stop()
print(f"{args.group}: {rows} rows ({args.label})")
