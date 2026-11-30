"""sentinelX engine: capture -> features -> hybrid detect -> explain -> block -> report.

Runs inside the victim's network namespace (network_mode: service:victim).
"""
import logging
import os
import threading
import time
import uuid
from collections import defaultdict

import requests
from scapy.all import IP, TCP, AsyncSniffer, get_if_addr

import nft
from detector import Detector
from explainer import explain
from features import WINDOW, Tracker

IFACE = os.getenv("IFACE", "eth0")
DASHBOARD = os.getenv("DASHBOARD_URL", "http://172.30.0.20:8080")
BLOCK_TIMEOUT = int(os.getenv("BLOCK_TIMEOUT", "300"))
INFO_COOLDOWN = int(os.getenv("INFO_COOLDOWN", "30"))
EVAL_INTERVAL = float(os.getenv("EVAL_INTERVAL", "0.5"))
MIN_PKTS = int(os.getenv("MIN_PKTS", "5"))
MODEL_PATH = os.getenv("MODEL_PATH", "/models/sentinel_model.joblib")
ALLOWLIST = {ip.strip() for ip in os.getenv("ALLOWLIST", "").split(",") if ip.strip()}

logging.basicConfig(level=logging.INFO, format="%(asctime)s [sentinel] %(message)s")
log = logging.getLogger()

lock = threading.Lock()
tracker: Tracker | None = None
detector: Detector | None = None
cooldown: dict[str, float] = {}       # peer -> time until which we stay quiet about it
counters = {"packets": 0, "syns": 0}
talkers: dict[str, int] = defaultdict(int)
MY_IP = ""


# ---------------------------------------------------------------- capture
def on_packet(pkt) -> None:
    if IP not in pkt:
        return
    with lock:
        tracker.add(pkt, time.time())
        counters["packets"] += 1
        if pkt[IP].src != MY_IP:
            talkers[pkt[IP].src] += 1
            if TCP in pkt and (int(pkt[TCP].flags) & 0x12) == 0x02:
                counters["syns"] += 1


# ---------------------------------------------------------------- detection
def detect_loop() -> None:
    while True:
        time.sleep(EVAL_INTERVAL)
        now = time.time()
        with lock:
            snap = tracker.snapshot(now)
        peers = {p: f for p, f in snap.items()
                 if p not in ALLOWLIST and f["pkts_in"] >= MIN_PKTS and cooldown.get(p, 0) <= now}
        try:
            verdicts = detector.evaluate(peers)
        except Exception as exc:  # noqa: BLE001
            log.error("detector failed: %s", exc)
            continue
        for peer, v in verdicts.items():
            cooldown[peer] = now + (BLOCK_TIMEOUT if v["block"] else INFO_COOLDOWN)
            threading.Thread(target=respond, args=(peer, peers[peer], v), daemon=True).start()


# ---------------------------------------------------------------- response
def respond(src: str, feats: dict, verdict: dict) -> None:
    detected_at = time.time()
    blocked = False
    if verdict["block"]:
        try:
            nft.block(src, BLOCK_TIMEOUT)
            blocked = True
        except Exception as exc:  # noqa: BLE001
            log.error("block failed for %s: %s", src, exc)

    info = explain(verdict["kind"], src, MY_IP, feats, verdict, BLOCK_TIMEOUT, WINDOW)
    alert = {
        "id": uuid.uuid4().hex[:8],
        "ts": detected_at,
        "type": verdict["kind"],
        "src": src,
        "dst": MY_IP,
        "blocked": blocked,
        "response_ms": int((time.time() - detected_at) * 1000),
        "detected_by": verdict["detected_by"],
        "confidence": verdict.get("confidence"),
        "ml_label": verdict.get("ml_label"),
        "rule": verdict.get("rule"),
        "features": feats,
        **info,
    }
    log.info("ALERT %-28s src=%s by=%s blocked=%s", info["title"], src,
             "+".join(verdict["detected_by"]), blocked)
    try:
        requests.post(f"{DASHBOARD}/api/alerts", json=alert, timeout=2)
    except requests.RequestException as exc:
        log.warning("dashboard unreachable: %s", exc)


def run_command(cmd: dict) -> None:
    action, ip = cmd.get("action"), cmd.get("ip")
    try:
        if action == "unblock" and ip:
            nft.unblock(ip)
            cooldown.pop(ip, None)
            log.info("unblocked %s (from dashboard)", ip)
        elif action == "reset":
            nft.flush()
            cooldown.clear()
            log.info("reset: all blocks cleared (from dashboard)")
    except Exception as exc:  # noqa: BLE001
        log.error("command %s failed: %s", cmd, exc)


# ---------------------------------------------------------------- heartbeat
def heartbeat_loop() -> None:
    engine = detector.describe()
    while True:
        time.sleep(1)
        with lock:
            stats = {
                "pps": counters["packets"],
                "syn_pps": counters["syns"],
                "top_talkers": sorted(talkers.items(), key=lambda kv: -kv[1])[:5],
                "engine": engine,
            }
            counters["packets"] = counters["syns"] = 0
            talkers.clear()
        try:
            stats["blocked"] = nft.blocked()
        except Exception as exc:  # noqa: BLE001
            log.error("listing blocks failed: %s", exc)
            stats["blocked"] = []
        try:
            r = requests.post(f"{DASHBOARD}/api/heartbeat", json=stats, timeout=2)
            for cmd in r.json().get("commands", []):
                run_command(cmd)
        except (requests.RequestException, ValueError):
            pass  # dashboard not up yet; keep going


def main() -> None:
    global MY_IP, tracker, detector
    MY_IP = get_if_addr(IFACE)
    tracker = Tracker(MY_IP, WINDOW)
    detector = Detector(MODEL_PATH)
    nft.setup()
    log.info("protecting %s on %s | mode=%s | allowlist=%s",
             MY_IP, IFACE, detector.describe()["mode"], sorted(ALLOWLIST))

    threading.Thread(target=heartbeat_loop, daemon=True).start()
    threading.Thread(target=detect_loop, daemon=True).start()
    sniffer = AsyncSniffer(iface=IFACE, filter="ip", prn=on_packet, store=False)
    sniffer.start()
    sniffer.join()


if __name__ == "__main__":
    main()
