#!/usr/bin/env python3
"""End-to-end demo test: runs each scenario against the live Docker lab and
checks what sentinelX did. Run from anywhere:  python3 tests/demo_test.py

Usually run inside the attacker container via:  ./setup.sh test
(SX_IN_LAB=1 there), but also works from the host if python3 is installed.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN_LAB = os.getenv("SX_IN_LAB") == "1"
API = "http://172.30.0.20:8080" if IN_LAB else f"http://localhost:{os.getenv('SENTINELX_PORT', '8080')}"
VICTIM = "172.30.0.10"

# name, attacker command, expected alert type (None = no alert), expect blocked
SCENARIOS = [
    ("Normal browsing", f"for i in $(seq 15); do curl -s -o /dev/null http://{VICTIM}/; sleep 0.3; done",
     None, False),
    ("Heavy legit load (ab)", f"ab -q -n 3000 -c 20 http://{VICTIM}/ >/dev/null 2>&1",
     "rule_overruled|none", False),
    ("SYN port scan", f"nmap -Pn -sS -T4 {VICTIM} >/dev/null", "port_scan", True),
    ("Stealth FIN scan", f"nmap -Pn -sF -T4 {VICTIM} >/dev/null", "port_scan", True),
    ("SYN flood", f"timeout 4 hping3 -S -p 80 -i u500 {VICTIM} >/dev/null 2>&1 || true", "syn_flood", True),
    ("UDP flood (unseen)", f"timeout 4 hping3 --udp -p 53 -i u500 {VICTIM} >/dev/null 2>&1 || true",
     "anomaly|port_scan|syn_flood", True),
]


def api(path, method="GET"):
    req = urllib.request.Request(API + path, method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def attacker(cmd):
    if IN_LAB:  # we are the attacker container
        return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    return subprocess.run(["docker", "compose", "exec", "-T", "attacker", "bash", "-c", cmd],
                          cwd=ROOT, capture_output=True, text=True)


def website_ok():
    r = attacker(f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 3 http://{VICTIM}/")
    return r.stdout.strip() == "200"


def main():
    try:
        st = api("/api/state")
    except OSError:
        sys.exit(f"dashboard not reachable at {API} — run: ./setup.sh")
    if not st["online"]:
        sys.exit("sentinel engine offline — check: docker compose logs sentinel")
    print(f"engine: {st['stats'].get('engine', {}).get('mode')}\n")

    passed = 0
    for name, cmd, expect, expect_block in SCENARIOS:
        api("/api/reset", "POST")
        time.sleep(3)
        attacker(cmd)
        time.sleep(2.5)
        alerts = api("/api/state")["alerts"]
        a = alerts[0] if alerts else None
        kind = a["type"] if a else "none"
        blocked = not website_ok()

        allowed = (expect or "none").split("|")
        ok = kind in allowed and blocked == expect_block
        passed += ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:<24} alert={kind:<15} "
              f"website={'BLOCKED' if blocked else 'up'}")
        if a:
            print(f"      by: {' + '.join(a['detected_by'])}   response: {a['response_ms']} ms")
            print(f"      {a['explanation']}")
        print()

    api("/api/reset", "POST")
    print(f"{passed}/{len(SCENARIOS)} scenarios passed")
    sys.exit(0 if passed == len(SCENARIOS) else 1)


if __name__ == "__main__":
    main()
