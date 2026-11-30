# sentinelX — Project Notes

## What we are building (one line)

A small AI-powered firewall that watches network traffic, uses an ML model to detect attacks (like port scans and floods), and has an AI agent that explains each threat and automatically blocks the attacker — all shown live on a dashboard.

---

## Why we use Docker (and no VM)

We run everything on bare metal using **only Docker** — no virtual machines.

### Reasons

1. **Safe on bare metal**
   Every Docker container has its own *network namespace*. Firewall rules we add live **only inside the victim container's network**, so the host machine's firewall and internet are never touched. No risk of locking ourselves out.

2. **No VM needed**
   Containers are lightweight. No need to install VirtualBox/VMware, no heavy ISOs, no extra RAM/CPU. Starts in seconds.

3. **Simulates a real network**
   With one `docker-compose.yml` we get an attacker, a victim server, the firewall, and a dashboard — each with its own IP on a private network (`172.30.0.0/24`). Looks and behaves like a real small network.

4. **One command to run, one to clean up**
   - `docker compose up` → whole system starts
   - `docker compose down` → everything is removed, host is clean

5. **Same result on every machine**
   Anyone on the team (or the examiner) can run the exact same demo with the same tools and versions. No "works on my machine" problems.

6. **Easy to reset during the demo**
   Blocks have a timeout and containers can be restarted instantly, so we can repeat the demo as many times as needed.

---

## Demo setup — 4 containers

| Container   | IP            | Role                                                        |
|-------------|---------------|-------------------------------------------------------------|
| `victim`    | 172.30.0.10   | Nginx web server — the machine we protect                   |
| `sentinel`  | (shares victim's network) | Firewall: capture traffic → ML detect → AI agent → nftables block |
| `attacker`  | 172.30.0.66   | Has `nmap` and `hping3` to launch attacks                   |
| `dashboard` | —             | FastAPI + web UI at `http://localhost:8080`                 |

```
 attacker (172.30.0.66) ──nmap / hping3──▶ victim (172.30.0.10)
                                               ▲
                                               │ shares victim's network namespace
                                    sentinel (firewall + ML + AI agent)
                                               │
                                    dashboard (http://localhost:8080)
```

### Key trick
`sentinel` uses `network_mode: "service:victim"`. It sees all of the victim's traffic and adds nftables rules inside the victim's network namespace only — the attacker gets blocked, the host is untouched.

---

## docker-compose.yml (outline)

```yaml
services:
  victim:
    image: nginx:alpine
    networks: { net: { ipv4_address: 172.30.0.10 } }

  sentinel:
    build: ./firewall
    network_mode: "service:victim"   # sees + controls only victim's traffic
    cap_add: [NET_ADMIN, NET_RAW]    # needed for packet capture + nftables
    depends_on: [victim]

  attacker:
    build: ./attacker                # alpine + nmap + hping3
    networks: { net: { ipv4_address: 172.30.0.66 } }
    command: sleep infinity

  dashboard:
    build: ./backend
    ports: ["8080:8080"]
    networks: [net]

networks:
  net:
    ipam: { config: [{ subnet: 172.30.0.0/24 }] }
```

---

## Demo script (about 2 minutes)

1. `docker compose up` → open `http://localhost:8080` → normal traffic.
2. `docker compose exec attacker curl victim` → website works.
3. `docker compose exec attacker nmap -sS 172.30.0.10` → dashboard shows **Port Scan** alert → AI explains it → `172.30.0.66` is **BLOCKED**.
4. `docker compose exec attacker curl victim` → now times out (block is working).
5. Click **Unblock** (or **Reset demo**) on the dashboard → website works again.
6. `docker compose exec attacker timeout 4 hping3 -S -p 80 -i u500 172.30.0.10` → **SYN Flood** detected and blocked.
   (Use `-i u500` ≈ 2000 pkt/s, not `--flood` — the Python sniffer can't keep up with an unlimited flood.)

### Tested results (2026-11-30)
- Port scan → detected and blocked in **11 ms**
- SYN flood → detected and blocked in **3 ms**
- Unblock / Reset from dashboard → access restored within 1–2 s
- Whole lab uses ~130 MB RAM, ~2% CPU

---

## Safety rules (to protect the host)

- **Never** use `network_mode: host` or `privileged: true`.
- Only give the `NET_ADMIN` and `NET_RAW` capabilities, and only to `sentinel`.
- Every block has a timeout (e.g. `timeout 5m`), so the demo resets itself.
- `docker compose down` removes everything.

## Requirements on the host

- Docker + Docker Compose plugin
- Linux kernel with nftables (Kali already has this)

---

## ML layer (added 2026-11-30)

### How detection works now ("hybrid")
Every 0.5 s, each IP's last 2 s of traffic is turned into **17 features**
(SYNs, stealth probes, distinct ports, completed handshakes, RSTs we sent back, ...).
Three detectors look at it:

| Detector | What it does | Decision |
|---|---|---|
| **Random Forest classifier** | Names *known* attacks: normal / port_scan / syn_flood | ≥70% sure it's an attack → **BLOCK** |
| **Isolation Forest** | Trained on *normal traffic only* → flags anything unusual | Anomalous (≥30 pkts) → **BLOCK** as "Unknown Anomaly" |
| **Fixed rules** | ≥15 ports or ≥200 SYNs in 2 s | Only a second opinion. If ML says "normal" → alert, **not blocked** |

### Training data
Recorded from **real traffic inside the lab**: 22 scenarios × 2 runs = 648 rows
(normal browsing, ab load tests, pings, wrong ports / nmap SYN, connect, FIN, NULL, XMAS, ACK, UDP, slow scans / SYN floods at several rates).

- Collect: `ml/collect.sh` (~12 min)
- Train: `ml/train.sh` → `ml/models/sentinel_model.joblib` + `ml/models/report.md`
- Load: `docker compose restart sentinel`

### Results
- Classifier: **99.7% accuracy** on grouped cross-validation (whole scenarios held out)
- Isolation Forest flags **99%** of attacks without ever seeing one
- Caveat: Isolation Forest only knows the normal traffic it was trained on; an unseen
  kind of *normal* traffic can look anomalous (~19% of windows in a held-out test).

### Automated test: `python3 tests/demo_test.py` → 6/6 PASS
| Scenario | Result | Detected by |
|---|---|---|
| Normal browsing | not blocked | — |
| Heavy legit load (ab, 3000 req) | not blocked | — |
| SYN scan | blocked | ML 100% + Rule + Anomaly |
| Stealth FIN scan | blocked | ML 100% + Anomaly (**rules miss it**) |
| SYN flood | blocked | ML 78% |
| UDP flood (never in training) | blocked | **Anomaly detector only** (zero-day story) |

### Best demo moments
1. `nmap -sF` (FIN scan): "the rules can't see this, the ML catches it".
2. `hping3 --udp -p 53 -i u500`: "never trained on this, the anomaly detector catches it".
