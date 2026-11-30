# sentinelX

**Hybrid agentic AI-based next-generation firewall for intelligent network security.**

sentinelX watches network traffic and uses machine learning to detect attacks, including
stealth scans that fixed rules miss and attack types it was never trained on. It blocks the
attacker within milliseconds, explains each decision in plain English and shows everything
live on a dashboard.

The whole system runs as a small Docker lab (victim, attacker, firewall, dashboard), so one
command sets it up and it is **safe to run on your own machine**: no VM needed, and your host
firewall is never touched.

---

## Quick start

The only requirement is **Docker** with the Compose v2 plugin, on Linux.

```bash
git clone https://github.com/0xkaushik-ai/sentinelX.git
cd sentinelX
./setup.sh
```

Then open **http://localhost:8080** and launch an attack from a second terminal:

```bash
./setup.sh attack fin      # stealth scan: the rules miss it, the ML blocks it
```

The first run downloads about 400 MB of images and takes a few minutes. Later starts take seconds.

---

## Commands

| Command | What it does |
|---|---|
| `./setup.sh` | Check requirements, build images, start the lab, wait until the engine is online |
| `./setup.sh attack scan` | nmap SYN port scan |
| `./setup.sh attack fin` | nmap stealth FIN scan (invisible to the fixed rules) |
| `./setup.sh attack flood` | SYN flood (DoS) for 4 seconds |
| `./setup.sh attack udp` | UDP flood: a type of attack the model never saw in training |
| `./setup.sh attack load` | 3,000 **legitimate** web requests (should *not* be blocked) |
| `./setup.sh test` | End-to-end test of all 6 scenarios, prints PASS/FAIL |
| `./setup.sh status` | Containers, engine mode, alerts, blocked IPs |
| `./setup.sh logs` | Follow the firewall engine log |
| `./setup.sh train` | Retrain the ML model from `ml/data/` (seconds) |
| `./setup.sh retrain` | Re-record training traffic in the lab (~12 min), then retrain |
| `./setup.sh stop` | Stop and remove everything |

Port 8080 already in use? Run `SENTINELX_PORT=8090 ./setup.sh`.

---

## How it works

```
 ┌─────────────── docker network: sentinel-net (172.30.0.0/24) ───────────────┐
 │                                                                             │
 │  attacker 172.30.0.66 ──── nmap / hping3 / ab ────▶ victim 172.30.0.10      │
 │                                                     (nginx web server)      │
 │                                                           ▲                 │
 │                                       shares the victim's │ network stack   │
 │                                                           │                 │
 │                     sentinel: capture → features → hybrid detection         │
 │                               → explain → block (nftables) → report         │
 │                                                           │                 │
 │                     dashboard 172.30.0.20 ◀───────────────┘                 │
 └─────────────────────────────────────────────────────────────────────────────┘
                              http://localhost:8080
```

1. **Capture.** The `sentinel` container shares the victim's network namespace
   (`network_mode: service:victim`), so it sees every packet the victim sends or receives.
2. **Features.** Every 0.5 s, each remote IP's last 2 s of traffic becomes 17 numbers: SYNs,
   stealth probes, distinct ports, completed handshakes, rejections sent back, UDP/ICMP counts
   and more (`firewall/features.py`).
3. **Hybrid detection** (`firewall/detector.py`):

   | Detector | Role | Decision |
   |---|---|---|
   | **Random Forest** | Names *known* attacks: normal / port scan / SYN flood | ≥70% confident it's an attack → **block** |
   | **Isolation Forest** | Trained on *normal traffic only*, flags anything unusual | Anomalous → **block** as "Unknown Anomaly" |
   | **Fixed rules** | Classic thresholds (≥15 ports or ≥200 SYNs in 2 s) | Second opinion only: if the ML says the traffic is legitimate, it is **not** blocked |

4. **Explain.** Each detection gets a plain-English explanation and action (`agents/explainer.py`).
5. **Block.** The attacker IP is added to an nftables set inside the victim's namespace, with a
   5-minute expiry (`firewall/nft.py`).
6. **Report.** Alerts and live stats go to the dashboard, where blocks can be undone with one click.

---

## Results

The model was trained on **648 rows** recorded from real traffic in the lab: 22 traffic types
× 2 runs. These cover normal browsing, load tests, pings and wrong ports; 10 kinds of nmap
scan (SYN, connect, FIN, NULL, XMAS, ACK, UDP, slow); and SYN floods at several rates.

- **Random Forest:** 99.7% accuracy on grouped cross-validation (whole recordings held out).
- **Isolation Forest:** flags 99% of attacks *without ever being shown one*.

End-to-end test (`./setup.sh test`):

| Scenario | Result | Caught by |
|---|---|---|
| Normal browsing | not blocked | — |
| Heavy legitimate load (3,000 requests) | not blocked | — |
| SYN port scan | blocked in ~1–2 ms | ML 100% + rule + anomaly |
| **Stealth FIN scan** | blocked in ~1–5 ms | **ML only (the rules miss it)** |
| SYN flood | blocked in ~10 ms | ML + rule + anomaly |
| **UDP flood (never in training)** | blocked in ~3 ms | **anomaly detector only** |

Full model report: [`ml/models/report.md`](ml/models/report.md).

---

## Project structure

```
sentinelX/
├── setup.sh              one-command setup and control
├── docker-compose.yml    the 4-container lab
├── firewall/             sentinel engine
│   ├── sentinel.py         capture → detect → block → report loop
│   ├── features.py         17-feature sliding-window extractor
│   ├── detector.py         hybrid decision: rules + Random Forest + Isolation Forest
│   ├── nft.py              safe nftables wrapper
│   └── record.py           records labelled training data
├── agents/explainer.py   plain-English explanations for alerts
├── ml/
│   ├── collect.sh          records training traffic in the lab
│   ├── train.py / train.sh trains both models (inside Docker)
│   ├── data/               recorded training data (CSV)
│   └── models/             trained model + report
├── backend/app.py        dashboard API (FastAPI)
├── frontend/index.html   dashboard UI
├── attacker/Dockerfile   nmap, hping3, ab (+ runs the tests)
├── tests/demo_test.py    end-to-end test
└── notes.md              design notes (why Docker, demo script)
```

---

## Safety

- Firewall rules exist **only inside the victim container's network namespace**. The host
  firewall is never modified.
- No `privileged` containers and no host networking. Only the `sentinel` container gets the
  `NET_ADMIN` and `NET_RAW` capabilities.
- The dashboard listens on `127.0.0.1` only.
- Every block expires after 5 minutes, and `./setup.sh stop` removes everything.
- The attacker container only ever targets the lab network.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `permission denied ... docker.sock` | `sudo usermod -aG docker $USER`, then log out and back in |
| `no configuration file provided` | Run commands from inside the `sentinelX` folder |
| Dashboard says "Engine offline" | `./setup.sh logs`, then `docker compose restart sentinel` |
| No alert after an attack | The attacker is probably still blocked: click **Reset demo** |
| Port 8080 in use | `SENTINELX_PORT=8090 ./setup.sh` |

---

## Limitations

- Trained on lab traffic only, so the accuracy figures are lab results, not real-world ones.
- The Isolation Forest only knows the normal traffic it was trained on. An unseen kind of
  *legitimate* traffic can look anomalous (about 19% of windows in a held-out test).
- Packet capture uses Python (scapy), which drops packets under very high rates; that is why
  the floods are rate-limited (`-i u500`) instead of `--flood`.
- The committed model was trained on a full 648-row recording. `ml/data/` currently holds a
  later, partial recording (412 rows). Run `./setup.sh retrain` to make them match.
- Explanations are template-based for now.

## Roadmap

- [ ] LLM agent for explanations and response decisions (the "agentic" layer)
- [ ] Persistent storage of alerts (database)
- [ ] More attack types (brute force, slowloris, DNS amplification)
