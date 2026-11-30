#!/usr/bin/env bash
# Record labelled training data from real traffic inside the Docker lab.
# Usage: ml/collect.sh [seconds_per_scenario] [repetitions]
# Takes ~ (scenarios x seconds x reps). Defaults: 22 scenarios x 15s x 2 = ~12 min.
set -euo pipefail
cd "$(dirname "$0")/.."

SECS=${1:-15}
REPS=${2:-2}
V=172.30.0.10

# Each scenario: "label|name|command run in a loop by the attacker"
SCENARIOS=(
  # ---- normal traffic ----
  "normal|browse|curl -s -o /dev/null http://$V/; sleep 0.\$((RANDOM%9+1))"
  "normal|burst|for i in 1 2 3 4 5; do curl -s -o /dev/null http://$V/ & done; wait; sleep 1"
  "normal|keepalive|curl -s -o /dev/null -o /dev/null -o /dev/null http://$V/ http://$V/a http://$V/b; sleep 0.5"
  "normal|load_light|ab -q -n 300 -c 5 http://$V/ >/dev/null 2>&1; sleep 1"
  "normal|load_heavy|ab -q -n 2000 -c 20 http://$V/ >/dev/null 2>&1; sleep 0.5"
  "normal|mixed_ping|curl -s -o /dev/null http://$V/missing; ping -c 3 -i 0.2 $V >/dev/null; sleep 1"
  "normal|wrong_port|curl -s --max-time 1 -o /dev/null http://$V:8080/ || true; curl -s -o /dev/null http://$V/; sleep 0.7"
  "normal|idle|curl -s -o /dev/null http://$V/; sleep 3"
  # ---- port scans (incl. stealth types the rules cannot see) ----
  "port_scan|syn_t4|nmap -Pn -sS -T4 --top-ports 1000 $V >/dev/null"
  "port_scan|syn_t5_range|nmap -Pn -sS -T5 -p 1-5000 $V >/dev/null"
  "port_scan|syn_t3_small|nmap -Pn -sS -T3 --top-ports 100 $V >/dev/null"
  "port_scan|connect|nmap -Pn -sT -T4 --top-ports 500 $V >/dev/null"
  "port_scan|fin|nmap -Pn -sF -T4 --top-ports 500 $V >/dev/null"
  "port_scan|null|nmap -Pn -sN -T4 --top-ports 500 $V >/dev/null"
  "port_scan|xmas|nmap -Pn -sX -T4 --top-ports 500 $V >/dev/null"
  "port_scan|ack|nmap -Pn -sA -T4 --top-ports 500 $V >/dev/null"
  "port_scan|udp|nmap -Pn -sU -T5 --top-ports 30 --max-retries 0 $V >/dev/null"
  "port_scan|syn_slow|nmap -Pn -sS -T3 --scan-delay 100ms -p 1-200 $V >/dev/null"
  # ---- SYN floods ----
  "syn_flood|rate500|timeout 5 hping3 -S -p 80 -i u2000 $V >/dev/null 2>&1 || true"
  "syn_flood|rate1000|timeout 5 hping3 -S -p 80 -i u1000 $V >/dev/null 2>&1 || true"
  "syn_flood|rate2000|timeout 5 hping3 -S -p 80 -i u500 $V >/dev/null 2>&1 || true"
  "syn_flood|closed_port|timeout 5 hping3 -S -p 443 -i u700 $V >/dev/null 2>&1 || true"
)

echo ">> starting lab (sentinel stopped so nothing gets blocked while recording)"
docker compose up -d --build victim attacker dashboard >/dev/null
docker compose build sentinel >/dev/null
docker compose stop sentinel >/dev/null 2>&1 || true
rm -f ml/data/*.csv
mkdir -p ml/data

for rep in $(seq 1 "$REPS"); do
  for s in "${SCENARIOS[@]}"; do
    IFS='|' read -r label name cmd <<<"$s"
    group="${name}_r${rep}"
    docker rm -f sx-recorder >/dev/null 2>&1 || true
    docker run -d --rm --name sx-recorder \
      --network container:sx-victim --cap-add NET_RAW --cap-add NET_ADMIN \
      -v "$PWD/ml/data:/data" sentinelx-sentinel \
      python record.py --label "$label" --group "$group" --seconds "$SECS" \
      --out "/data/$group.csv" >/dev/null
    until docker exec sx-recorder test -f /tmp/recorder-ready 2>/dev/null; do sleep 0.2; done
    docker compose exec -T attacker bash -c \
      "end=\$((SECONDS+$SECS-1)); while [ \$SECONDS -lt \$end ]; do $cmd; done" || true
    docker wait sx-recorder >/dev/null 2>&1 || true
    printf '  %-10s %-14s %s rows\n' "$label" "$group" \
      "$(($(wc -l <"ml/data/$group.csv" 2>/dev/null || echo 1) - 1))"
  done
done

# recorder runs as root (needs raw sockets): hand the files back to the host user
docker run --rm -v "$PWD/ml/data:/data" sentinelx-sentinel chown -R "$(id -u):$(id -g)" /data
echo ">> done: $(cat ml/data/*.csv | grep -vc '^label') rows in ml/data/"
echo ">> next: ml/train.sh"
