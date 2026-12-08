#!/usr/bin/env bash
# sentinelX: one-command setup and control. The only requirement is Docker.
#
#   ./setup.sh               build + start everything, open http://localhost:8080
#   ./setup.sh test          run the end-to-end test (6 scenarios, PASS/FAIL)
#   ./setup.sh attack <type> launch one attack: scan | fin | flood | udp | load
#   ./setup.sh logs          follow the firewall engine log
#   ./setup.sh status        show containers + engine state
#   ./setup.sh train         retrain the ML model from ml/data (seconds)
#   ./setup.sh retrain       re-record training data in the lab (~12 min) + train
#   ./setup.sh stop          stop and remove everything


set -euo pipefail
cd "$(dirname "$0")"

export SENTINELX_PORT=${SENTINELX_PORT:-8080}
VICTIM=172.30.0.10
API_IN_LAB=http://172.30.0.20:8080

if [ -t 1 ]; then G=$'\e[32m'; R=$'\e[31m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else G= R= Y= B= N=; fi
ok()   { echo "${G}✔${N} $*"; }
warn() { echo "${Y}!${N} $*"; }
die()  { echo "${R}✘ $*${N}" >&2; exit 1; }
step() { echo; echo "${B}==> $*${N}"; }

check_requirements() {
  step "Checking requirements"
  command -v docker >/dev/null || die "Docker is not installed: https://docs.docker.com/engine/install/"
  docker info >/dev/null 2>&1 || die "Cannot talk to the Docker daemon. Is it running? If it's a permission error:
    sudo usermod -aG docker \$USER   (then log out and back in)"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin missing ('docker compose'). Install docker-compose-plugin."
  ok "Docker $(docker version --format '{{.Server.Version}}') + Compose $(docker compose version --short)"
  [ "$(uname -s)" = Linux ] || warn "Tested on Linux. Docker Desktop (macOS/Windows) should work but is untested."
  if command -v ss >/dev/null && ss -ltn 2>/dev/null | grep -q "127.0.0.1:$SENTINELX_PORT\b\|\*:$SENTINELX_PORT\b\|0.0.0.0:$SENTINELX_PORT\b" \
     && ! docker ps --format '{{.Names}}' | grep -q '^sx-dashboard$'; then
    die "Port $SENTINELX_PORT is already in use. Pick another: SENTINELX_PORT=8090 ./setup.sh"
  fi
}

wait_online() {
  for _ in $(seq 1 60); do
    if docker compose exec -T attacker curl -sf "$API_IN_LAB/api/state" 2>/dev/null | grep -q '"online":true'; then
      return 0
    fi
    sleep 1
  done
  return 1
}

cmd_up() {
  check_requirements

  step "Building images (first run downloads ~400 MB, takes a few minutes)"
  docker compose build

  if [ ! -f ml/models/sentinel_model.joblib ]; then
    step "No ML model found, training one from ml/data"
    ml/train.sh
  else
    ok "ML model present (ml/models/sentinel_model.joblib)"
  fi

  step "Starting the lab"
  docker compose up -d
  step "Waiting for the firewall engine"
  if ! wait_online; then
    docker compose logs --tail 30 sentinel
    die "Engine did not come online. See the log above (nftables needs a Linux kernel with nf_tables)."
  fi
  ok "Engine online: $(docker compose logs sentinel 2>/dev/null | grep -o 'mode=[^|]*' | tail -1)"

  cat <<EOF

${G}${B}sentinelX is running.${N}

  Dashboard:   ${B}http://localhost:$SENTINELX_PORT${N}

  Try an attack (watch the dashboard):
    ./setup.sh attack scan     # SYN port scan          -> blocked by ML + rule
    ./setup.sh attack fin      # stealth FIN scan       -> rules miss it, ML blocks it
    ./setup.sh attack flood    # SYN flood (DoS)        -> blocked
    ./setup.sh attack udp      # UDP flood, never seen  -> anomaly detector blocks it
    ./setup.sh attack load     # heavy *legit* traffic  -> NOT blocked

  Full automated test:  ./setup.sh test
  Stop everything:      ./setup.sh stop
EOF
}

attacker() { docker compose exec -T attacker bash -c "$1"; }

cmd_attack() {
  local web="curl -s -o /dev/null -w 'website from attacker: HTTP %{http_code}\n' --max-time 3 http://$VICTIM/ || echo 'website from attacker: BLOCKED (timeout)'"
  case "${1:-}" in
    scan)  echo "nmap SYN scan...";          attacker "nmap -Pn -sS -T4 $VICTIM | tail -3" ;;
    fin)   echo "nmap stealth FIN scan...";  attacker "nmap -Pn -sF -T4 $VICTIM | tail -3" ;;
    flood) echo "SYN flood for 4s...";       attacker "timeout 4 hping3 -S -p 80 -i u500 $VICTIM >/dev/null 2>&1 || true" ;;
    udp)   echo "UDP flood for 4s...";       attacker "timeout 4 hping3 --udp -p 53 -i u500 $VICTIM >/dev/null 2>&1 || true" ;;
    load)  echo "3000 legit web requests..."; attacker "ab -q -n 3000 -c 20 http://$VICTIM/ | grep -E 'Complete|Failed|Requests per'" ;;
    *) die "usage: ./setup.sh attack scan|fin|flood|udp|load" ;;
  esac
  sleep 2
  attacker "$web"
  echo "Clear blocks with the 'Reset demo' button on the dashboard."
}

cmd_test() {
  docker compose ps --status running --services 2>/dev/null | grep -q sentinel || die "Lab not running. Start it with: ./setup.sh"
  docker compose exec -T attacker python3 -u /tests/demo_test.py
}

cmd_train() {
  ml/train.sh
  docker compose restart sentinel >/dev/null 2>&1 && ok "Engine restarted with the new model" || true
}

cmd_retrain() {
  check_requirements
  ml/collect.sh "$@"
  cmd_train
}

cmd_status() {
  docker compose ps
  echo
  docker compose exec -T attacker python3 -c '
import json, urllib.request
s = json.load(urllib.request.urlopen("'"$API_IN_LAB"'/api/state", timeout=3))
print("engine online:", s["online"]); print("mode:", s["stats"].get("engine", {}).get("mode"))
print("alerts:", s["alert_count"], "| blocked:", [b["ip"] for b in s["stats"].get("blocked", [])])' 2>/dev/null \
  || echo "(engine state unavailable)"
}

case "${1:-up}" in
  up|start)  cmd_up ;;
  test)      cmd_test ;;
  attack)    shift; cmd_attack "$@" ;;
  logs)      docker compose logs -f sentinel ;;
  status)    cmd_status ;;
  train)     cmd_train ;;
  retrain)   shift; cmd_retrain "$@" ;;
  stop|down) docker compose down && ok "Stopped. Nothing left running." ;;
  -h|--help|help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown command '$1' (try ./setup.sh help)" ;;
esac
