#!/usr/bin/env bash
#
# Pokaz na żywo (instrukcja w README.md w katalogu głównym). Uruchamiać na hoście z Git Bash:
#
#   bash src/live/run_live_demo.sh start        # lab + agent + ruch legalny
#   bash src/live/run_live_demo.sh attack       # start ataków (w trakcie pokazu)
#   bash src/live/run_live_demo.sh rules        # bieżący stan nftables na ofierze
#   bash src/live/run_live_demo.sh fp client1   # administrator: ban klienta to fałszywy alarm
#   bash src/live/run_live_demo.sh finetune     # dotrenowanie na zgłoszeniach + podmiana polityki
#   bash src/live/run_live_demo.sh stop         # podsumowanie i sprzątanie
#
# Zmienna POLICY: a2c_avail_s43 (trwałe bany, domyślnie) albo a2c_balanced_s46 (blokady 10 s).
# Kontenery i obrazy pochodzą z src/capture/docker (docker-compose.live.yml), stąd cd do tego katalogu.
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOCK="$ROOT/src/capture/docker"
COMPOSE="docker-compose.live.yml"
export POLICY="${POLICY:-a2c_avail_s43}"
ATTACKERS=(attacker1 slow1)
CLIENTS=(client1 client3 client4)
declare -A PROFILE=([client1]=poller [client3]=forms [client4]="users:3")
cd "$DOCK"

ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "live-$1"; }

json_map() {
  local first=1 h
  for h in "$@"; do
    [ $first -eq 1 ] || echo -n ','; first=0
    printf '"%s":"%s"' "$h" "$(ip_of "$h")"
  done
}

case "${1:-}" in
start)
  [ -f "$ROOT/experiments/live/policy_$POLICY.npz" ] || {
    echo "Brak polityki $POLICY - uruchom: python -m src.live.export_policy --model $POLICY"; exit 1; }
  echo "[live] Start ofiary, atakujacych i klientow"
  docker compose -f "$COMPOSE" up -d --force-recreate dvwa "${ATTACKERS[@]}" "${CLIENTS[@]}"
  docker exec live-dvwa service apache2 start >/dev/null 2>&1 || true
  for i in $(seq 1 60); do
    code="$(docker exec live-attacker1 curl -s -o /dev/null -w '%{http_code}' http://dvwa/login.php || true)"
    [ "$code" = "200" ] && break; sleep 2
  done
  [ "$code" = "200" ] || { echo "[live] DVWA nie odpowiada (HTTP $code)"; exit 1; }

  echo "[live] Logowanie hostow do DVWA (przed startem zapory)"
  docker exec -e COOKIE_OUT=/captures/live_cookie_attacker1.txt live-attacker1 bash /attacker/init_dvwa.sh dvwa >/dev/null
  for h in "${ATTACKERS[@]}" "${CLIENTS[@]}"; do
    [ "$h" = "attacker1" ] && continue
    docker exec -e SKIP_RESET=1 -e COOKIE_OUT="/captures/live_cookie_$h.txt" "live-$h" bash /attacker/init_dvwa.sh dvwa >/dev/null
  done
  {
    echo -n '{"victim":"'"$(ip_of dvwa)"'",'
    echo -n '"attackers":{'"$(json_map "${ATTACKERS[@]}")"'},'
    echo '"clients":{'"$(json_map "${CLIENTS[@]}")"'}}'
  } > captures/live_hosts.json
  cat captures/live_hosts.json

  echo "[live] Start agenta zapory (polityka $POLICY)"
  docker compose -f "$COMPOSE" up -d --build --force-recreate fw-agent
  sleep 3
  echo "[live] Ruch legalny: ${PROFILE[*]}"
  for h in "${CLIENTS[@]}"; do
    prof="${PROFILE[$h]}"
    if [[ "$prof" == users:* ]]; then
      docker exec -d "live-$h" bash -c "bash /benign/generate_benign_users.sh dvwa \"\$(cat /captures/live_cookie_$h.txt)\" ${prof#users:}"
    else
      docker exec -d "live-$h" bash -c "bash /benign/generate_benign_profiles.sh dvwa \"\$(cat /captures/live_cookie_$h.txt)\" $prof"
    fi
  done
  echo
  echo "[live] GOTOWE. Podglad decyzji agenta:   docker logs -f live-fw-agent"
  echo "       Ataki:                            bash src/live/run_live_demo.sh attack"
  echo "       Strona ofiary w przegladarce:     http://localhost:8080  (admin / password)"
  ;;
attack)
  echo "[live] Start atakow (maskowane jak w run5: SHORT=1 TIMING=bursty CAMO=1)"
  docker exec -d -e SEED=7001 -e SRC_IP="$(ip_of attacker1)" -e COOKIE_FILE=/captures/live_cookie_attacker1.txt \
    -e CYCLES=1 -e PACES="0 0.5" -e DURS="0:40 0.5:90" -e SHORT=1 -e TIMING=bursty -e CAMO=1 \
    -e GAP_MIN=5 -e GAP_MAX=10 live-attacker1 bash /attacker/run_capture_v2.sh dvwa /captures/live_attack_attacker1.jsonl
  docker exec -d -e SEED=7101 -e SRC_IP="$(ip_of slow1)" -e COOKIE_FILE=/captures/live_cookie_slow1.txt \
    -e CYCLES=1 -e PACES="2" -e DURS="2:180" -e SHORT=1 -e TIMING=bursty -e CAMO=1 \
    -e GAP_MIN=5 -e GAP_MAX=10 live-slow1 bash /attacker/run_capture_v2.sh dvwa /captures/live_attack_slow1.jsonl
  echo "[live] Ataki ruszyly - patrz: docker logs -f live-fw-agent"
  ;;
rules)
  docker exec live-fw-agent nft list table inet fw_rl
  ;;
fp)
  h="${2:?podaj hosta, np. fp client1}"
  if [[ "$h" =~ ^[0-9.]+$ ]]; then ip="$h"
  else ip="$(grep -o "\"$h\":\"[0-9.]*\"" captures/live_hosts.json | cut -d'"' -f4)"; fi
  [ -n "$ip" ] || { echo "[live] nie znam hosta $h (captures/live_hosts.json)"; exit 1; }
  echo '{"ip":"'"$ip"'","host":"'"$h"'","t":'"$(date +%s)"'}' >> captures/admin_feedback.jsonl
  echo "[live] zgloszono falszywy alarm: $h ($ip) - agent zdejmie ban i zapisze obserwacje"
  ;;
finetune)
  (cd "$ROOT" && PYTHONIOENCODING=utf-8 .venv/Scripts/python -m src.rl.admin_finetune --model "$POLICY" "${@:2}")
  ;;
stop)
  echo "[live] Stan koncowy zapory:"
  docker exec live-fw-agent nft list table inet fw_rl || true
  echo; echo "[live] Ostatnie wpisy agenta:"
  docker logs --tail 25 live-fw-agent || true
  (cd "$ROOT" && PYTHONIOENCODING=utf-8 .venv/Scripts/python -m src.live.summarize \
    src/capture/docker/captures/live_decisions.csv src/capture/docker/captures/live_hosts.json) || true
  docker compose -f "$COMPOSE" down
  ;;
*)
  sed -n '3,10p' "$0"; exit 1 ;;
esac
