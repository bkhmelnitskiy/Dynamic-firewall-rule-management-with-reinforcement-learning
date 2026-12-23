#!/usr/bin/env bash
#
# Pełny przebieg nagrania run4 (dużo wolnych ataków), uruchamiany na hoście (Git Bash / WSL):
#   bash src/capture/run_lab4.sh
#
# run4 = run3 (6 klientów legalnych + 4 atakujących mieszanych) z dwiema zmianami,
# bo w run3 75% przepływów ataków to floody, a wolnych ataków było mało:
#   1) atakujący mieszani (attacker1..4) mają krótkie floody (DURS_MIXED),
#   2) dochodzi 8 hostów slow1..8, które wykonują wyłącznie wolne ataki (SLOW_PACES,
#      domyślnie 0.5 s i 2 s) w długich oknach (DURS_SLOW). Nigdy nie floodują, więc
#      ich wykrycie nie może wynikać z blokady założonej po wcześniejszym floodzie
#      z tego samego IP (efekt widoczny w run3 dla limit+ban i ADD_RULE w RL).
# Ruch legalny trwa, dopóki nie skończą wszyscy atakujący (wolni trwają najdłużej).
#
# Szacunek przy wartościach domyślnych: ok. 35 min; flood ok. 12 tys. przepływów, 0.1 s ok. 2 tys., 0.5 s ok. 9 tys.,
# 2 s ok. 5,5 tys., legalne ok. 40 tys. Bardzo wolne tempo 5 s: SLOW_PACES="0.5 2 5" (ok. +25 min).
#
# Zmienne (opcjonalne): CYCLES, PACES, DURS_MIXED, SLOW_PACES, DURS_SLOW,
#                       GAP_MIN/MAX, BENIGN_USERS (na klienta), SEED_BASE.
set -euo pipefail
export MSYS_NO_PATHCONV=1
export PCAP_NAME=run4.pcap
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOCK="$ROOT/src/capture/docker"
COMPOSE="docker-compose.run4.yml"
CAP="$DOCK/captures"
CAPREL="src/capture/docker/captures"
PY="$ROOT/.venv/Scripts/python"
[ -x "$PY" ] || PY="$ROOT/.venv/bin/python"

ATTACKERS=(attacker1 attacker2 attacker3 attacker4)
SLOWS=(slow1 slow2 slow3 slow4 slow5 slow6 slow7 slow8)
CLIENTS=(client1 client2 client3 client4 client5 client6)
SEED_BASE="${SEED_BASE:-4000}"
BENIGN_USERS="${BENIGN_USERS:-3}"
DURS_MIXED="${DURS_MIXED:-0:5 0.1:20 0.5:60 2:120}"
SLOW_PACES="${SLOW_PACES:-0.5 2}"
DURS_SLOW="${DURS_SLOW:-0.5:180 2:400 5:600}"
cd "$DOCK"

echo "[lab4] Odtwarzam kontenery (18 hostow + ofiara + sensor)"
docker compose -f "$COMPOSE" up -d --build --force-recreate \
  dvwa "${ATTACKERS[@]}" "${SLOWS[@]}" "${CLIENTS[@]}"
docker compose -f "$COMPOSE" rm -sf sensor >/dev/null 2>&1 || true
docker exec dvwa service apache2 start >/dev/null 2>&1 || true
for i in $(seq 1 60); do
  code="$(docker exec attacker1 curl -s -o /dev/null -w '%{http_code}' http://dvwa/login.php || true)"
  [ "$code" = "200" ] && break; sleep 2
done
[ "$code" = "200" ] || { echo "[lab4] DVWA nie odpowiada (HTTP $code)"; exit 1; }

echo "[lab4] Reset bazy (attacker1) + logowanie kazdego hosta (wlasne cookie)"
docker exec attacker1 bash /attacker/init_dvwa.sh dvwa
for h in "${ATTACKERS[@]}" "${SLOWS[@]}" "${CLIENTS[@]}"; do
  [ "$h" = "attacker1" ] && continue
  docker exec -e SKIP_RESET=1 -e COOKIE_OUT="/captures/cookie_$h.txt" "$h" \
    bash /attacker/init_dvwa.sh dvwa
done
docker exec attacker1 cp /captures/dvwa_cookie.txt /captures/cookie_attacker1.txt

ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
json_map() {
  local first=1 h
  for h in "$@"; do
    [ $first -eq 1 ] || echo -n ','; first=0
    printf '"%s":"%s"' "$h" "$(ip_of "$h")"
  done
}
{
  echo -n '{"victim":"'"$(ip_of dvwa)"'",'
  echo -n '"attackers":{'"$(json_map "${ATTACKERS[@]}" "${SLOWS[@]}")"'},'
  echo -n '"slow_attackers":{'"$(json_map "${SLOWS[@]}")"'},'
  echo '"clients":{'"$(json_map "${CLIENTS[@]}")"'}}'
} > "$CAP/run4_hosts.json"
cat "$CAP/run4_hosts.json"

echo "[lab4] Start sensora -> $PCAP_NAME"
rm -f "$CAP/$PCAP_NAME" "$CAP"/attack_log_attacker*.jsonl "$CAP"/attack_log_slow*.jsonl
docker compose -f "$COMPOSE" up -d sensor
sleep 3

echo "[lab4] Ruch legalny: $BENIGN_USERS uzytkownikow na kazdym z ${#CLIENTS[@]} klientow"
for h in "${CLIENTS[@]}"; do
  docker exec -d "$h" bash -c \
    "bash /benign/generate_benign_users.sh dvwa \"\$(cat /captures/cookie_$h.txt)\" $BENIGN_USERS"
done
sleep 20

pids=()
start_attacker() {
  local h="$1"
  docker exec \
    -e SEED="$2" -e SRC_IP="$(ip_of "$h")" \
    -e COOKIE_FILE="/captures/cookie_$h.txt" \
    -e CYCLES="$3" -e PACES="$4" -e DURS="$5" \
    -e GAP_MIN="${GAP_MIN:-15}" -e GAP_MAX="${GAP_MAX:-35}" \
    "$h" bash /attacker/run_capture_v2.sh dvwa "/captures/attack_log_$h.jsonl" &
  pids+=("$!")
}
echo "[lab4] Atakujacy mieszani (${#ATTACKERS[@]}): krotkie floody ($DURS_MIXED)"
for i in "${!ATTACKERS[@]}"; do
  start_attacker "${ATTACKERS[$i]}" $((SEED_BASE + i)) "${CYCLES:-4}" \
    "${PACES:-0 0.1 0.5 2}" "$DURS_MIXED"
done
echo "[lab4] Wolni atakujacy (${#SLOWS[@]}): tempa $SLOW_PACES ($DURS_SLOW)"
n_slow=$(wc -w <<< "$SLOW_PACES")
for i in "${!SLOWS[@]}"; do
  start_attacker "${SLOWS[$i]}" $((SEED_BASE + 100 + i)) "$n_slow" "$SLOW_PACES" "$DURS_SLOW"
done
echo "[lab4] Czekam na zakonczenie wszystkich atakujacych..."
for p in "${pids[@]}"; do wait "$p" || echo "[lab4] UWAGA: atakujacy PID $p zakonczyl sie bledem"; done

echo "[lab4] Stop ruchu legalnego i sensora"
docker compose -f "$COMPOSE" stop "${CLIENTS[@]}"
sleep 3
docker compose -f "$COMPOSE" stop sensor

echo "[lab4] Kontrola: statusy HTTP per host (ataki musza dostawac 200, nie 302 -> login)"
cd "$ROOT"
"$PY" -m src.capture.check_http_status "$CAPREL/run4.pcap" "$CAPREL/run4_hosts.json"
cd "$DOCK"

echo "[lab4] Scalam logi okien atakow -> attack_log_run4.jsonl"
cat "$CAP"/attack_log_attacker*.jsonl "$CAP"/attack_log_slow*.jsonl > "$CAP/attack_log_run4.jsonl"

echo "[lab4] Konwersja: sort pcap -> CICFlowMeter (poprawiony) -> etykiety po liscie IP"
cd "$ROOT"
"$PY" -m src.capture.sort_pcap "$CAPREL/run4.pcap" "$CAPREL/run4_sorted.pcap"
mkdir -p "$CAP/engelen"
docker run --rm -v "$(cd "$CAP" && pwd -W 2>/dev/null || pwd):/data" cicflowmeter-engelen \
  /data/run4_sorted.pcap /data/engelen | grep -o "total [0-9]* flows" || true
ATT_IPS="$("$PY" -c "import json;d=json.load(open(r'$CAPREL/run4_hosts.json'));print(','.join(d['attackers'].values()))")"
echo "[lab4] IP atakujacych: $ATT_IPS"
"$PY" -m src.capture.label_flows "$CAPREL/engelen/run4_sorted.pcap_Flow.csv" \
  "$CAPREL/attack_log_run4.jsonl" "$CAPREL/engelen/run4_labeled.csv" "$ATT_IPS"
echo "[lab4] Gotowe: $CAP/engelen/run4_labeled.csv"
