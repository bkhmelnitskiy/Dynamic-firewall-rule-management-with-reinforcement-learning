#!/usr/bin/env bash
#
# Pełny przebieg nagrania run5 (lab trudny), uruchamiany na hoście (Git Bash / WSL):
#   bash src/capture/run_lab5.sh
#
# run5 = ten sam zestaw hostów co run4 (4 atakujących mieszanych + 8 wolnych +
# 6 klientów legalnych), ale zadanie celowo pozbawione skrótów, na których opierał się
# detektor w run3/run4 (audyt: pojedyncza cecha "średni rozmiar żądania > ok. 190 B"
# dawała bal 0.99, a podszycie się pod rozmiar żądań zbijało recall do 0):
#
#   Atakujący się maskują (zmienne środowiskowe skryptów ataków, zob. evasion.sh):
#     SHORT=1       - krótkie payloady: długość żądania jak w ruchu legalnym (fwd),
#     TIMING=bursty - ludzkie tempo (serie + przerwy) zamiast stałego DELAY (dt),
#     CAMO=1        - przeplatanie ataków zwykłymi żądaniami stron (rozmiar bwd/fwd).
#   Część klientów legalnych działa jednostajnie (generate_benign_profiles.sh):
#     poller (healthcheck co ok. 2 s), batch (eksport id=1..50), forms (długie, ale
#     niewinne wartości formularzy) - trudne negatywy, z wyglądu podobne do dawnych ataków.
#
# Etykietowanie bez zmian (label_flows.py po IP atakującego i oknie). Konwersja i
# kontrola HTTP tak jak w run4. Wynik: engelen/run5_labeled.csv + run5_hosts.json.
#
# Zmienne (opcjonalne): CYCLES, PACES, DURS_MIXED, SLOW_PACES, DURS_SLOW,
#   GAP_MIN/MAX, SEED_BASE, SHORT/TIMING/CAMO (maskowanie domyślnie włączone).
set -euo pipefail
export MSYS_NO_PATHCONV=1
RUN="${RUN:-run5}"
export PCAP_NAME="$RUN.pcap"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOCK="$ROOT/src/capture/docker"
COMPOSE="docker-compose.$RUN.yml"
CAP="$DOCK/captures"
CAPREL="src/capture/docker/captures"
PY="$ROOT/.venv/Scripts/python"
[ -x "$PY" ] || PY="$ROOT/.venv/bin/python"

ATTACKERS=(attacker1 attacker2 attacker3 attacker4)
SLOWS=(slow1 slow2 slow3 slow4 slow5 slow6 slow7 slow8)
CLIENTS=(client1 client2 client3 client4 client5 client6)
declare -A CLIENT_PROFILE=(
  [client1]=poller [client2]=batch [client3]=forms
  [client4]="users:3" [client5]="users:3" [client6]=forms)
if [ "$RUN" = "run5b" ]; then
  CLIENTS+=(client7 client8 client9 client10 client11 client12)
  CLIENT_PROFILE+=([client7]=forms [client8]=single [client9]=poller
                   [client10]=batch [client11]="users:3" [client12]=single)
fi
SEED_BASE="${SEED_BASE:-5000}"
DURS_MIXED="${DURS_MIXED:-0:20 0.1:40 0.5:90 2:150}"
SLOW_PACES="${SLOW_PACES:-0.5 2}"
DURS_SLOW="${DURS_SLOW:-0.5:180 2:400 5:600}"
export SHORT="${SHORT:-1}" TIMING="${TIMING:-bursty}" CAMO="${CAMO:-1}"
cd "$DOCK"

echo "[lab5] $RUN: odtwarzam kontenery ($((${#ATTACKERS[@]} + ${#SLOWS[@]} + ${#CLIENTS[@]})) hostow + ofiara + sensor)"
docker compose -f "$COMPOSE" up -d --build --force-recreate \
  dvwa "${ATTACKERS[@]}" "${SLOWS[@]}" "${CLIENTS[@]}"
docker compose -f "$COMPOSE" rm -sf sensor >/dev/null 2>&1 || true
docker exec dvwa service apache2 start >/dev/null 2>&1 || true
for i in $(seq 1 60); do
  code="$(docker exec attacker1 curl -s -o /dev/null -w '%{http_code}' http://dvwa/login.php || true)"
  [ "$code" = "200" ] && break; sleep 2
done
[ "$code" = "200" ] || { echo "[lab5] DVWA nie odpowiada (HTTP $code)"; exit 1; }

echo "[lab5] Reset bazy (attacker1) + logowanie kazdego hosta (wlasne cookie)"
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
} > "$CAP/${RUN}_hosts.json"
cat "$CAP/${RUN}_hosts.json"

echo "[lab5] Start sensora -> $PCAP_NAME"
rm -f "$CAP/$PCAP_NAME" "$CAP"/attack_log_attacker*.jsonl "$CAP"/attack_log_slow*.jsonl
docker compose -f "$COMPOSE" up -d sensor
sleep 3

echo "[lab5] Ruch legalny (profile: ${CLIENT_PROFILE[*]})"
for h in "${CLIENTS[@]}"; do
  prof="${CLIENT_PROFILE[$h]}"
  if [[ "$prof" == users:* ]]; then
    docker exec -d "$h" bash -c \
      "bash /benign/generate_benign_users.sh dvwa \"\$(cat /captures/cookie_$h.txt)\" ${prof#users:}"
  else
    docker exec -d "$h" bash -c \
      "bash /benign/generate_benign_profiles.sh dvwa \"\$(cat /captures/cookie_$h.txt)\" $prof"
  fi
done
sleep 20

pids=()
start_attacker() {
  local h="$1"
  docker exec \
    -e SEED="$2" -e SRC_IP="$(ip_of "$h")" \
    -e COOKIE_FILE="/captures/cookie_$h.txt" \
    -e CYCLES="$3" -e PACES="$4" -e DURS="$5" \
    -e SHORT="$SHORT" -e TIMING="$TIMING" -e CAMO="$CAMO" \
    -e GAP_MIN="${GAP_MIN:-15}" -e GAP_MAX="${GAP_MAX:-35}" \
    "$h" bash /attacker/run_capture_v2.sh dvwa "/captures/attack_log_$h.jsonl" &
  pids+=("$!")
}
echo "[lab5] Atakujacy mieszani (${#ATTACKERS[@]}) - maskowani (SHORT=$SHORT TIMING=$TIMING CAMO=$CAMO)"
for i in "${!ATTACKERS[@]}"; do
  start_attacker "${ATTACKERS[$i]}" $((SEED_BASE + i)) "${CYCLES:-4}" \
    "${PACES:-0 0.1 0.5 2}" "$DURS_MIXED"
done
echo "[lab5] Wolni atakujacy (${#SLOWS[@]}): tempa $SLOW_PACES ($DURS_SLOW)"
n_slow=$(wc -w <<< "$SLOW_PACES")
for i in "${!SLOWS[@]}"; do
  start_attacker "${SLOWS[$i]}" $((SEED_BASE + 100 + i)) "$n_slow" "$SLOW_PACES" "$DURS_SLOW"
done
echo "[lab5] Czekam na zakonczenie wszystkich atakujacych..."
for p in "${pids[@]}"; do wait "$p" || echo "[lab5] UWAGA: atakujacy PID $p zakonczyl sie bledem"; done

echo "[lab5] Stop ruchu legalnego i sensora"
docker compose -f "$COMPOSE" stop "${CLIENTS[@]}"
sleep 3
docker compose -f "$COMPOSE" stop sensor

echo "[lab5] Kontrola: statusy HTTP per host (ataki musza dostawac 200, nie 302 -> login)"
cd "$ROOT"
"$PY" -m src.capture.check_http_status "$CAPREL/$RUN.pcap" "$CAPREL/${RUN}_hosts.json"
cd "$DOCK"

echo "[lab5] Scalam logi okien atakow -> attack_log_$RUN.jsonl"
cat "$CAP"/attack_log_attacker*.jsonl "$CAP"/attack_log_slow*.jsonl > "$CAP/attack_log_$RUN.jsonl"

echo "[lab5] Konwersja: sort pcap -> CICFlowMeter (poprawiony) -> etykiety po liscie IP"
cd "$ROOT"
"$PY" -m src.capture.sort_pcap "$CAPREL/$RUN.pcap" "$CAPREL/${RUN}_sorted.pcap"
mkdir -p "$CAP/engelen"
docker run --rm -v "$(cd "$CAP" && pwd -W 2>/dev/null || pwd):/data" cicflowmeter-engelen \
  /data/${RUN}_sorted.pcap /data/engelen | grep -o "total [0-9]* flows" || true
ATT_IPS="$("$PY" -c "import json;d=json.load(open(r'$CAPREL/${RUN}_hosts.json'));print(','.join(d['attackers'].values()))")"
echo "[lab5] IP atakujacych: $ATT_IPS"
"$PY" -m src.capture.label_flows "$CAPREL/engelen/${RUN}_sorted.pcap_Flow.csv" \
  "$CAPREL/attack_log_$RUN.jsonl" "$CAPREL/engelen/${RUN}_labeled.csv" "$ATT_IPS"
echo "[lab5] Gotowe: $CAP/engelen/${RUN}_labeled.csv"
