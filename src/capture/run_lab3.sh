#!/usr/bin/env bash
#
# Pełny przebieg nagrania run3 (wiele hostów), uruchamiany na hoście (Git Bash / WSL):
#   bash src/capture/run_lab3.sh
#
# Różni się od run2 tym, że każda rola ma kilka wymiennych hostów:
#   - 6 klientów legalnych (client1..6), każdy z osobnym IP, ruch legalny przez cały czas,
#   - 4 atakujących (attacker1..4), każdy z osobnym IP; każdy miesza tempa i typy ataków,
#     wszyscy działają równolegle (okna ataków różnych hostów nakładają się w czasie).
#
# Dzięki temu można zrobić leave-one-host-out: trenować na CIC-IDS2017, testować na
# labie, a wewnątrz labu sprawdzić, czy cechy kontekstu przenoszą się między hostami
# tej samej roli (czy to wzorzec zachowania, czy tylko odcisk konkretnego IP).
#
# Zmienne (opcjonalne): CYCLES, PACES, GAP_MIN/MAX, BENIGN_USERS (na klienta), SEED_BASE.
set -euo pipefail
export MSYS_NO_PATHCONV=1
export PCAP_NAME=run3.pcap
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOCK="$ROOT/src/capture/docker"
COMPOSE="docker-compose.run3.yml"
CAP="$DOCK/captures"
CAPREL="src/capture/docker/captures"
PY="$ROOT/.venv/Scripts/python"
[ -x "$PY" ] || PY="$ROOT/.venv/bin/python"

ATTACKERS=(attacker1 attacker2 attacker3 attacker4)
CLIENTS=(client1 client2 client3 client4 client5 client6)
SEED_BASE="${SEED_BASE:-3000}"
BENIGN_USERS="${BENIGN_USERS:-3}"
cd "$DOCK"

echo "[lab3] Odtwarzam kontenery (10 hostow + ofiara + sensor)"
docker compose -f "$COMPOSE" up -d --build --force-recreate \
  dvwa "${ATTACKERS[@]}" "${CLIENTS[@]}"
docker compose -f "$COMPOSE" rm -sf sensor >/dev/null 2>&1 || true
docker exec dvwa service apache2 start >/dev/null 2>&1 || true
for i in $(seq 1 60); do
  code="$(docker exec attacker1 curl -s -o /dev/null -w '%{http_code}' http://dvwa/login.php || true)"
  [ "$code" = "200" ] && break; sleep 2
done
[ "$code" = "200" ] || { echo "[lab3] DVWA nie odpowiada (HTTP $code)"; exit 1; }

echo "[lab3] Reset bazy (attacker1) + logowanie kazdego hosta (wlasne cookie)"
docker exec attacker1 bash /attacker/init_dvwa.sh dvwa
for h in "${ATTACKERS[@]}" "${CLIENTS[@]}"; do
  [ "$h" = "attacker1" ] && continue
  docker exec -e SKIP_RESET=1 -e COOKIE_OUT="/captures/cookie_$h.txt" "$h" \
    bash /attacker/init_dvwa.sh dvwa
done
docker exec attacker1 cp /captures/dvwa_cookie.txt /captures/cookie_attacker1.txt

ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
{
  echo -n '{"victim":"'"$(ip_of dvwa)"'","attackers":{'
  for i in "${!ATTACKERS[@]}"; do
    printf '%s"%s":"%s"' "$([ "$i" -gt 0 ] && echo ,)" "${ATTACKERS[$i]}" "$(ip_of "${ATTACKERS[$i]}")"
  done
  echo -n '},"clients":{'
  for i in "${!CLIENTS[@]}"; do
    printf '%s"%s":"%s"' "$([ "$i" -gt 0 ] && echo ,)" "${CLIENTS[$i]}" "$(ip_of "${CLIENTS[$i]}")"
  done
  echo '}}'
} > "$CAP/run3_hosts.json"
cat "$CAP/run3_hosts.json"

echo "[lab3] Start sensora -> $PCAP_NAME"
rm -f "$CAP/$PCAP_NAME"
docker compose -f "$COMPOSE" up -d sensor
sleep 3

echo "[lab3] Ruch legalny: $BENIGN_USERS uzytkownikow na kazdym z ${#CLIENTS[@]} klientow"
for h in "${CLIENTS[@]}"; do
  docker exec -d "$h" bash -c \
    "bash /benign/generate_benign_users.sh dvwa \"\$(cat /captures/cookie_$h.txt)\" $BENIGN_USERS"
done
sleep 20

echo "[lab3] Ataki rownolegle z ${#ATTACKERS[@]} hostow (kazdy inny SEED, wlasny log)"
pids=()
for i in "${!ATTACKERS[@]}"; do
  h="${ATTACKERS[$i]}"; seed=$((SEED_BASE + i))
  docker exec \
    -e SEED="$seed" -e SRC_IP="$(ip_of "$h")" \
    -e COOKIE_FILE="/captures/cookie_$h.txt" \
    -e CYCLES="${CYCLES:-4}" -e GAP_MIN="${GAP_MIN:-15}" -e GAP_MAX="${GAP_MAX:-35}" \
    -e PACES="${PACES:-0 0.1 0.5 2}" \
    "$h" bash /attacker/run_capture_v2.sh dvwa "/captures/attack_log_$h.jsonl" &
  pids+=("$!")
done
echo "[lab3] Czekam na zakonczenie wszystkich atakujacych..."
for p in "${pids[@]}"; do wait "$p" || echo "[lab3] UWAGA: atakujacy PID $p zakonczyl sie bledem"; done

echo "[lab3] Stop ruchu legalnego i sensora"
docker compose -f "$COMPOSE" stop "${CLIENTS[@]}"
sleep 3
docker compose -f "$COMPOSE" stop sensor

echo "[lab3] Kontrola: statusy HTTP per host (ataki musza dostawac 200, nie 302 -> login)"
cd "$ROOT"
"$PY" -m src.capture.check_http_status "$CAPREL/run3.pcap" "$CAPREL/run3_hosts.json"
cd "$DOCK"

echo "[lab3] Scalam logi okien atakow -> attack_log_run3.jsonl"
cat "$CAP"/attack_log_attacker*.jsonl > "$CAP/attack_log_run3.jsonl"

echo "[lab3] Konwersja: sort pcap -> CICFlowMeter (poprawiony) -> etykiety po liscie IP"
cd "$ROOT"
"$PY" -m src.capture.sort_pcap "$CAPREL/run3.pcap" "$CAPREL/run3_sorted.pcap"
mkdir -p "$CAP/engelen"
docker run --rm -v "$(cd "$CAP" && pwd -W 2>/dev/null || pwd):/data" cicflowmeter-engelen \
  /data/run3_sorted.pcap /data/engelen | grep -o "total [0-9]* flows" || true
ATT_IPS="$("$PY" -c "import json;d=json.load(open(r'$CAPREL/run3_hosts.json'));print(','.join(d['attackers'].values()))")"
echo "[lab3] IP atakujacych: $ATT_IPS"
"$PY" -m src.capture.label_flows "$CAPREL/engelen/run3_sorted.pcap_Flow.csv" \
  "$CAPREL/attack_log_run3.jsonl" "$CAPREL/engelen/run3_labeled.csv" "$ATT_IPS"
echo "[lab3] Gotowe: $CAP/engelen/run3_labeled.csv"
