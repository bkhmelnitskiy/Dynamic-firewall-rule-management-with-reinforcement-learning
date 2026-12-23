#!/usr/bin/env bash
#
# Pełny przebieg nagrania run2, uruchamiany na hoście (Git Bash / WSL) z katalogu projektu:
#   bash src/capture/run_lab2.sh
#
# 1. Odtworzenie kontenerów (dvwa, attacker, client), start Apache, logowanie obu hostów.
# 2. Sensor tcpdump -> captures/run2.pcap.
# 3. Ruch legalny z kontenera client (6 użytkowników) przez cały przebieg.
# 4. Ataki o zmiennym tempie z kontenera attacker (run_capture_v2.sh).
# 5. Sortowanie pcap -> poprawiony CICFlowMeter (cicflowmeter-engelen) -> etykiety po IP i oknie czasowym.
set -euo pipefail
export MSYS_NO_PATHCONV=1
export PCAP_NAME=run2.pcap
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DOCK="$ROOT/src/capture/docker"
CAP="$DOCK/captures"
CAPREL="src/capture/docker/captures"
PY="$ROOT/.venv/Scripts/python"
[ -x "$PY" ] || PY="$ROOT/.venv/bin/python"
SEED="${SEED:-2026}"
cd "$DOCK"

echo "[lab2] Odtwarzam kontenery"
docker compose up -d --build --force-recreate dvwa attacker client
docker compose rm -sf sensor >/dev/null 2>&1 || true
docker exec dvwa service apache2 start >/dev/null 2>&1 || true
for i in $(seq 1 60); do
  code="$(docker exec attacker curl -s -o /dev/null -w '%{http_code}' http://dvwa/login.php || true)"
  [ "$code" = "200" ] && break; sleep 2
done
[ "$code" = "200" ] || { echo "[lab2] DVWA nie odpowiada (HTTP $code)"; exit 1; }

echo "[lab2] Logowanie: attacker (reset bazy) i client (bez resetu)"
docker exec attacker bash /attacker/init_dvwa.sh dvwa >/dev/null
docker exec -e SKIP_RESET=1 -e COOKIE_OUT=/captures/client_cookie.txt client \
  bash /attacker/init_dvwa.sh dvwa >/dev/null

ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
printf '{"attacker":"%s","client":"%s","victim":"%s"}\n' \
  "$(ip_of attacker)" "$(ip_of client)" "$(ip_of dvwa)" > "$CAP/run2_hosts.json"
cat "$CAP/run2_hosts.json"

echo "[lab2] Start sensora -> $PCAP_NAME"
rm -f "$CAP/$PCAP_NAME"
docker compose up -d sensor
sleep 3

echo "[lab2] Ruch legalny (client, 6 uzytkownikow) + 20 s rozgrzewki"
docker exec -d client bash -c 'bash /benign/generate_benign_users.sh dvwa "$(cat /captures/client_cookie.txt)" 6'
sleep 20

echo "[lab2] Ataki (SEED=$SEED)"
docker exec -e SEED="$SEED" -e CYCLES="${CYCLES:-4}" -e ATTACK_SECS="${ATTACK_SECS:-}" \
  -e GAP_MIN="${GAP_MIN:-15}" -e GAP_MAX="${GAP_MAX:-35}" -e PACES="${PACES:-0 0.1 0.5 2}" attacker bash /attacker/run_capture_v2.sh dvwa /captures/attack_log_run2.jsonl

echo "[lab2] Stop ruchu legalnego i sensora"
docker compose stop client
sleep 3
docker compose stop sensor

echo "[lab2] Konwersja: sortowanie pcap -> CICFlowMeter (poprawiony) -> etykiety"
cd "$ROOT"
"$PY" -m src.capture.sort_pcap "$CAPREL/run2.pcap" "$CAPREL/run2_sorted.pcap"
mkdir -p "$CAP/engelen"
docker run --rm -v "$(cd "$CAP" && pwd -W 2>/dev/null || pwd):/data" cicflowmeter-engelen \
  /data/run2_sorted.pcap /data/engelen | grep -o "total [0-9]* flows" || true
ATT_IP="$("$PY" -c "import json;print(json.load(open(r'$CAPREL/run2_hosts.json'))['attacker'])")"
"$PY" -m src.capture.label_flows "$CAPREL/engelen/run2_sorted.pcap_Flow.csv" \
  "$CAPREL/attack_log_run2.jsonl" "$CAPREL/engelen/run2_labeled.csv" "$ATT_IP"
echo "[lab2] Gotowe: $CAP/engelen/run2_labeled.csv"
