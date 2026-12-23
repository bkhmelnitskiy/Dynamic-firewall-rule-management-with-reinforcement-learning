#!/usr/bin/env bash
#
# Sterownik nagrania "B" (archiwalny): ruch legalny w tle + ataki webowe
# (Brute Force, SQL Injection, XSS) - bez PortScanu i bez DoS.
# Cel: uzupełnić CIC-IDS2017 o rzadkie klasy webowe prawdziwym ruchem.
#
# Uruchamiać z kontenera 'attacker':
#   docker compose exec attacker bash /attacker/run_capture_web.sh dvwa
#
# Zakłada, że DVWA jest zainicjalizowane (init_dvwa.sh), a cookie leży w
# /captures/dvwa_cookie.txt. Sensor musi już nagrywać (-> /captures/run1.pcap).
#
# Faza 1 to sam ruch legalny, faza 2 same ataki. Rozdzielenie jest potrzebne, bo
# label_flows.py oznacza atakiem każdy przepływ w oknie czasowym ataku. Słownik brute
# force ma 200 haseł - wystarcza na reprezentatywny ruch bez faktycznego łamania.
set -uo pipefail

TARGET="${1:-dvwa}"
LOG="${2:-/captures/attack_log.jsonl}"
COOKIE_FILE="${COOKIE_FILE:-/captures/dvwa_cookie.txt}"

[ -s "$COOKIE_FILE" ] || { echo "BLAD: brak cookie ($COOKIE_FILE). Uruchom init_dvwa.sh"; exit 1; }
COOKIE="$(cat "$COOKIE_FILE")"

code="$(curl -s -b "$COOKIE" -o /dev/null -w '%{http_code}' \
  "http://$TARGET/vulnerabilities/sqli/?id=1&Submit=Submit")"
[ "$code" = "200" ] || { echo "BLAD: sesja nieaktywna (HTTP $code). Uruchom init_dvwa.sh"; exit 1; }
echo "[driver] Sesja OK (HTTP 200), cel=$TARGET"

WORDLIST_SMALL=/tmp/wordlist_small.txt
head -200 /usr/share/wordlists/rockyou.txt > "$WORDLIST_SMALL"
echo "[driver] Slownik brute force: $(wc -l < "$WORDLIST_SMALL") hasel"

echo "[driver] FAZA 1: czysty ruch legalny (BENIGN) ~40s..."
DVWA_COOKIE="$COOKIE" bash /benign/generate_benign.sh "$TARGET" "$COOKIE" &
BENIGN_PID=$!
sleep 40
kill "$BENIGN_PID" 2>/dev/null || true
wait "$BENIGN_PID" 2>/dev/null || true
sleep 3

echo "[driver] FAZA 2: ataki webowe (bez PortScanu, bez tla)..."
DVWA_COOKIE="$COOKIE" WORDLIST="$WORDLIST_SMALL" RUN_PORTSCAN=0 \
  bash /attacker/run_attacks.sh "$TARGET" "$LOG"

echo "[driver] Zakonczono. Okna czasowe: $LOG"
echo "[driver] Dalej: docker compose stop sensor; konwersja pcap; label_flows.py"
