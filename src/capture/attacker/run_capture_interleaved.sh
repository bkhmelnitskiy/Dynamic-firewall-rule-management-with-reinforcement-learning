#!/usr/bin/env bash
#
# Sterownik nagrania z przeplataniem faz w losowej kolejności (archiwalny, pierwsze nagranie run1):
#   BENIGN -> atak -> BENIGN -> atak -> BENIGN -> atak -> BENIGN
# gdzie ataki to (w losowej kolejności): SQL Injection, XSS, Brute Force.
# Czasy trwania faz legalnych i kolejność ataków są losowe - zbiór bliższy
# prawdziwemu ruchowi (naprzemienne okresy spokoju i incydentów).
#
# Ważne dla poprawności etykiet: label_flows.py oznacza atakiem każdy przepływ
# mieszczący się w oknie czasowym ataku. Dlatego ruch legalny idzie tylko w fazach
# spokoju i jest zatrzymywany przed każdym atakiem; między fazami jest bufor, żeby
# przepływy legalne zdążyły się domknąć poza oknem ataku.
#
# Uruchamiać z kontenera 'attacker':
#   docker compose exec attacker bash /attacker/run_capture_interleaved.sh dvwa
#
# Zakłada: DVWA zainicjalizowane (init_dvwa.sh), cookie w /captures/dvwa_cookie.txt,
# sensor nagrywa (-> /captures/run1.pcap).
#
# Domyślnie ok. 10 tys. żądań: CYCLES=3 cykle x (SQLi 1000 + Brute 1000 + XSS 1000)
# plus ruch legalny w fazach spokoju (BENIGN_MIN-BENIGN_MAX s).
set -uo pipefail

TARGET="${1:-dvwa}"
LOG="${2:-/captures/attack_log.jsonl}"
COOKIE_FILE="${COOKIE_FILE:-/captures/dvwa_cookie.txt}"
SEED="${SEED:-$RANDOM}"
RANDOM=$SEED

CYCLES="${CYCLES:-3}"
SQLI_ROUNDS="${SQLI_ROUNDS:-100}"
XSS_ROUNDS="${XSS_ROUNDS:-125}"
BRUTE_COUNT="${BRUTE_COUNT:-1000}"
BENIGN_MIN="${BENIGN_MIN:-25}"
BENIGN_MAX="${BENIGN_MAX:-45}"

echo "[driver] SEED losowosci = $SEED (ustaw SEED=... by powtorzyc przebieg)"
echo "[driver] CYCLES=$CYCLES SQLI_ROUNDS=$SQLI_ROUNDS XSS_ROUNDS=$XSS_ROUNDS BRUTE_COUNT=$BRUTE_COUNT"

[ -s "$COOKIE_FILE" ] || { echo "BLAD: brak cookie ($COOKIE_FILE). Uruchom init_dvwa.sh"; exit 1; }
COOKIE="$(cat "$COOKIE_FILE")"

code="$(curl -s -b "$COOKIE" -o /dev/null -w '%{http_code}' \
  "http://$TARGET/vulnerabilities/sqli/?id=1&Submit=Submit")"
[ "$code" = "200" ] || { echo "BLAD: sesja nieaktywna (HTTP $code). Uruchom init_dvwa.sh"; exit 1; }
echo "[driver] Sesja OK (HTTP 200), cel=$TARGET"

WORDLIST_SMALL=/tmp/wordlist_small.txt
head -"$BRUTE_COUNT" /usr/share/wordlists/rockyou.txt > "$WORDLIST_SMALL"

HERE="$(dirname "$0")"

rand_between() { echo $(( $1 + RANDOM % ($2 - $1 + 1) )); }

benign_phase() {
  local secs; secs="$(rand_between "$BENIGN_MIN" "$BENIGN_MAX")"
  echo "[driver] $(date +%T) BENIGN ~${secs}s (ruch legalny w tle)"
  DVWA_COOKIE="$COOKIE" bash /benign/generate_benign.sh "$TARGET" "$COOKIE" \
    >/dev/null 2>&1 &
  local pid=$!
  sleep "$secs"
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  sleep 3
}

run_attack() {
  local label="$1"; shift
  local start end
  start="$(date --iso-8601=seconds)"
  echo "[driver] $(date +%T) ATAK START: $label"
  "$@" >/dev/null 2>&1
  end="$(date --iso-8601=seconds)"
  printf '{"start":"%s","end":"%s","label":"%s","target":"%s"}\n' \
    "$start" "$end" "$label" "$TARGET" >> "$LOG"
  echo "[driver] $(date +%T) ATAK KONIEC: $label"
  sleep 3
}

attack_sqli() {
  run_attack "Web Attack - Sql Injection" \
    bash "$HERE/sqli_flood.sh" "$TARGET" "$COOKIE" "$SQLI_ROUNDS"
}
attack_xss() {
  run_attack "Web Attack - XSS" \
    bash "$HERE/xss_flood.sh" "$TARGET" "$COOKIE" "$XSS_ROUNDS"
}
attack_brute() {
  run_attack "Web Attack - Brute Force" \
    bash "$HERE/brute_flood.sh" "$TARGET" "$COOKIE" "$WORDLIST_SMALL"
}

shuffle_attacks() {
  ATTACKS=(attack_sqli attack_xss attack_brute)
  for ((i=${#ATTACKS[@]}-1; i>0; i--)); do
    j=$(( RANDOM % (i+1) ))
    tmp="${ATTACKS[i]}"; ATTACKS[i]="${ATTACKS[j]}"; ATTACKS[j]="$tmp"
  done
}

echo "=== Przebieg przeplatany: cel=$TARGET, log=$LOG, cykli=$CYCLES ==="
: > "$LOG"
for ((c=1; c<=CYCLES; c++)); do
  shuffle_attacks
  echo "[driver] === CYKL $c/$CYCLES, kolejnosc: ${ATTACKS[*]} ==="
  benign_phase
  for atk in "${ATTACKS[@]}"; do
    "$atk"
    benign_phase
  done
done

echo "[driver] Zakonczono $CYCLES cykli. Okna czasowe: $LOG"
echo "[driver] Dalej: docker compose stop sensor; konwersja pcap (sll2_to_ether + CICFlowMeter); label_flows.py"
