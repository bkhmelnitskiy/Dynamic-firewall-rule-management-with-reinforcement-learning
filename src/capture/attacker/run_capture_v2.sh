#!/usr/bin/env bash
#
# Sterownik nagrania (od run2): ataki o zmiennym tempie, ruch legalny idzie równolegle
# z osobnych kontenerów klientów (uruchamia je run_lab*.sh na hoście).
#
# Każdy cykl = 3 ataki (SQLi, XSS, Brute Force) w losowej kolejności; każdy atak trwa
# ATTACK_SECS sekund z losowym tempem z PACES (średnia przerwa między żądaniami [s]):
#   0    = flood (tyle, ile zdąży curl),
#   0.1  = szybki skrypt,
#   0.5  = wolny atak,
#   2    = bardzo wolny atak (wolniej niż pojedynczy legalny użytkownik w serii).
# Czas ataku zależy od tempa: 20 / 40 / 60 / 120 s (ATTACK_SECS go nadpisuje).
# Między atakami cisza od strony atakującego (GAP_MIN-GAP_MAX s).
#
# Etykiety: label_flows.py z IP atakującego - przepływ z IP atakującego w oknie ataku
# to atak, przepływ z IP klienta to ruch legalny (niezależnie od czasu).
#
# Użycie (kontener attacker):
#   bash /attacker/run_capture_v2.sh dvwa /captures/attack_log_run2.jsonl
#
# Sesja DVWA musi być zalogowana - inaczej każde żądanie ataku dostaje 302 -> login.php
# i nie dociera do podatnego kodu (błąd pierwszych run3/run4). SRC_IP (ustawiany przez
# run_lab*.sh) pozwala przypisać okno ataku do właściwego atakującego.
set -uo pipefail

TARGET="${1:-dvwa}"
LOG="${2:-/captures/attack_log_run2.jsonl}"
COOKIE_FILE="${COOKIE_FILE:-/captures/dvwa_cookie.txt}"
SEED="${SEED:-$RANDOM}"
RANDOM=$SEED
CYCLES="${CYCLES:-4}"
ATTACK_SECS="${ATTACK_SECS:-}"
declare -A DUR=([0]=20 [0.1]=40 [0.5]=60 [2]=120 [5]=600)
for kv in ${DURS:-}; do DUR[${kv%%:*}]=${kv#*:}; done
GAP_MIN="${GAP_MIN:-15}"
GAP_MAX="${GAP_MAX:-35}"
PACES=(${PACES:-0 0.1 0.5 2})

COOKIE="$(cat "$COOKIE_FILE")"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Cookie: $COOKIE" \
  "http://$TARGET/vulnerabilities/sqli/?id=1&Submit=Submit")"
[ "$code" = "200" ] || { echo "[driver2] BLAD: sesja nieaktywna (HTTP $code). Uruchom init_dvwa.sh"; exit 1; }
HERE="$(dirname "$0")"
head -"${WORDLIST_N:-20000}" /usr/share/wordlists/rockyou.txt > /tmp/wordlist_v2.txt

echo "[driver2] SEED=$SEED CYCLES=$CYCLES ATTACK_SECS=${ATTACK_SECS:-wg tempa} PACES=${PACES[*]}"
rand_between() { echo $(( $1 + RANDOM % ($2 - $1 + 1) )); }

run_attack() {
  local label="$1" pace="$2"; shift 2
  local start end
  start="$(date --iso-8601=ns)"
  local secs="${ATTACK_SECS:-${DUR[$pace]:-40}}"
  echo "[driver2] $(date +%T) START $label (tempo=$pace s, ${secs}s)"
  DELAY="$pace" LOOP=1 timeout "$secs" "$@" >/dev/null 2>&1
  sleep 1
  end="$(date --iso-8601=ns)"
  printf '{"start":"%s","end":"%s","label":"%s","target":"%s","pace":%s,"src":"%s"}\n' \
    "$start" "$end" "$label" "$TARGET" "$pace" "${SRC_IP:-}" >> "$LOG"
}

shuffled_paces() {
  local p=("${PACES[@]}") i j t
  for ((i=${#p[@]}-1; i>0; i--)); do j=$((RANDOM % (i+1))); t=${p[i]}; p[i]=${p[j]}; p[j]=$t; done
  echo "${p[@]}"
}
declare -A PACE_OF
for a in sqli xss brute; do PACE_OF[$a]="$(shuffled_paces)"; done

: > "$LOG"
for ((c=1; c<=CYCLES; c++)); do
  ORDER=(sqli xss brute)
  for ((i=2; i>0; i--)); do j=$((RANDOM % (i+1))); t=${ORDER[i]}; ORDER[i]=${ORDER[j]}; ORDER[j]=$t; done
  for a in "${ORDER[@]}"; do
    sleep "$(rand_between "$GAP_MIN" "$GAP_MAX")"
    read -ra ap <<< "${PACE_OF[$a]}"
    pace="${ap[$(( (c-1) % ${#ap[@]} ))]}"
    case $a in
      sqli)  run_attack "Web Attack - Sql Injection" "$pace" bash "$HERE/sqli_flood.sh" "$TARGET" "$COOKIE" 100000 ;;
      xss)   run_attack "Web Attack - XSS" "$pace" bash "$HERE/xss_flood.sh" "$TARGET" "$COOKIE" 100000 ;;
      brute) run_attack "Web Attack - Brute Force" "$pace" bash "$HERE/brute_flood.sh" "$TARGET" "$COOKIE" /tmp/wordlist_v2.txt ;;
    esac
  done
done
sleep "$GAP_MIN"
echo "[driver2] Koniec. Okna: $LOG"
