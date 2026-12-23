#!/usr/bin/env bash
#
# Generator ruchu legalnego (BENIGN) - kilku równoległych "użytkowników" DVWA.
# Uruchamiany w kontenerze klienta (osobny adres IP) przez cały czas nagrania.
#
# Każdy użytkownik powtarza: wybiera akcję -> seria 1-5 żądań (strona + "zasoby",
# jak przeglądarka) w odstępach 0.05-0.3 s -> przerwa na "czytanie" 0.5-6 s.
# Żądania są wysyłane tak samo jak w skryptach ataków (curl -s -G, jedno żądanie =
# jedno połączenie, bez "Connection: close"), żeby styl połączeń TCP nie różnicował
# klas (w run1 różnica w "Connection: close" dawała sztuczne przepływy-ogony).
# Akcje legalne obejmują też "brzydkie" dane: literówki w haśle, imiona z
# apostrofem, nieistniejące id - to normalny ruch użytkowników, nie atak.
#
# Użycie: bash generate_benign_users.sh <HOST> "<COOKIE>" [LICZBA_UZYTKOWNIKOW]
set -uo pipefail

TARGET="${1:-dvwa}"
COOKIE="${2:?Podaj cookie DVWA}"
USERS="${3:-6}"
BASE="http://$TARGET"

PAGES=("/index.php" "/about.php" "/instructions.php" "/security.php"
       "/vulnerabilities/sqli/" "/vulnerabilities/xss_r/" "/vulnerabilities/brute/")
NAMES=("Jan" "Anna" "Piotr" "Kasia" "O'Brien" "Zofia Nowak" "Lee" "Maria-Jose" "Tomek" "Ewa")
PASSWORDS=("password" "password" "password" "pasword" "Password" "password1" "admin")

rnd() { awk -v a="$1" -v b="$2" -v r="$RANDOM" 'BEGIN{print a+(b-a)*r/32767}'; }
pick() { local arr=("$@"); echo "${arr[RANDOM % ${#arr[@]}]}"; }

get() {
  local path="$1"; shift
  curl -s -G "$BASE$path" "$@" -H "Cookie: $COOKIE" >/dev/null
}

action() {
  case $((RANDOM % 6)) in
    0) get "$(pick "${PAGES[@]}")" ;;
    1) get /vulnerabilities/sqli/ --data-urlencode "id=$((RANDOM % 8 + 1))" --data-urlencode "Submit=Submit" ;;
    2) get /vulnerabilities/xss_r/ --data-urlencode "name=$(pick "${NAMES[@]}")" ;;
    3) get /vulnerabilities/brute/ --data-urlencode "username=admin" \
         --data-urlencode "password=$(pick "${PASSWORDS[@]}")" --data-urlencode "Login=Login" ;;
    4) get /vulnerabilities/sqli/ --data-urlencode "id=$((RANDOM % 50 + 1))" --data-urlencode "Submit=Submit" ;;
    5) get "$(pick "${PAGES[@]}")"; get /dvwa/css/main.css; get /dvwa/js/dvwaPage.js ;;
  esac
}

user() {
  while true; do
    for _ in $(seq 1 $((RANDOM % 5 + 1))); do
      action
      sleep "$(rnd 0.05 0.3)"
    done
    sleep "$(rnd 0.5 6)"
  done
}

echo "[BENIGN] $USERS uzytkownikow -> $BASE"
trap 'kill 0' INT TERM
for _ in $(seq 1 "$USERS"); do
  user &
  sleep "$(rnd 0.1 1)"
done
wait
