#!/usr/bin/env bash
#
# Ruch legalny o profilach "trudnych" dla detektora (run5). W run3/run4 każdy klient
# to 3 równolegli użytkownicy generate_benign_users.sh: mieszanka stron i formularzy,
# krótkie wartości, nieregularne tempo. Detektory nauczyły się, że każde źródło
# jednostajne (jeden typ żądania, równe tempo, dłuższe żądania) to atak. Tu są legalni
# klienci, którzy wyglądają "jednostajnie" - tak jak bywa w prawdziwej sieci:
#
#   poller - monitoring/healthcheck: jedna strona co ok. 2 s (+-10%), bez przerw,
#   forms  - użytkownik pracujący w formularzach: tylko wyszukiwanie/logowanie
#            z długimi, ale niewinnymi wartościami (imiona i nazwiska, frazy),
#            seriami jak człowiek,
#   batch  - legalna automatyzacja (eksport): id=1..50 po kolei co ok. 0.2 s,
#            potem 20-40 s przerwy; szybkie i równe jak skrypt,
#   single - jeden użytkownik generate_benign_users.sh (bez multipleksowania 3 osób).
#
# Żądania wysyłane tak samo jak w skryptach ataków (curl -s -G, jedno połączenie).
# Użycie: bash generate_benign_profiles.sh <HOST> "<COOKIE>" <PROFIL>
set -uo pipefail

TARGET="${1:-dvwa}"
COOKIE="${2:?Podaj cookie DVWA}"
PROFILE="${3:?Podaj profil: poller|forms|batch|single}"
BASE="http://$TARGET"

rnd() { awk -v a="$1" -v b="$2" -v r="$RANDOM" 'BEGIN{print a+(b-a)*r/32767}'; }
pick() { local arr=("$@"); echo "${arr[RANDOM % ${#arr[@]}]}"; }
get() { local path="$1"; shift; curl -s -G "$BASE$path" "$@" -H "Cookie: $COOKIE" >/dev/null; }

LONG_NAMES=("Katarzyna Wisniewska-Kowalska" "Jan Maria Rokita z dzialu sprzedazy"
            "Aleksandra Nowak-Jablonska (HR)" "Grzegorz Brzeczyszczykiewicz"
            "Maria-Jose de la Cruz Fernandez" "Krzysztof Zielinski, pokoj 204"
            "Anna O'Connor-Lewandowska" "Przemyslaw Szczepanski-Wojcik"
            "Malgorzata Kaczmarek, zespol IT" "Wojciech Dabrowski - kierownik projektu")
LONG_PASS=("Zima2026!Krakow#bezpieczne" "moje-dlugie-haslo-do-pracy-2026"
           "Password123!Password123!" "kot.pies.chomik.rybka.2026")

case "$PROFILE" in
  poller)
    while true; do
      get /index.php
      sleep "$(rnd 1.8 2.2)"
    done ;;
  forms)
    while true; do
      for _ in $(seq 1 $((RANDOM % 5 + 1))); do
        case $((RANDOM % 3)) in
          0) get /vulnerabilities/xss_r/ --data-urlencode "name=$(pick "${LONG_NAMES[@]}")" ;;
          1) get /vulnerabilities/sqli/ --data-urlencode "id=$((RANDOM % 5 + 1))" --data-urlencode "Submit=Submit" ;;
          2) get /vulnerabilities/brute/ --data-urlencode "username=$(pick admin gordonb pablo smithy)" \
               --data-urlencode "password=$(pick "${LONG_PASS[@]}")" --data-urlencode "Login=Login" ;;
        esac
        sleep "$(rnd 0.3 1.5)"
      done
      sleep "$(rnd 1 5)"
    done ;;
  batch)
    while true; do
      for i in $(seq 1 50); do
        get /vulnerabilities/sqli/ --data-urlencode "id=$i" --data-urlencode "Submit=Submit"
        sleep "$(rnd 0.15 0.25)"
      done
      sleep "$(rnd 20 40)"
    done ;;
  single)
    exec bash "$(dirname "$0")/generate_benign_users.sh" "$TARGET" "$COOKIE" 1 ;;
  *) echo "nieznany profil $PROFILE"; exit 1 ;;
esac
