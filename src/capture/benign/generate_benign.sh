#!/usr/bin/env bash
#
# Generator ruchu legalnego (klasa BENIGN) przeciw DVWA - pierwsza, prosta wersja (archiwalna).
# Uruchamiany w tle na czas całego eksperymentu, żeby zbiór miał klasę legalną.
# Symuluje zwykłe przeglądanie: logowanie, oglądanie stron, poprawne zapytania.
#
# Użycie: bash generate_benign.sh <IP_OFIARY> [COOKIE]
set -uo pipefail

TARGET="${1:?Podaj IP ofiary, np. 10.0.0.20}"
COOKIE="${2:-security=low; PHPSESSID=CHANGEME}"
BASE="http://$TARGET"

PAGES=(
  "/index.php"
  "/about.php"
  "/security.php"
  "/vulnerabilities/sqli/?id=1&Submit=Submit"
  "/vulnerabilities/xss_r/?name=Jan"
  "/vulnerabilities/brute/?username=admin&password=password&Login=Login"
)

echo "[BENIGN] Generuje ruch legalny na $BASE (Ctrl+C aby zatrzymac)"
while true; do
  for page in "${PAGES[@]}"; do
    curl -s "$BASE$page" -H "Cookie: $COOKIE" >/dev/null
    sleep "$(awk 'BEGIN{srand(); print 0.3+rand()*1.5}')"
  done
done
