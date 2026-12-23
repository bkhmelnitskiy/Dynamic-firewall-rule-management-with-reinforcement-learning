#!/usr/bin/env bash
#
# Automatyczna inicjalizacja DVWA - zastępuje ręczne klikanie w przeglądarce
# (login admin/password -> Create/Reset Database -> DVWA Security = low).
# Dzięki temu całe pozyskiwanie danych jest powtarzalne (da się je oskryptować).
#
# Użycie:  bash init_dvwa.sh [HOST]
#   HOST domyślnie "dvwa" (nazwa usługi w docker compose).
#
# Wynik: ważne cookie sesji zapisane do /captures/dvwa_cookie.txt w formacie
#        "security=low; PHPSESSID=..." - gotowe dla skryptów ataków (DVWA_COOKIE).
#        Kod wyjścia != 0, jeśli sesja nie daje dostępu do modułów DVWA.
#
# Uwaga (błąd pierwszych run3/run4): curl 8.22 (Kali rolling) nie wysyła
# ciasteczek z cookie-jar dla jednoczłonowej nazwy hosta ("dvwa"), a dla adresu IP
# tak. Skutek: token CSRF nie pasował do sesji, baza nie powstawała, logowanie
# zawodziło i każde żądanie ataku dostawało 302 -> login.php. Dlatego obsługę sesji
# (jar) robimy po adresie IP, a na koniec sprawdzamy cookie dokładnie tak, jak
# używają go skrypty ataków (jawny nagłówek Cookie, adres http://HOST).
set -uo pipefail

HOST="${1:-dvwa}"
IP="$(getent hosts "$HOST" | awk '{print $1; exit}')"
BASE="http://${IP:-$HOST}"
JAR="$(mktemp)"
COOKIE_OUT="${COOKIE_OUT:-/captures/dvwa_cookie.txt}"
TRIES="${TRIES:-15}"

get_token() {
  curl -s -b "$JAR" -c "$JAR" "$1" \
    | grep -oE "user_token' value='[a-f0-9]+" \
    | grep -oE "[a-f0-9]{32}" | head -1
}

check_cookie() {
  curl -s -o /dev/null -w '%{http_code}' -H "Cookie: $1" \
    "http://$HOST/vulnerabilities/sqli/?id=1&Submit=Submit"
}

attempt() {
  : > "$JAR"
  if [ "${SKIP_RESET:-0}" != "1" ]; then
    local token
    token="$(get_token "$BASE/setup.php")"
    [ -n "$token" ] || { echo "[init] brak user_token na setup.php"; return 1; }
    curl -s -b "$JAR" -c "$JAR" -o /dev/null \
      --data-urlencode "create_db=Create / Reset Database" \
      --data-urlencode "user_token=$token" \
      "$BASE/setup.php"
    sleep 2
  fi

  token="$(get_token "$BASE/login.php")"
  [ -n "$token" ] || { echo "[init] brak user_token na login.php"; return 1; }
  curl -s -b "$JAR" -c "$JAR" -o /dev/null \
    --data-urlencode "username=admin" \
    --data-urlencode "password=password" \
    --data-urlencode "Login=Login" \
    --data-urlencode "user_token=$token" \
    "$BASE/login.php"

  token="$(get_token "$BASE/security.php")"
  curl -s -b "$JAR" -c "$JAR" -o /dev/null \
    --data-urlencode "security=low" \
    --data-urlencode "seclev_submit=Submit" \
    --data-urlencode "user_token=$token" \
    "$BASE/security.php"

  sid="$(grep -i PHPSESSID "$JAR" | awk '{print $NF}' | tail -1)"
  [ -n "$sid" ] || { echo "[init] nie udalo sie odczytac PHPSESSID"; return 1; }
  cookie="security=low; PHPSESSID=$sid"

  code="$(check_cookie "$cookie")"
  [ "$code" = "200" ] || { echo "[init] sqli check: HTTP $code (sesja niezalogowana)"; return 1; }
}

echo "[init] Cel: $HOST ($BASE)"
ok=0
for i in $(seq 1 "$TRIES"); do
  if attempt; then ok=1; break; fi
  echo "[init] proba $i/$TRIES nieudana - ponawiam za 3 s"
  sleep 3
done
rm -f "$JAR"
[ "$ok" = 1 ] || { echo "[init] BLAD: nie udalo sie uzyskac waznej sesji DVWA"; exit 1; }

mkdir -p "$(dirname "$COOKIE_OUT")"
printf '%s' "$cookie" > "$COOKIE_OUT"
echo "[init] DVWA gotowe. sqli check: HTTP $code"
echo "[init] Cookie zapisany do: $COOKIE_OUT"
echo "$cookie"
