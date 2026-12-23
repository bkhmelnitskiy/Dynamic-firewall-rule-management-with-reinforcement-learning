#!/usr/bin/env bash
#
# Opcjonalne techniki unikania wykrycia dla skryptów ataków (run5 - lab "trudny").
# Dołączany przez sqli_flood.sh / xss_flood.sh / brute_flood.sh (source). Bez
# ustawionych zmiennych skrypty zachowują się dokładnie tak jak w run3/run4.
#
#   TIMING=bursty - tempo "ludzkie" jak w generate_benign_users.sh: seria 1-5 żądań
#                   w odstępach 0.05-0.3 s, potem przerwa 0.5-6 s (zamiast stałego
#                   DELAY); niszczy regularność odstępów (cecha ctx dt_std),
#   CAMO=1        - kamuflaż: po żądaniu ataku z p=0.5 1-3 zwykłe żądania strony
#                   (index/about/css/js) - miesza rozmiary żądań i odpowiedzi źródła,
#   SHORT=1       - krótkie payloady (w samych skryptach ataków): długość żądania
#                   jak w ruchu legalnym (cechy fwd).
#
# Funkcje: ev_pause (zastępuje pause), ev_camo <BASE_URL_HOSTA> <COOKIE>.
TIMING="${TIMING:-}"
CAMO="${CAMO:-0}"
SHORT="${SHORT:-0}"
_ev_left=0

_ev_rnd() { awk -v a="$1" -v b="$2" -v r="$RANDOM" 'BEGIN{print a+(b-a)*r/32767}'; }

ev_pause() {
  if [ "$TIMING" = "bursty" ]; then
    if (( _ev_left <= 0 )); then
      _ev_left=$((RANDOM % 5 + 1))
      sleep "$(_ev_rnd 0.5 6)"
    else
      sleep "$(_ev_rnd 0.05 0.3)"
    fi
    _ev_left=$((_ev_left - 1))
  else
    pause
  fi
}

_EV_PAGES=("/index.php" "/about.php" "/instructions.php" "/dvwa/css/main.css" "/dvwa/js/dvwaPage.js")

ev_camo() {
  [ "$CAMO" = "1" ] || return 0
  (( RANDOM % 2 == 0 )) || return 0
  local k
  for k in $(seq 1 $((RANDOM % 3 + 1))); do
    curl -s "http://$1${_EV_PAGES[RANDOM % ${#_EV_PAGES[@]}]}" -H "Cookie: $2" >/dev/null
    sleep "$(_ev_rnd 0.05 0.3)"
  done
}
