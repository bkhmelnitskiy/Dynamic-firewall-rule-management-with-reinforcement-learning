# capture/attacker/ – skrypty uruchamiane w kontenerach atakujących

Katalog jest montowany w kontenerze jako `/attacker/`. Ataki są wyłącznie webowe, na DVWA.

## Generatory ataków (wszystkie nagrania od run2)

| Plik | Klasa | Uwagi |
|---|---|---|
| `sqli_flood.sh` | Web Attack - Sql Injection | `curl`, osobne połączenie na każde żądanie; szeroka pula payloadów i losowe mutacje |
| `xss_flood.sh` | Web Attack - XSS | payloady z różnymi tagami, handlerami zdarzeń i kodowaniem |
| `brute_flood.sh` | Web Attack - Brute Force | seria prób logowania na różne konta (zamiast hydry) |
| `evasion.sh` | brak, to biblioteka | dołączany przez trzy powyższe; maskowanie w run5: `TIMING=bursty`, `CAMO=1` (krótkie payloady `SHORT=1` są w samych skryptach) |

Tempo ataku ustawia zmienna `DELAY`: średnia przerwa między żądaniami w sekundach, 0 to flood.

## Sterowniki i przygotowanie

| Plik | Do czego | Stan |
|---|---|---|
| `init_dvwa.sh` | przygotowanie DVWA (reset bazy, logowanie, poziom „low”) i zapis ciasteczka sesji; sprawdza, czy sesja ma dostęp do modułów | używany |
| `run_capture_v2.sh` | sterownik ataków o zmiennym tempie (cykle SQLi, XSS, Brute Force); wywołują go `run_lab2.sh` … `run_lab5.sh` | używany |
| `run_attacks.sh` | pierwsza wersja (sqlmap, opcjonalnie skan portów) | archiwalny |
| `run_capture_web.sh` | nagranie z rozdzielonymi fazami: najpierw ruch legalny, potem ataki | archiwalny |
| `run_capture_interleaved.sh` | nagranie run1: fazy legalne i ataki na zmianę | archiwalny |

Archiwalne sterowniki zostały tutaj, a nie w `src/archiwum`, bo kontener widzi je pod tą ścieżką
i wywołują sąsiednie skrypty.
