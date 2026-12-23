# capture/benign/ – generatory ruchu legalnego (klasa BENIGN)

Katalog jest montowany w kontenerach klientów jako `/benign/`. Żądania idą tak samo jak
w skryptach ataków (`curl`, jedno żądanie na połączenie), żeby styl połączeń TCP nie odróżniał klas.

| Plik | Profil | Stan |
|---|---|---|
| `generate_benign_users.sh` | kilku równoległych użytkowników na jednym kliencie: serie żądań jak z przeglądarki i przerwy na czytanie, także literówki, apostrofy i nieistniejące id | używany od run2 |
| `generate_benign_profiles.sh` | trudne profile do run5/run5b: `poller` (odpytywanie co ok. 2 s), `forms` (długie, ale niewinne wartości formularzy), `batch` (eksport id=1..50 jak skrypt), `single` (jeden użytkownik) | używany od run5 |
| `generate_benign.sh` | pierwsza, prosta wersja | archiwalny |

Trudne profile powstały, bo detektory z run3/run4 nauczyły się reguły „każde jednostajne źródło
to atak”. W prawdziwej sieci legalna automatyzacja i monitoring też są jednostajne.
Który klient ma który profil w run5/run5b, ustala tablica `CLIENT_PROFILE` w `src/capture/run_lab5.sh`.
