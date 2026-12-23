# src/capture/ – własny lab: pozyskiwanie brakujących danych uczących (Etap 1 tematu)

W CIC-IDS2017 ataków webowych jest bardzo mało (SQL Injection: 21 przepływów, XSS: ok. 650),
a model z CIC nie przenosi się na inne środowisko. Dlatego powstał lab, który generuje
prawdziwy ruch: legalnych użytkowników i ataki webowe na podatną aplikację DVWA. Ruch jest
nagrywany (pcap), zamieniany na przepływy tym samym narzędziem co poprawiony CIC-IDS2017
(CICFlowMeter w wersji Engelena) i etykietowany.

Pierwotny plan zakładał 3 maszyny wirtualne. Ostatecznie wszystko działa w kontenerach Docker
na jednym komputerze (szczegóły w [`docker/README.md`](docker/README.md)).

## Topologia labu

```
  klienci legalni            atakujący                         sensor
  client1..12               attacker1..4  (ataki mieszane)     tcpdump na interfejsie ofiary
  (generatory ruchu)        slow1..8      (tylko wolne ataki)          │
        │                         │                                     ▼
        └───────── sieć labnet ───┴──────►  dvwa (ofiara, Apache+PHP)   runX.pcap
                                                                        │
             sort_pcap.py -> CICFlowMeter (Engelen) -> label_flows.py   ▼
                                       captures/engelen/runX_labeled.csv
```

Każdy host ma osobny adres IP. Przepływ z IP atakującego w oknie czasowym jego ataku dostaje
etykietę ataku (typ z logu ataków), a przepływ z IP klienta jest ruchem legalnym.

## Nagrania: który skrypt i który plik compose

| Nagranie | Sterownik (uruchamiany na hoście) | Compose (`docker/`) | Co nowego | Rola w pracy |
|---|---|---|---|---|
| run1 | ręcznie: `attacker/run_capture_interleaved.sh` | `docker-compose.yml` | 1 atakujący, fazy legalne i ataki na zmianę | Etap 1 (archiwum) |
| run2 | `run_lab2.sh` | `docker-compose.yml` | ataki o zmiennym tempie, osobny klient legalny przez cały czas | Etap 1 (archiwum) |
| run3 | `run_lab3.sh` | `docker-compose.run3.yml` | 6 klientów i 4 atakujących (test leave-one-host-out) | run3/run4 (archiwum) |
| run4 | `run_lab4.sh` | `docker-compose.run4.yml` | dodatkowo 8 hostów `slow*` atakujących tylko wolno | run3/run4 (archiwum) |
| run5 | `run_lab5.sh` | `docker-compose.run5.yml` | lab trudny: maskowanie ataków i jednostajni klienci legalni | główny benchmark |
| run5b | `RUN=run5b bash src/capture/run_lab5.sh` | `docker-compose.run5b.yml` | run5 i 6 kolejnych klientów (12 legalnych, 5 w teście) | główny benchmark (czysty test) |

Pokaz na żywo ma osobny `docker-compose.live.yml` (zob. `src/live/README.md`).

Każde nagranie ma inny zestaw hostów, dlatego pliki compose i sterowniki są osobne. Wszystkie
zostały, żeby dało się odtworzyć każde nagranie, z którego pochodzą wyniki.

## Pliki

| Plik / folder | Co robi |
|---|---|
| `run_lab2.sh` … `run_lab5.sh` | pełny przebieg nagrania na hoście: start kontenerów, logowanie do DVWA, ruch legalny, ataki, konwersja i etykiety |
| `attacker/` | skrypty ataków i sterowniki po stronie atakującego (zob. [`attacker/README.md`](attacker/README.md)) |
| `benign/` | generatory ruchu legalnego (zob. [`benign/README.md`](benign/README.md)) |
| `docker/` | Dockerfile, pliki compose i nagrania w `docker/captures/` |
| `sort_pcap.py` | sortuje pakiety po czasie, bez tego poprawiony CICFlowMeter odmawia pracy |
| `sll2_to_ether.py` | zamienia pcap w formacie LINUX_SLL2 (`tcpdump -i any`) na Ethernet; był potrzebny przy pierwszych nagraniach, odkąd sensor nagrywa `-i eth0`, już nie |
| `label_flows.py` | etykietuje przepływy po IP atakującego i oknach czasowych z logu ataków |
| `check_http_status.py` | kontrola jakości nagrania: jakie kody HTTP ofiara odsyłała każdemu hostowi (wykrywa np. błąd 302 -> login.php) |

## Decyzje projektowe

- sqlmap trzyma jedno połączenie TCP na całą sesję, więc 94 żądania dawały 4 przepływy. Stąd
  własne skrypty na `curl` z osobnym połączeniem na każde żądanie.
- Błąd sesji DVWA w pierwszych run3/run4: curl nie wysyłał ciasteczek dla jednoczłonowej nazwy
  hosta, logowanie się nie udawało i każde żądanie ataku dostawało 302. Poprawka jest w
  `attacker/init_dvwa.sh`, a od tamtej pory każde nagranie przechodzi `check_http_status.py`.
  Nagrania z błędem leżą w `docker/captures/old_bug302/`.
- Stary CICFlowMeter ciął przepływy na pierwszym FIN, dlatego używany jest poprawiony
  (`docker/cicflowmeter-engelen.Dockerfile`, wersja przypięta do commita użytego dla Distrinet).
- W run3/run4 jedna cecha (rozmiar żądania) rozdzielała klasy. W run5 atakujący się maskują
  (`attacker/evasion.sh`, zmienne `SHORT`, `TIMING`, `CAMO`), a część klientów legalnych ma
  trudne profile (`benign/generate_benign_profiles.sh`).

Wszystkie ataki są wykonywane wyłącznie w izolowanej sieci Docker, przeciw własnemu kontenerowi.
