# captures/ – nagrania labu i pliki pochodne

Folder jest montowany w kontenerach jako `/captures/`. Są tu surowe nagrania, pliki z przebiegu
nagrania i gotowe przepływy z etykietami, z których korzysta kod (`src/data/distrinet.py`).

## `engelen/`: przepływy z etykietami

Przepływy z poprawionego CICFlowMetera (Engelen). Z nich korzystają wszystkie eksperymenty
na labie.

| Plik | Co to jest |
|---|---|
| `runX_sorted.pcap_Flow.csv` | surowe przepływy z CICFlowMetera (bez etykiet) |
| `runX_labeled.csv` | te same przepływy z kolumną `Label` (wynik `label_flows.py`) |
| `run1_labeled_engelen.csv` | run1 przetworzony poprawionym CICFlowMeterem |

## Pliki każdego nagrania (X = 1, 2, 3, 4, 5, 5b)

| Plik | Co to jest |
|---|---|
| `runX.pcap` | surowe nagranie z sensora |
| `runX_sorted.pcap` | to samo posortowane po czasie (`sort_pcap.py`), wejście CICFlowMetera |
| `attack_log_runX.jsonl` | okna czasowe ataków (start, koniec, typ, host), na ich podstawie powstają etykiety |
| `attack_log_<host>.jsonl` | log pojedynczego atakującego z ostatniego nagrania (scalany do `attack_log_runX.jsonl`) |
| `runX_hosts.json` | adresy IP hostów w nagraniu (ofiara, atakujący, wolni atakujący, klienci) |
| `runX_driver.log`, `runX_lab.log` | logi sterownika nagrania |
| `cookie_<host>.txt`, `dvwa_cookie.txt`, `client_cookie.txt` | ciasteczka sesji DVWA zapisane przez `init_dvwa.sh` (ważne tylko w lokalnym labie, przy kolejnym nagraniu są nadpisywane) |

## Pierwsze nagranie (Etap 1, archiwum)

`run1.pcap`, `run1.pcap_Flow.csv` (stary CICFlowMeter), `run1_labeled.csv` (czyta go
`src/data/load.py`), `attack_log.jsonl`.

## `old_bug302/`

Pierwsze nagrania run3 i run4 z błędem sesji DVWA (każde żądanie ataku dostawało 302 -> login.php).
Zostały jako dowód błędu i do odtworzenia wyników w `results/old_bug302/`; kod ich nie używa.

## Pokaz na żywo (`src/live/`)

| Plik / folder | Co to jest |
|---|---|
| `live_decisions.csv` | log decyzji agenta z ostatniego pokazu |
| `live_hosts.json`, `live_cookie_*.txt`, `live_attack_*.jsonl` | hosty, ciasteczka i okna ataków pokazu |
| `live_flows_run5.csv`, `live_flows_run5_matched.csv` | przepływy złożone przez agenta offline z `run5.pcap` (`live_agent.py --pcap`) i ich dopasowanie do przepływów CICFlowMetera; sprawdzenie, że agent składa przepływy tak samo jak dane treningowe |
| `admin_feedback/` | zgłoszenia administratora (`run_live_demo.sh fp <host>`): obserwacje źródła sprzed fałszywego bana, `.npz` |
| `admin_feedback.jsonl` | lista zgłoszeń (czas, host, adres) |
| `admin_feedback_holdout/` | zgłoszenie odłożone do sprawdzenia, czy douczenie uogólnia (douczanie go nie używa) |
| `admin_feedback_stare/` | zgłoszenia z wcześniejszych testów pętli administratora (07.11–08.12); leżą poza `admin_feedback/`, więc `admin_finetune.py` ich nie czyta |
| `policy_update.npz` | ostatnia polityka po douczeniu; agent na żywo ładuje ją bez restartu |

Logi pokazów zapisane na stałe są w `results/live_*.csv`.
