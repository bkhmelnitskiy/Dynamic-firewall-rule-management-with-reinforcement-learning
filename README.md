# Dynamiczne zarządzanie regułami zapory sieciowej przy użyciu uczenia ze wzmocnieniem

Kod do pracy inżynierskiej. Agent uczenia ze wzmocnieniem (PPO, A2C) ogląda ruch sieciowy
przepływ po przepływie i decyduje o regułach zapory nftables: przepuścić przepływ, zablokować
go jednorazowo, dodać trwałą regułę blokującą źródło albo zdjąć regułę. Agent jest porównywany ze
statyczną zaporą (gotowe wzorce limitów z dokumentacji nftables) i z klasycznym ML (Random Forest,
XGBoost, LightGBM) po wykrywalności (recall), fałszywych alarmach (FPR), zrównoważonej trafności
`(recall + 1 - FPR) / 2` i opóźnieniu decyzji.

## Opis

w Github release znajdują się pliki nagrań z laboratorium

Projekt przeszedł przez kilka etapów, a ich oznaczenia (A–F, Etap 1) powtarzają się w nazwach
folderów i opisach plików.

1. Etapy A–B: klasyczny ML na publicznym CIC-IDS2017 osiąga F1 ok. 0,997, ale na ruchu z innego
   środowiska nie wykrywa ataków (recall ok. 0).
2. Etap 1 tematu, czyli pozyskanie brakujących danych: własny lab w Dockerze z podatną aplikacją
   DVWA, klientami legalnymi i atakującymi (SQL Injection, XSS, brute force). Ruch jest nagrywany
   i zamieniany na przepływy tym samym poprawionym CICFlowMeterem, którym przetworzono poprawiony
   CIC-IDS2017 (wersja Distrinet).
3. Pojedynczy przepływ HTTP nie zdradza ataku, więc wejściem modeli są cechy kontekstu: statystyki
   wcześniejszych przepływów tego samego źródła w oknach 1, 5 i 30 s.
4. Etapy C–D: środowisko Gymnasium, w którym reguły działają w czasie (zablokowane źródło jest
   blokowane także przy następnych przepływach), i trening PPO/A2C na mieszance Distrinet
   i hostów labu z wyborem modelu po walidacji.
5. Audyt pokazał, że prostsze nagrania (run3/run4) rozdziela jedna cecha, więc nagrano lab trudny
   run5/run5b: atakujący maskują rozmiar i tempo żądań, część klientów legalnych działa
   jednostajnie. Hosty są podzielone rozłącznie na trening, walidację i test, i na tym
   nagraniu opiera się główny benchmark.
6. Etap E: decyzje agenta wykonane w prawdziwym nftables (opóźnienie, zgodność z symulacją),
   pokaz na żywo w labie i pętla administratora (zgłoszenie fałszywego bana, douczenie wsadowe,
   podmiana polityki bez restartu agenta).
7. Etap F: wspólna tabela porównawcza na hostach testowych run5b (`results/porownanie_run5b.csv`).
   Statyczny limit nftables dochodzi tam do zrównoważonej trafności 0,57, RL do 0,90–0,92,
   a klasyczny ML uczony na tych samych hostach do 0,92. RL i ML mylą się na profilu legalnego
   klienta, którego nie widziały w treningu.

## Struktura

```
src/                     kod, pakiet Pythona uruchamiany jako python -m src.<folder>.<skrypt>
  config.py              ścieżki katalogów i parametry podziału danych
  data/                  wczytywanie CIC-IDS2017 i nagrań labu, czyszczenie, cechy kontekstu
  capture/               lab w Dockerze: generatory ruchu, ataki, nagrywanie, etykietowanie
    attacker/            skrypty ataków i sterowniki nagrań (kontener atakującego)
    benign/              generatory ruchu legalnego (kontenery klientów)
    docker/              pliki compose dla każdego nagrania, Dockerfile, nagrania w captures/
  ml_baseline/           Random Forest i XGBoost na CIC-IDS2017 (Etap B)
  rl/                    środowisko FirewallEnv, nagroda, trening PPO/A2C, douczanie po zgłoszeniach
  firewall/              statyczna zapora nftables i wykonanie decyzji agenta w nftables
    rulesets/            gotowe pliki reguł .nft
  live/                  pokaz na żywo i pętla administratora
  eval/                  ocena na labie trudnym run5/run5b, tabela porównawcza
  archiwum/              skrypty wcześniejszych etapów (Etap B, Etap 1, run3/run4)
data/                    CIC-IDS2017 (oryginał i Distrinet) oraz cache parquet
results/                 wyniki wszystkich etapów (CSV, logi, tabela LaTeX)
experiments/             zapisane modele RL i polityki do pokazu na żywo
requirements.txt         biblioteki bez przypiętych wersji
requirements-lock.txt    dokładne wersje bibliotek
```

Każdy folder ma własny `README.md` z opisem plików (konwencje kodu: `src/README.md`).
`results/README.md` mówi, z którego skryptu pochodzi każdy plik wyników.

## Uruchomienie

### Wymagania

- Python 3.11–3.13 (na Windows z zaznaczonym „Add python.exe to PATH”).
- Do części z prawdziwym nftables: Linux albo WSL2 z pakietem `nftables`.
- Do nagrywania labu i pokazu na żywo: Docker Desktop (albo Docker Engine w WSL2) i Git Bash.

### Instalacja

W PowerShell, w katalogu projektu:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-lock.txt
```

Jeśli PowerShell blokuje aktywację, najpierw `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
Jeśli jakaś przypięta wersja nie jest dostępna dla danego Pythona, wystarczy
`pip install -r requirements.txt`. Na Linuksie: `python3 -m venv .venv && source .venv/bin/activate`.

Wszystkie polecenia uruchamia się z katalogu głównego projektu, z aktywnym `.venv`.

### Dane

- Oryginalny CIC-IDS2017 (pliki `MachineLearningCVE`, https://www.unb.ca/cic/datasets/ids-2017.html)
  trafia do `data/raw/*.pcap_ISCX.csv`. Potrzebny tylko w Etapie B i w archiwum.
- Poprawiony CIC-IDS2017 (Distrinet, https://intrusion-detection.distrinet-research.be/CNS2022/)
  trafia do `data/raw/distrinet_cicids2017/`. Na nim trenowane są wszystkie modele od Etapu D.
- Nagrania labu z etykietami leżą w `src/capture/docker/captures/engelen/runX_labeled.csv`
  (powstają przy nagraniu, opis niżej).

Cache `data/processed/*.parquet` tworzy się sam przy pierwszym wczytaniu i można go usunąć.

### Główny benchmark (run5b)

Tabela porównawcza z gotowych wyników, bez treningu:

```powershell
python -m src.eval.run5b_comparison
```

Pełne odtworzenie wyników, z których korzysta tabela:

```powershell
python -m src.firewall.ratelimit_rules --lab run5                 # statyczny limit nftables, siatka konfiguracji
python -m src.eval.run5_supervised --lab run5b                    # RF, XGBoost, LightGBM
python -m src.rl.run5_rl --lab run5b                              # RL, preset security_first (tag valfix)
python -m src.rl.run5_rl --lab run5b --preset balanced --tag balanced
python -m src.rl.run5_rl --lab run5b --preset availability_first --tag avail
python -m src.eval.run5b_comparison                               # tabela CSV i LaTeX
```

`run5_rl.py` trenuje domyślnie PPO i A2C na 6 ziarnach po 300 tys. kroków, więc jeden preset
to kilka godzin na CPU. Krótszy test działania: `--algos ppo --seeds 42 --steps 2000 --tag test`.
Te same polecenia z `--lab run5` dają wyniki na nagraniu run5. Uruchomienie nadpisuje istniejące
pliki w `results/`, a wyniki RL mogą się nieznacznie różnić na innym CPU albo innej wersji torch.

### Decyzje agenta w prawdziwym nftables (Etap E)

```powershell
python -m src.firewall.export_decisions          # Windows: decyzje agentów jako operacje na zaporze
wsl --cd "<katalog projektu>" -e unshare -rn python3 src/firewall/nftables_backend.py replay --decisions results/nft_decisions_a2c_balanced_s46.csv
```

`unshare -rn` tworzy prywatną przestrzeń sieciową, więc nie trzeba roota i nic nie dotyka reguł
systemu. Gotowy ruleset statycznej zapory można sprawdzić tak samo:
`unshare -rn sh -c 'nft -f src/firewall/rulesets/ratelimit_ban.nft && nft list ruleset'`.

### Nagranie labu

```bash
bash src/capture/run_lab5.sh                     # run5
RUN=run5b bash src/capture/run_lab5.sh           # run5b (12 klientów legalnych)
```

Skrypt startuje kontenery, przygotowuje DVWA, puszcza ruch legalny i ataki, a na końcu sortuje
pcap, przepuszcza go przez poprawiony CICFlowMeter, nadaje etykiety i sprawdza kody HTTP.
Wynik trafia do `src/capture/docker/captures/engelen/`.

### Pokaz na żywo

Wymaga uruchomionego Dockera i wolnego portu 8080 (nie może działać lab nagraniowy). W Git Bash:

```bash
bash src/live/run_live_demo.sh start        # ofiara, agent zapory i klienci legalni
docker logs -f live-fw-agent                # w drugim terminalu: decyzje agenta i stan zapory
bash src/live/run_live_demo.sh attack       # ataki (szybki attacker1 i wolny slow1)
bash src/live/run_live_demo.sh rules        # prawdziwe reguły nftables na ofierze
bash src/live/run_live_demo.sh fp client1   # administrator: ban klienta był fałszywym alarmem
bash src/live/run_live_demo.sh finetune     # douczenie na zgłoszeniach i podmiana polityki
bash src/live/run_live_demo.sh stop         # podsumowanie i usunięcie kontenerów
```

Polityka agenta: `POLICY=a2c_avail_s43` (domyślna, trwałe bany) albo `POLICY=a2c_balanced_s46`
(blokady na 10 s). Jeśli brakuje pliku polityki, tworzy go
`python -m src.live.export_policy --model a2c_avail_s43`. Strona ofiary: http://localhost:8080
(`admin` / `password`).

### Typowe problemy

| Objaw | Co zrobić |
|---|---|
| `ModuleNotFoundError: src` | uruchamiać z katalogu głównego przez `python -m src....`, a nie `python src/...py` |
| `UnicodeEncodeError` w konsoli Windows | `$env:PYTHONIOENCODING="utf-8"` |
| `nft: Operation not permitted` | uruchomić przez `unshare -rn` albo jako root |
| plik `.nft` daje „unexpected junk” | plik ma końce linii CRLF, trzeba je zamienić na LF |
| `port is already allocated` przy pokazie | działa DVWA z labu nagraniowego: `docker stop dvwa` |
| stare kontenery po przerwanym pokazie | `cd src/capture/docker && docker compose -f docker-compose.live.yml down` |
