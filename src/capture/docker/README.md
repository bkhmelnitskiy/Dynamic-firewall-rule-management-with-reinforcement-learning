# capture/docker/ – kontenery labu

Lab działa w Dockerze (Docker Desktop na Windows albo Docker Engine w WSL2). Kontenery łączą się
przez sieć `labnet`, a sensor nagrywa ruch `tcpdump` w przestrzeni sieciowej ofiary.

## Pliki

| Plik | Co to jest |
|---|---|
| `docker-compose.yml` | podstawowy lab (run1, run2): `dvwa`, `sensor`, `attacker`, `client` |
| `docker-compose.run3.yml`, `.run4.yml`, `.run5.yml`, `.run5b.yml` | laby z wieloma hostami, osobny plik dla każdego nagrania |
| `docker-compose.live.yml` | pokaz na żywo: ofiara i kontener agenta `fw-agent` sterujący nftables (`src/live/`) |
| `attacker.Dockerfile` | obraz `lab-attacker` dla atakujących i klientów legalnych (Kali, curl, sqlmap, nmap, hydra, słowniki) |
| `cicflowmeter-engelen.Dockerfile` | używany: poprawiony CICFlowMeter (Engelen i in.), commit przypięty do wersji, którą przetworzono Distrinet |
| `cicflowmeter.Dockerfile` | oryginalny CICFlowMeter z pierwszych nagrań (archiwalny) |
| `captures/` | nagrania i wszystko, co z nich powstaje (zob. [`captures/README.md`](captures/README.md)) |

Obraz agenta do pokazu na żywo (`fw-agent.Dockerfile`) leży w `src/live/`.

## Jak powstaje nagranie

Zwykle wszystko robi jeden skrypt na hoście, np. `bash src/capture/run_lab5.sh`
(opis w `src/capture/README.md`). Ręcznie kroki wyglądają tak (podstawowy lab):

```bash
cd src/capture/docker
docker compose up -d --build                                  # kontenery
docker compose exec attacker bash /attacker/init_dvwa.sh dvwa # przygotowanie DVWA, ciasteczko sesji
# ruch legalny (/benign/*.sh w kontenerze klienta) i ataki (/attacker/run_capture_v2.sh)
docker compose stop sensor                                    # domknięcie pliku pcap

# z katalogu głównego projektu:
python -m src.capture.sort_pcap src/capture/docker/captures/runX.pcap src/capture/docker/captures/runX_sorted.pcap
docker build -f src/capture/docker/cicflowmeter-engelen.Dockerfile -t cicflowmeter-engelen src/capture/docker
docker run --rm -v "<ścieżka bezwzględna>/captures:/data" cicflowmeter-engelen /data/runX_sorted.pcap /data/engelen
python -m src.capture.label_flows <runX_sorted.pcap_Flow.csv> <attack_log_runX.jsonl> <runX_labeled.csv>
python -m src.capture.check_http_status <runX.pcap> <runX_hosts.json>
docker compose down
```

Podgląd DVWA w przeglądarce: http://localhost:8080 (`admin` / `password`).

## Uwagi

- Obraz `vulnerables/web-dvwa` serwuje aplikację w katalogu głównym (`/login.php`), a nie w `/DVWA/`.
- Sensor nagrywa interfejs `eth0` ofiary, a nie `any`. Format `any` to LINUX_SLL2, którego
  CICFlowMeter nie czyta (zob. `src/capture/sll2_to_ether.py`).
- Docker na Windows czyta ścieżkę `/c/...` z Git Basha jako `C:\c\...`, dlatego sterowniki robią
  `cd` do tego katalogu i używają ścieżek względnych.
