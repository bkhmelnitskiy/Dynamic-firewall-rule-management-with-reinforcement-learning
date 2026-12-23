# src/live/ – pokaz na żywo i pętla administratora (Etap E)

Agent RL działa w kontenerze `fw-agent`, który dzieli sieć z kontenerem ofiary (DVWA).
Agent podsłuchuje ruch tcpdumpem i składa z niego przepływy. Liczy te same cechy kontekstu
co w treningu i na bieżąco dodaje albo usuwa adresy w zbiorach nftables ofiary. Ruch generują prawdziwe
kontenery klientów legalnych i atakujących. Polecenia do uruchomienia są w `README.md`
w katalogu głównym.

| Plik | Co robi |
|---|---|
| `run_live_demo.sh` | sterowanie pokazem z hosta (Git Bash): `start`, `attack`, `rules`, `fp <host>`, `finetune`, `stop` (`stop` wypisuje też podsumowanie); opis poleceń jest w nagłówku skryptu |
| `fw-agent.Dockerfile` | obraz kontenera agenta (Ubuntu 24.04, Python, numpy, nftables, tcpdump, bez PyTorch) |
| `export_policy.py` | eksport sieci polityki z modelu Stable-Baselines3 do numpy (`experiments/live/policy_<model>.npz`) i sprawdzenie, że daje te same decyzje co oryginał |
| `live_agent.py` | sam agent: `FlowTracker` (połączenia z pakietów), `ContextTracker` (cechy kontekstu), `Policy` (sieć w numpy), `LiveAgent` (decyzje, operacje nftables, log decyzji, obsługa zgłoszeń i podmiany polityki) |
| `summarize.py` | podsumowanie przebiegu z logu decyzji (`captures/live_decisions.csv`): ile połączeń każdego hosta zatrzymała zapora, kiedy pierwszy raz go zablokowała, czas decyzji |

Konfiguracja kontenerów: `src/capture/docker/docker-compose.live.yml`.

## Pętla administratora

Problem wyszedł w pokazie: legalny klient po jednym nietypowym żądaniu dostawał bana, a po banie
wysyła już tylko odrzucane pakiety SYN, więc agent nie ma podstaw, żeby ban zdjąć. W symulacji
tego efektu nie było, bo tam zbanowany host dalej „wysyła” zwykłe przepływy.

Rozwiązanie:

1. Administrator zgłasza fałszywy alarm: `bash src/live/run_live_demo.sh fp <host>`.
2. Agent od razu zdejmuje ban, przez okres ochronny nie banuje tego adresu ponownie i zapisuje
   obserwacje tego źródła sprzed bana do `captures/admin_feedback/*.npz`.
3. Douczanie odbywa się wsadowo, poza działającym agentem: `bash src/live/run_live_demo.sh finetune`
   (czyli `python -m src.rl.admin_finetune`). Zawsze startuje od modelu bazowego i bierze wszystkie
   dotychczasowe zgłoszenia. Dane to mieszanka Distrinet i hostów treningowych run5, żeby agent nie
   zapomniał ataków. Do tego dochodzą zgłoszenia z wyższą karą za blokadę i ich warianty czasowe.
4. Bramka: jeśli wynik na walidacji spadnie bardziej niż o dopuszczalny próg, nowa polityka
   nie jest wdrażana.
5. Nowa polityka trafia do `captures/policy_update.npz`, a agent przeładowuje ją bez restartu.

Agent na żywo nie uczy się w trakcie działania, ma stałe wagi aż do podmiany polityki.
Wyniki: `results/admin_finetune.csv` (każde douczenie: przed i po na walidacji, teście
i zgłoszeniach) oraz logi testu na żywo `results/live_admin_test_*.csv`.
