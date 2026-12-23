# archiwum/etap_b_cic/ – Etap B: CIC-IDS2017

| Plik | Co robi | Wynik |
|---|---|---|
| `static_rules.py` | pierwsza statyczna zapora: dwie reguły progowe na cechach przepływu (R1 duże odpowiedzi, R2 flaga RST), bez uczenia; łapie floody, nie wykrywa skanowania portów, wolnych ataków ani ataków webowych | wypisuje na konsolę |
| `analyze_baselines.py` | wykrywalność każdego typu ataku przez RF i XGBoost z Etapu B; słabo wypadły klasy rzadkie (webowe, Bot, Infiltration) | `results/perclass_results.csv`, `results/perclass_run.log` |

Dlaczego archiwum: statyczną zaporę z własnymi progami zastąpiły gotowe
wzorce nftables (`src/firewall/ratelimit_rules.py`), a analiza klas była potrzebna tylko do decyzji
o budowie własnego labu z atakami webowymi.
