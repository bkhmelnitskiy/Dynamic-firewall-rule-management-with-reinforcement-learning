# src/rl/ – uczenie ze wzmocnieniem (Etapy C i D)

Agent RL ogląda kolejne przepływy sieciowe w kolejności czasowej i decyduje o regułach zapory.
Uczy się w symulacji: przepływy z nagrań są odtwarzane w środowisku Gymnasium, a reguły działają
w czasie, czyli zablokowane źródło jest blokowane także przy następnych przepływach.

| Plik | Co robi |
|---|---|
| `firewall_env.py` | Środowisko `FirewallEnv`. Akcje: `ALLOW`, `BLOCK` (tylko ten przepływ), `ADD_RULE` (trwała reguła na źródło), `REMOVE_RULE` (zdjęcie reguły), `NO_OP`. Obserwacja to cechy kontekstu źródła i 3 wartości stanu zapory (liczba reguł, czy źródło ma regułę, udział blokad w ostatnich 50 decyzjach). Adres IP służy tylko do stosowania reguł. |
| `reward.py` | Funkcja nagrody i presety wag: `security_first`, `balanced`, `availability_first` (różny koszt fałszywego alarmu i przepuszczonego ataku) oraz seria `fnfp_*` do eksperymentu z proporcją kar. |
| `make_dataset.py` | Zamiana tabel z `src/data` na macierze `(X, y, groups)` dla środowiska, wybór zestawu cech (`flow`, `ctx`, `ctx_log` i warianty do ablacji), podział Distrinet na trening, walidację i test. |
| `train.py` | Wspólne elementy: słownik algorytmów `ALGOS` (PPO, A2C ze Stable-Baselines3), `make_train_env`, `evaluate` (przebieg deterministycznej polityki i metryki). Uruchomiony bezpośrednio trenuje jeden model na Distrinet (`--algo ppo` albo `--algo a2c`). |
| `mixed_training.py` | `mixed_env`, czyli trening na kilku strumieniach danych naraz (np. Distrinet i hosty labu), oraz `ValCheckpoint`, który wybiera punkt kontrolny po wyniku walidacji. |
| `run5_rl.py` | Główny trening w pracy: PPO i A2C na labie trudnym run5/run5b z podziałem rozłącznym po hostach (`HOST_SPLITS`). Modele w `experiments/run5*/`, wyniki w `results/rl_run5*_hostsplit_*.csv`. |
| `admin_finetune.py` | Douczanie agenta na zgłoszeniach administratora (fałszywe bany legalnych klientów z pokazu na żywo). Opis pętli: `src/live/README.md`. |

## Protokół

1. Trening na mieszance: próbka Distrinet i hosty treningowe labu (`mixed_env`).
2. Co ustaloną liczbę kroków ocena na hostach walidacyjnych i zapis najlepszego punktu
   (`ValCheckpoint`). Budżet kroków jest ustalony z góry.
3. Kilka ziaren i trzy presety nagrody; model końcowy jest wybierany tylko po walidacji.
4. Hosty testowe są używane raz, na końcu. Żaden host nie występuje w dwóch częściach podziału.

## Uwagi o implementacji

- `ctx_log` (log1p cech): bez tego sieć się nasycała i agent nie uczył się nawet na labie.
- `mixed_training.py` powstał przy eksperymentach run3/run4 (`src/archiwum/run3_run4/robust_train.py`)
  i został wydzielony, bo korzysta z niego też `run5_rl.py`.
- Starsze skrypty RL (presety nagrody, krzywe uczenia, dotrenowanie lab A -> lab B, zespół agentów)
  są w `src/archiwum/run3_run4/`.
