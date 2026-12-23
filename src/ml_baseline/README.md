# src/ml_baseline/ – klasyczny ML na CIC-IDS2017 (Etap B)

Pierwszy punkt odniesienia dla RL: Random Forest i XGBoost uczone i testowane na oryginalnym
CIC-IDS2017 (losowy podział train/val/test z `src/data/preprocess.py`).

| Plik | Co robi | Wynik |
|---|---|---|
| `random_forest.py` | budowa i trening Random Forest (można uruchomić samodzielnie) | wypisuje na konsolę |
| `xgboost_model.py` | budowa i trening XGBoost z wagą klasy pozytywnej | wypisuje na konsolę |
| `run_baselines.py` | trenuje oba modele i zapisuje metryki oraz czas decyzji | `results/baseline_results.json` |
| `check_overfit.py` | porównanie wyniku na treningu, walidacji i teście, 5-krotna walidacja krzyżowa | wypisuje na konsolę |
| `check_leakage_impact.py` | ile wyniku dają duplikaty wierszy między treningiem a testem (ok. 12% testu) | wypisuje na konsolę |

Metryki liczy `src/eval/metrics.py`.

Wniosek z tego etapu: binarny CIC-IDS2017 jest łatwy (F1 ok. 0,996–0,997, bez przeuczenia),
ale ten sam model na ruchu z własnego labu nie wykrywa ataków. Dlatego powstał lab
(Etap 1 tematu, `src/capture/`). Klasyczny ML w głównym porównaniu na labie trudnym jest
w `src/eval/run5_supervised.py`, a wykrywalność poszczególnych typów ataków z tego etapu
liczy `src/archiwum/etap_b_cic/analyze_baselines.py`.
