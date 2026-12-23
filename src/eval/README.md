# src/eval/ – ocena i porównanie metod (główny benchmark: lab trudny run5 / run5b)

Skrypty liczące wyniki porównania metod. Wykresy do pracy powstały osobno, w LaTeX-u.

| Plik | Co robi | Wynik |
|---|---|---|
| `metrics.py` | metryki klasyfikacji binarnej (recall, FPR, F1) używane w Etapie B | brak, to moduł pomocniczy |
| `run5_eval.py` | czy nagranie run5 usunęło skróty z run3/run4: rozkłady cech, rozdzielność pojedynczymi cechami, przeniesienie modeli z run3/run4 | `results/run5_eval_single_feature.csv`, `_transfer.csv`, `_internal.csv` |
| `run5_supervised.py` | klasyczny ML (RF, XGBoost, LightGBM) na run5/run5b w tym samym podziale po hostach co RL | `results/run5_supervised.csv`, `results/run5b_supervised.csv` |
| `run5b_comparison.py` | tabela porównawcza wszystkich metod (nftables, ML, RL) na hostach testowych run5b (Etap F) | `results/porownanie_run5b.csv`, `.tex`, `porownanie_run5b_rl_ziarna.csv` |

`run5b_comparison.py` niczego nie trenuje, czyta gotowe wyniki z `results/`.

Dlaczego run5 i run5b, a nie run3/run4: w run3/run4 klasy rozdziela jedna cecha
(`src/archiwum/run3_run4/README.md`). run5 to nagranie z maskowaniem ataków i trudnymi klientami legalnymi, a run5b
ma dodatkowo pięciu legalnych klientów w teście i podział ustalony przed nagraniem.
