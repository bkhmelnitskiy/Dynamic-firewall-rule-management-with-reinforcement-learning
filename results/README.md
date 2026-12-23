# results/ – wyniki wszystkich etapów

Każdy plik powstał ze skryptu w `src/` (polecenia uruchomienia są w docstringach skryptów).
Pliki `*.log` to przekierowane wyjście konsoli z tego samego uruchomienia.
Główny wynik pracy to `porownanie_run5b.csv` / `.tex`. Sekcje idą od głównego benchmarku do archiwum.

## Lab trudny run5 / run5b (Etap D i F)

| Plik | Skrypt | Co zawiera |
|---|---|---|
| `porownanie_run5b.csv`, `porownanie_run5b.tex`, `porownanie_run5b_rl_ziarna.csv` | `src/eval/run5b_comparison.py` | tabela porównawcza nftables / ML / RL na hostach testowych run5b (CSV, LaTeX) i rozrzut RL po ziarnach |
| `rl_run5_hostsplit_ctx_log_{valfix,balanced,avail}.csv` (+ `_val.csv`) | `src/rl/run5_rl.py --lab run5 --tag ...` | RL na run5: każdy wiersz = algorytm × ziarno; `_val.csv` = przebieg walidacji w trakcie treningu |
| `rl_run5b_hostsplit_ctx_log_{valfix,balanced,avail}.csv` (+ `_val.csv`) | `src/rl/run5_rl.py --lab run5b --tag ...` | to samo na run5b |
| `run5_supervised.csv`, `run5b_supervised.csv` (+ `.log`) | `src/eval/run5_supervised.py` | RF / XGBoost / LightGBM, kilka protokołów treningu (kolumna `protocol`) |
| `ratelimit_grid_run5.csv`, `ratelimit_results_run5.csv`, `ratelimit_run5.log` | `src/firewall/ratelimit_rules.py --lab run5` | statyczny limit nftables: cała siatka konfiguracji i wybrane warianty |
| `run5_eval_single_feature.csv`, `run5_eval_transfer.csv`, `run5_eval_internal.csv` | `src/eval/run5_eval.py` | czy run5 usunął skróty z run3/run4 |
| `run5_lab.log` | `src/capture/run_lab5.sh` | log nagrania run5 |

Pliki pomocnicze z tego etapu: `rl_run5_hostsplit_ctx_log.csv` (+ `_val.csv`) to pierwszy przebieg
RL na run5, przed poprawką wyboru punktu po walidacji (`valfix`); `rl_run5_hostsplit_ctx_log_smoke.csv`
to krótki test działania skryptu (1500 kroków); `run5_supervised_domain_balanced.csv` to wynik
wcześniejszej wersji `run5_supervised.py` z wyrównaniem wag domen (dziś protokół `hostsplit_dombal`
w `run5_supervised.csv`); `rl_run5_*.log` to logi treningów.

## Etap E: decyzje agenta w prawdziwym nftables

| Plik | Skrypt | Co zawiera |
|---|---|---|
| `nft_decisions_<model>.csv` | `src/firewall/export_decisions.py` | decyzje agenta jako lista operacji na zaporze |
| `nft_replay_<model>.json` | `src/firewall/nftables_backend.py replay` (WSL2) | opóźnienie operacji, zgodność setów, test połączeń TCP |
| `nft_enforcement_<model>.csv` | jw. | ile wykrytych ataków zapora faktycznie zatrzymuje przy różnych czasach blokady |

## Pokaz na żywo i pętla administratora

| Plik | Skąd | Co zawiera |
|---|---|---|
| `live_demo_test_28_10.csv` | log agenta z pierwszego pokazu (`captures/live_decisions.csv`) | każda decyzja: host, rola, cechy, akcja, operacja nftables, opóźnienie |
| `live_admin_test_07_11_czesc1.csv`, `..._czesc2.csv` | log agenta z testu pętli administratora | jw., przed i po douczeniu na zgłoszeniach |
| `admin_finetune.csv` | `src/rl/admin_finetune.py` | każde douczenie: parametry, wynik przed/po na walidacji, teście i zgłoszeniach, czy bramka przepuściła |

## Archiwum: lab run3 / run4 (`src/archiwum/run3_run4/`)

| Plik | Skrypt |
|---|---|
| `ratelimit_grid.csv`, `ratelimit_results.csv`, `ratelimit_run.log` (run3), `*_run4.*` | `src/firewall/ratelimit_rules.py --lab run3/run4` |
| `rl_learning_curve[_run4].csv`, `.pdf`, `.png` | `learning_curve.py`, `plot_learning_curve.py` |
| `rl_presets.csv`, `rl_presets_ratio.csv`, `rl_presets_tradeoff.{csv,pdf,png}` | `preset_experiment.py`, `plot_presets.py` |
| `rl_presets_tempo.csv` | `preset_experiment.py` z opcją `--feature ctx_tempo` (wariant stanu z cechami tempa; log: `experiments/rl_presets_tempo.log`) |
| `rl_ensemble.csv` | `ensemble.py` |
| `slow_diagnosis_run3.csv`, `slow_diagnosis_run4.csv` | `slow_diagnosis.py` |
| `context_loho.csv`, `context_loho_run4.csv` (+ `.log`) | `context_loho_eval.py` |
| `rl_finetune_{A}_{B}.csv`, `..._curve.csv` | `finetune_lab.py` |
| `lab_to_lab_baselines_{A}_{B}.csv` | `lab_to_lab_baselines.py` |
| `rl_robust_{A}_{B}_{cechy}_{init}[_600k].csv` (+ `_val.csv`) | `robust_train.py` |
| `lab_audit_{single_feature,leakage,stress,distrinet}.csv`, `lab_audit_E.log` | `lab_audit.py` |

Zestawienia zrobione ręcznie z powyższych plików:
`rl_lab_calibration_summary.csv` (dotrenowanie i trening mieszany, średnia i zakres z ziaren),
`rl_robust_ctx_log_600k.csv` (przebiegi `robust_train.py` z budżetem 600 tys. kroków w jednej tabeli).

## Archiwum: Etap 1 tematu (`src/archiwum/etap1_transfer/`)

| Plik | Skrypt |
|---|---|
| `transfer_*.csv` + `.log` | `transfer_algorithms.py` (nazwa = wariant: zestaw cech, `dn_` = trening na Distrinet, `lab50` = połowa labu w treningu) |
| `generalization_ablation.csv` + `.log` | `generalization_ablation.py` |
| `feature_importance.csv`, `feature_shift.csv`, `feature_shift_run.log` | `feature_shift_analysis.py` |
| `feature_comparison.csv`, `feature_selection_curve.csv`, `selected_features.txt`, `feature_selection_run.log`, `lab_test_mask.npy` | `feature_transfer_selection.py` (maska = połowa labu odłożona do testu, używana też przez `transfer_algorithms.py`) |
| `lab_separability.csv` + `.log`, `lab_ks_benign_vs_attack.csv` | `lab_separability.py` |
| `context_eval.csv` + `.log` | `context_eval.py` |

## Archiwum: Etap B (CIC-IDS2017)

| Plik | Skrypt |
|---|---|
| `baseline_results.json`, `baseline_run.log` | `src/ml_baseline/run_baselines.py` |
| `perclass_results.csv`, `perclass_run.log` | `src/archiwum/etap_b_cic/analyze_baselines.py` |

## `old_bug302/`

Wyniki z pierwszych nagrań run3/run4, w których każde żądanie ataku dostawało przekierowanie 302
na stronę logowania (błąd sesji DVWA, opis w `src/capture/README.md`). Zachowane, bo pokazują,
jak bardzo błąd zawyżał wyniki (np. `rl_results.csv` z pierwszego porównania RL). Nie są
wynikami pracy.
