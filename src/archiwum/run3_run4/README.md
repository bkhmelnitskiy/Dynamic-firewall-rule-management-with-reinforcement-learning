# archiwum/run3_run4/ – pierwsze eksperymenty RL na labie run3 / run4 (Etap D)

Nagrania run3 (6 klientów i 4 atakujących) i run4 (dodatkowo 8 hostów atakujących tylko wolno)
opisuje `src/capture/README.md`. Eksperymenty ujawniły dwa problemy:

- błąd sesji DVWA w pierwszych nagraniach run3/run4 (opis w `src/capture/README.md`);
  nagrania zostały powtórzone, stare wyniki są w `results/old_bug302/`,
- audyt (`lab_audit.py`): na poprawionych run3/run4 klasy rozdziela jedna cecha (rozmiar
  żądania), więc wyniki ok. 1,000 nic nie mówią o metodach. Stąd lab trudny run5 (opis w `src/eval/README.md`).

| Plik | Co robi | Wynik |
|---|---|---|
| `run_experiments.py` | pierwsze porównanie: trening PPO/A2C na Distrinet, ocena na run3 | `results/rl_results.csv` (tylko w `old_bug302/`) |
| `learning_curve.py` | krzywa uczenia: wyniki na labie co N kroków treningu | `results/rl_learning_curve[_run4].csv` |
| `plot_learning_curve.py` | wykres krzywej uczenia (definiuje też kolory, z których korzysta `plot_presets.py`) | `results/rl_learning_curve[_run4].{pdf,png}` |
| `preset_experiment.py` | kompromis FP/FN: presety nagrody i seria proporcji kar `fnfp_*` | `results/rl_presets*.csv`, modele `experiments/presets/` |
| `plot_presets.py` | wykres wyników w funkcji proporcji kar FN:FP | `results/rl_presets_tradeoff.*` |
| `ensemble.py` | głosowanie kilku agentów (różne ziarna) nad jedną zaporą | `results/rl_ensemble.csv` |
| `slow_diagnosis.py` | dlaczego agenci wykrywają albo nie wykrywają wolnych ataków i które grupy cech o tym decydują | `results/slow_diagnosis_{lab}.csv` |
| `context_loho_eval.py` | leave-one-host-out: czy cechy kontekstu opisują zachowanie, a nie tożsamość IP | `results/context_loho[_run4].csv` |
| `finetune_lab.py` | dotrenowanie agentów z Distrinet na labie A, test na labie B | `results/rl_finetune_*.csv`, modele `experiments/finetune/` |
| `lab_to_lab_baselines.py` | ML i statyczny limit w tym samym protokole lab A -> lab B | `results/lab_to_lab_baselines_*.csv` |
| `robust_train.py` | trening na mieszance Distrinet i labu A z wyborem po walidacji (pierwowzór `src/rl/run5_rl.py`) | `results/rl_robust_*.csv`, modele `experiments/robust/` |
| `lab_audit.py` | audyt wiarygodności wyników lab A -> lab B (sekcje A–E) | `results/lab_audit_*.csv` |
| `show_results.py` | wypisanie tabel z powyższych plików, bez treningu | wypisuje na konsolę |

Logi z uruchomień tych skryptów (przekierowane wyjście konsoli) są w `experiments/*.log`.
