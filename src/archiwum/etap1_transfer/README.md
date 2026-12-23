# archiwum/etap1_transfer/ – Etap 1 tematu: przenoszenie z CIC-IDS2017 na własny lab

Pytanie tego etapu: czy model nauczony na publicznym CIC-IDS2017 wykrywa ataki w innym
środowisku (własny lab, nagrania run1 i run2)? Nie wykrywa, a te skrypty pokazują dlaczego.

| Plik | Co robi | Wynik |
|---|---|---|
| `transfer_algorithms.py` | trening na CIC-IDS2017 (oryginał albo Distrinet), test na CIC i na labie; wiele rodzin algorytmów (liniowe, kNN, MLP, boosting, Isolation Forest) | `results/transfer_*.csv` i `.log` (w nazwie wariant: zestaw cech, `dn_` = Distrinet, `lab50` = połowa labu w treningu) |
| `generalization_ablation.py` | które grupy cech odpowiadają za 0% recall po przejściu CIC -> lab | `results/generalization_ablation.csv` |
| `feature_shift_analysis.py` | ważność cech w modelach i przesunięcie ich rozkładów między CIC a labem | `results/feature_importance.csv`, `results/feature_shift.csv` |
| `feature_transfer_selection.py` | wybór cech, które się przenoszą (test KS, walidacja domeny) | `results/feature_comparison.csv`, `results/feature_selection_curve.csv`, `results/selected_features.txt` |
| `lab_separability.py` | czy przepływy labu w ogóle da się rozróżnić, stary i poprawiony CICFlowMeter | `results/lab_separability.csv`, `results/lab_ks_benign_vs_attack.csv` |
| `context_eval.py` | pierwsza ocena cech kontekstu (run2 i Distrinet) | `results/context_eval.csv` |
| `report_figures.py` | wykresy ważności cech i transferu z tego etapu | `results/waznosc_cech.pdf`, `shap_lab_vs_cic.pdf`, `kontekst_transfer.pdf` |

## Wnioski z tego etapu

1. Żadna rodzina algorytmów nie przeniosła się z CIC-IDS2017 na lab (recall ok. 0).
2. Przyczyny: cechy będące odciskiem hosta (np. `Init_Win_bytes`) i to, że większość ataków
   webowych w CIC to przepływy prawie puste.
3. Stary CICFlowMeter kończył przepływ na pierwszym FIN, co dawało w labie sztuczną rozdzielność.
   Stąd przejście na Distrinet i poprawiony CICFlowMeter.
4. Pojedynczy przepływ HTTP nie zdradza ataku, stąd cechy kontekstu (`src/data/context_features.py`).
