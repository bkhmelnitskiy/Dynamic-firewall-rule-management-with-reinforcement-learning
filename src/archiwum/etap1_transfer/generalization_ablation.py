"""Etap 1 - archiwum: które grupy cech odpowiadają za 0% recall przy przejściu CIC-IDS2017 -> lab.

Hipoteza (z feature_shift_analysis.py): XGBoost opiera decyzje o atakach webowych na
Init_Win_bytes_backward/forward (początkowe okno TCP = odcisk stosu TCP hosta),
a nie na zachowaniu ruchu. Usuwamy kolejne grupy cech, trenujemy XGBoost na CIC
i mierzymy recall na atakach z labu oraz F1 na teście CIC.

Uruchomienie: python -m src.archiwum.etap1_transfer.generalization_ablation
Wynik: results/generalization_ablation.csv
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, recall_score

from src.data.preprocess import drop_identifiers, load_own_processed, load_processed, split
from src.ml_baseline import xgboost_model

pd.set_option("display.width", 220, "display.max_columns", 40)

WIN = ["Init_Win_bytes_backward", "Init_Win_bytes_forward"]
EMPTY = ["Bwd Packet Length Std", "Average Packet Size", "Max Packet Length",
         "Packet Length Variance", "Bwd Packet Length Mean", "Packet Length Std",
         "Total Length of Bwd Packets", "Avg Bwd Segment Size", "Bwd Packet Length Max",
         "Packet Length Mean", "Subflow Bwd Bytes"]
TIME = ["Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
        "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
        "Flow Bytes/s", "Flow Packets/s", "Fwd Packets/s", "Bwd Packets/s",
        "Active Mean", "Active Std", "Active Max", "Active Min",
        "Idle Mean", "Idle Std", "Idle Max", "Idle Min"]


def main():
    cic = load_processed()
    own = load_own_processed()

    print("=== Init_Win_bytes_backward / forward: najczestsze wartosci ===")
    web80 = cic[(cic["Destination Port"] == 80)]
    for name, subset in [("CIC BENIGN :80", web80[web80.y == 0]),
                         ("CIC web-atak", cic[cic.Label.str.startswith("Web")]),
                         ("CIC DoS/DDoS :80", web80[web80.Label.str.contains("DoS")]),
                         ("LAB BENIGN", own[own.y == 0]), ("LAB atak", own[own.y == 1])]:
        top_bwd = subset["Init_Win_bytes_backward"].value_counts(normalize=True).head(3)
        top_fwd = subset["Init_Win_bytes_forward"].value_counts(normalize=True).head(3)
        print(f"  {name:18s} bwd: " + ", ".join(f"{int(k)} ({v:.0%})" for k, v in top_bwd.items())
              + " | fwd: " + ", ".join(f"{int(k)} ({v:.0%})" for k, v in top_fwd.items()))
    share = (web80[web80.y == 0]["Init_Win_bytes_backward"] == 28960).mean()
    print(f"  CIC BENIGN :80 z Init_Win_bytes_backward=28960: {share:.1%}")

    (X_train, y_train), _, (X_test, y_test) = split(cic)
    cols = list(X_train.columns)
    X_own = drop_identifiers(own)[cols]
    y_own = own["y"].to_numpy()
    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

    variants = {
        "wszystkie cechy (77)": [],
        "bez Init_Win (2)": WIN,
        "bez cech 'pustych' (11)": EMPTY,
        "bez Init_Win + 'pustych'": WIN + EMPTY,
        "bez Init_Win + czasowych": WIN + TIME,
    }
    rows = []
    for name, drop in variants.items():
        keep = [c for c in cols if c not in drop]
        model = xgboost_model.build_model(scale_pos_weight=pos_weight).fit(X_train[keep], y_train)
        pred_own = model.predict(X_own[keep])
        per_type = {label: recall_score(np.ones((own.Label == label).sum()), pred_own[(own.Label == label).to_numpy()],
                                        zero_division=0)
                    for label in sorted(own.Label.unique()) if label != "BENIGN"}
        rows.append({"wariant": name, "n_cech": len(keep),
                     "F1_test_CIC": f1_score(y_test, model.predict(X_test[keep])),
                     "recall_lab": recall_score(y_own, pred_own),
                     "FPR_lab": float(pred_own[y_own == 0].mean()), **{f"recall_{k}": v for k, v in per_type.items()}})
        print(f"  {name}: recall_lab={rows[-1]['recall_lab']:.3f}")
    res = pd.DataFrame(rows).set_index("wariant")
    print("\n=== Ablacja (XGBoost trenowany tylko na CIC-IDS2017) ===")
    print(res.round(3))
    from src import config
    res.to_csv(config.RESULTS_DIR / "generalization_ablation.csv")


if __name__ == "__main__":
    main()
