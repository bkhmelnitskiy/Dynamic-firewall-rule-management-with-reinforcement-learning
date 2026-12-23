"""Jak bardzo duplikaty między treningiem a testem zawyżają wynik Etapu B?

check_overfit.py pokazał, że ok. 12% wierszy testu to dokładne kopie wektorów cech
z treningu. To skutek usunięcia kolumny Destination Port: wiersze, które różniły się
tylko portem, stają się identyczne. Model trafia je "za darmo", co zawyża metryki.

Skrypt liczy F1, TPR i FPR osobno na:
  (a) pełnym teście,
  (b) samych duplikatach,
  (c) teście bez duplikatów ("czysty" test) - to pokazuje rzeczywistą generalizację
      na przepływy, których model naprawdę nie widział.

Uruchomienie: python -m src.ml_baseline.check_leakage_impact
"""
from __future__ import annotations

import pandas as pd
from sklearn.metrics import f1_score, confusion_matrix

from src.data.preprocess import load_processed, split
from src.ml_baseline.random_forest import build_model as build_rf
from src.ml_baseline.xgboost_model import build_model as build_xgb


def _metrics(y, pred) -> dict:
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "F1": f1_score(y, pred, zero_division=0),
        "TPR": tp / (tp + fn) if (tp + fn) else 0.0,
        "FPR": fp / (fp + tn) if (fp + tn) else 0.0,
    }


def main():
    print(">>> Wczytuje i dziele...")
    df = load_processed()
    (X_train, y_train), _, (X_test, y_test) = split(df)

    train_hashes = set(pd.util.hash_pandas_object(X_train, index=False))
    test_hashes = pd.util.hash_pandas_object(X_test, index=False)
    is_dup = test_hashes.isin(train_hashes).to_numpy()
    clean_mask = ~is_dup
    print(f"Test: {len(X_test)} wierszy, duplikaty={is_dup.sum()} "
          f"({is_dup.mean()*100:.2f}%), czysty test={clean_mask.sum()}")

    for name, builder in (("RandomForest", build_rf),
                          ("XGBoost", lambda: build_xgb(
                              scale_pos_weight=(y_train == 0).sum()
                              / max((y_train == 1).sum(), 1)))):
        print(f"\n>>> Trenuje {name}...")
        model = builder().fit(X_train, y_train)
        pred = model.predict(X_test)
        full = _metrics(y_test.to_numpy(), pred)
        clean = _metrics(y_test.to_numpy()[clean_mask], pred[clean_mask])
        dup = _metrics(y_test.to_numpy()[is_dup], pred[is_dup])
        print(f"--- {name} ---")
        print(f"  pelny test   : F1={full['F1']:.5f} TPR={full['TPR']:.5f} FPR={full['FPR']:.5f}")
        print(f"  duplikaty    : F1={dup['F1']:.5f} TPR={dup['TPR']:.5f} FPR={dup['FPR']:.5f}")
        print(f"  CZYSTY test  : F1={clean['F1']:.5f} TPR={clean['TPR']:.5f} FPR={clean['FPR']:.5f}")
        print(f"  spadek F1 (pelny - czysty): {full['F1'] - clean['F1']:.5f}")


if __name__ == "__main__":
    main()
