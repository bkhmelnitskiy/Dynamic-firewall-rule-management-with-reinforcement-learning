"""Czy modele RF i XGBoost z Etapu B są przeuczone?

Przeuczony model jest bardzo dobry na treningu, a wyraźnie gorszy na walidacji
i teście (duża luka generalizacji). Jeśli train ≈ val ≈ test, wysoki wynik jest
prawdziwy dla tego podziału danych.

Skrypt liczy:
  - metryki na train / val / test i lukę generalizacji (F1 train - F1 test),
  - liczbę dokładnych duplikatów wektora cech między treningiem a testem (kontrola
    wycieku; wynik ok. 12% opisuje check_leakage_impact.py),
  - 5-krotną walidację krzyżową na podpróbce (stabilność i wariancja wyniku).

Uruchomienie: python -m src.ml_baseline.check_overfit
"""
from __future__ import annotations

import pandas as pd
from sklearn.model_selection import StratifiedKFold, cross_val_score

from src import config
from src.data.preprocess import load_processed, split
from src.ml_baseline.random_forest import build_model as build_rf
from src.ml_baseline.xgboost_model import build_model as build_xgb


def _row(model, X, y, split_name: str) -> dict:
    from sklearn.metrics import f1_score, confusion_matrix
    pred = model.predict(X)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "split": split_name,
        "F1": f1_score(y, pred, zero_division=0),
        "TPR": tp / (tp + fn) if (tp + fn) else 0.0,
        "FPR": fp / (fp + tn) if (fp + tn) else 0.0,
    }


def _duplicate_overlap(X_train: pd.DataFrame, X_test: pd.DataFrame) -> int:
    train_hashes = pd.util.hash_pandas_object(X_train, index=False)
    test_hashes = pd.util.hash_pandas_object(X_test, index=False)
    return int(test_hashes.isin(set(train_hashes)).sum())


def main():
    print(">>> Wczytuje dane i dziele (ten sam seed co baseline)...")
    df = load_processed()
    (X_train, y_train), (X_val, y_val), (X_test, y_test) = split(df)
    print(f"Train={X_train.shape}, Val={X_val.shape}, Test={X_test.shape}")

    n_duplicates = _duplicate_overlap(X_train, X_test)
    print(f"Dokladne duplikaty cech test wystepujace tez w train: {n_duplicates} "
          f"({n_duplicates / len(X_test) * 100:.2f}% testu)")

    for name, builder in (("RandomForest", build_rf),
                          ("XGBoost", lambda: build_xgb(
                              scale_pos_weight=(y_train == 0).sum()
                              / max((y_train == 1).sum(), 1)))):
        print(f"\n>>> Trenuje {name}...")
        model = builder().fit(X_train, y_train)
        rows = [
            _row(model, X_train, y_train, "train"),
            _row(model, X_val, y_val, "val"),
            _row(model, X_test, y_test, "test"),
        ]
        table = pd.DataFrame(rows)
        gap = rows[0]["F1"] - rows[2]["F1"]
        pd.set_option("display.float_format", lambda v: f"{v:.5f}")
        print(f"--- {name} ---")
        print(table.to_string(index=False))
        print(f"Luka generalizacji (train F1 - test F1): {gap:.5f}")

    print("\n>>> 5-fold CV (F1) na podprobce 150k (stabilnosc wyniku)...")
    n = min(len(X_train), 150_000)
    idx = (pd.Series(range(len(X_train)))
           .sample(n=n, random_state=config.RANDOM_SEED).to_numpy())
    X_sample, y_sample = X_train.iloc[idx], y_train.iloc[idx]
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=config.RANDOM_SEED)
    scores = cross_val_score(build_rf(), X_sample, y_sample, cv=folds, scoring="f1", n_jobs=-1)
    print(f"RF CV F1: {scores.mean():.5f} +/- {scores.std():.5f}  (foldy: "
          f"{', '.join(f'{s:.4f}' for s in scores)})")


if __name__ == "__main__":
    main()
