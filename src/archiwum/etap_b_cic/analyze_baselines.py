"""Etap B - archiwum: wykrywalność każdego typu ataku przez modele bazowe na CIC-IDS2017.

Klasyfikacja jest binarna, ale tu patrzymy, jak dobrze modele wykrywają poszczególne
rodzaje ataków (oryginalna kolumna Label). Rzadkie klasy (SQLi, Heartbleed,
Infiltration) mogą być pomijane mimo świetnego wyniku zbiorczego - to był argument
za nagraniem własnych danych w labie.

Porównuje: Random Forest, XGBoost, StaticFirewall (static_rules.py).

Uruchomienie: python -m src.archiwum.etap_b_cic.analyze_baselines
Wynik: results/perclass_results.csv
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from src import config
from src.data.preprocess import load_processed, drop_identifiers
from src.ml_baseline.random_forest import build_model as build_rf
from src.ml_baseline.xgboost_model import build_model as build_xgb
from src.archiwum.etap_b_cic.static_rules import StaticFirewall


def main():
    print(">>> Wczytuje dane...")
    df = drop_identifiers(load_processed())
    feature_cols = df.select_dtypes(include=[np.number]).columns.drop("y")

    train_df, test_df = train_test_split(
        df, test_size=config.TEST_SIZE,
        stratify=df["y"], random_state=config.RANDOM_SEED,
    )
    X_train, y_train = train_df[feature_cols], train_df["y"]
    X_test, y_test = test_df[feature_cols], test_df["y"]
    labels_test = test_df[config.LABEL_COLUMN].to_numpy()

    print(">>> Trenuje Random Forest...")
    rf = build_rf().fit(X_train, y_train)
    print(">>> Trenuje XGBoost...")
    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    xgb = build_xgb(scale_pos_weight=pos_weight).fit(X_train, y_train)
    firewall = StaticFirewall()

    preds = {
        "RandomForest": rf.predict(X_test),
        "XGBoost": xgb.predict(X_test),
        "StaticFirewall": firewall.predict(X_test),
    }

    classes = pd.Series(labels_test).value_counts()
    rows = []
    for label, count in classes.items():
        mask = labels_test == label
        row = {"klasa": label, "n_test": int(count)}
        for model_name, pred in preds.items():
            if label == config.BENIGN_LABEL:
                row[model_name] = float((pred[mask] == 0).mean())
            else:
                row[model_name] = float((pred[mask] == 1).mean())
        rows.append(row)

    table = pd.DataFrame(rows)
    out = config.RESULTS_DIR / "perclass_results.csv"
    table.to_csv(out, index=False)

    pd.set_option("display.width", 120)
    pd.set_option("display.float_format", lambda v: f"{v:.4f}")
    print("\n=== Wykrywalnosc per klasa (BENIGN = poprawnie przepuszczone) ===")
    print(table.to_string(index=False))
    print(f"\nZapisano: {out}")


if __name__ == "__main__":
    main()
