"""Klasyczny ML, punkt odniesienia dla RL: Random Forest (grupa porównawcza nr 2, Etap B).

Uruchomienie samodzielne (trening i ocena na CIC-IDS2017): python -m src.ml_baseline.random_forest
"""
from __future__ import annotations

from sklearn.ensemble import RandomForestClassifier

from src import config


def build_model() -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=200,
        n_jobs=-1,
        class_weight="balanced",
        random_state=config.RANDOM_SEED,
    )


if __name__ == "__main__":
    from src.data.load import load_cicids_csvs
    from src.data.preprocess import clean, make_binary_label, split
    from src.eval.metrics import evaluate

    df = make_binary_label(clean(load_cicids_csvs()))
    (X_train, y_train), _, (X_test, y_test) = split(df)

    model = build_model().fit(X_train, y_train)
    evaluate(y_test, model.predict(X_test), name="RandomForest")
