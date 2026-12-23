"""Klasyczny ML, punkt odniesienia dla RL: XGBoost (grupa porównawcza nr 2, Etap B).

Uruchomienie samodzielne (trening i ocena na CIC-IDS2017): python -m src.ml_baseline.xgboost_model
"""
from __future__ import annotations

from xgboost import XGBClassifier

from src import config


def build_model(scale_pos_weight: float = 1.0) -> XGBClassifier:
    return XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.9,
        scale_pos_weight=scale_pos_weight,
        n_jobs=-1,
        eval_metric="logloss",
        random_state=config.RANDOM_SEED,
    )


if __name__ == "__main__":
    from src.data.load import load_cicids_csvs
    from src.data.preprocess import clean, make_binary_label, split
    from src.eval.metrics import evaluate

    df = make_binary_label(clean(load_cicids_csvs()))
    (X_train, y_train), _, (X_test, y_test) = split(df)

    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    model = build_model(scale_pos_weight=pos_weight).fit(X_train, y_train)
    evaluate(y_test, model.predict(X_test), name="XGBoost")
