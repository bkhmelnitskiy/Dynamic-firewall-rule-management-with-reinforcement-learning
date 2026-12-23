"""Klasyczny ML (Random Forest i XGBoost) na CIC-IDS2017 - Etap B.

Punkt odniesienia dla RL (grupa porównawcza nr 2). Liczy trzy metryki z pracy:
wykrywalność (TPR), fałszywe alarmy (FPR) i opóźnienie decyzji (średni czas
predykcji na jedną próbkę).

Uruchomienie: python -m src.ml_baseline.run_baselines
Wynik: results/baseline_results.json
"""
from __future__ import annotations

import json
import time

from src import config
from src.data.preprocess import load_processed, split
from src.ml_baseline.random_forest import build_model as build_rf
from src.ml_baseline.xgboost_model import build_model as build_xgb
from src.eval.metrics import evaluate


def _measure_latency(model, X_test) -> float:
    n = min(len(X_test), 50_000)
    sample = X_test.iloc[:n]
    start = time.perf_counter()
    model.predict(sample)
    elapsed = (time.perf_counter() - start)
    return elapsed / n * 1000.0


def main():
    print(">>> Wczytuje dane...")
    df = load_processed()
    (X_train, y_train), (X_val, y_val), (X_test, y_test) = split(df)
    print(f"Train={X_train.shape}, Val={X_val.shape}, Test={X_test.shape}")
    print(f"Cechy uzyte: {X_train.shape[1]}")

    results = []

    print("\n>>> Trenuje Random Forest...")
    t0 = time.perf_counter()
    rf = build_rf().fit(X_train, y_train)
    rf_train_s = time.perf_counter() - t0
    rf_result = evaluate(y_test, rf.predict(X_test), name="RandomForest")
    rf_result["train_time_s"] = round(rf_train_s, 1)
    rf_result["latency_ms_per_sample"] = round(_measure_latency(rf, X_test), 5)
    results.append(rf_result)

    print("\n>>> Trenuje XGBoost...")
    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    t0 = time.perf_counter()
    xgb = build_xgb(scale_pos_weight=pos_weight).fit(X_train, y_train)
    xgb_train_s = time.perf_counter() - t0
    xgb_result = evaluate(y_test, xgb.predict(X_test), name="XGBoost")
    xgb_result["train_time_s"] = round(xgb_train_s, 1)
    xgb_result["latency_ms_per_sample"] = round(_measure_latency(xgb, X_test), 5)
    results.append(xgb_result)

    out = config.RESULTS_DIR / "baseline_results.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"\n>>> Zapisano wyniki: {out}")

    print("\n=== PODSUMOWANIE ===")
    for result in results:
        print(f"{result['name']:>14}: TPR={result['detection_rate_TPR']:.4f} "
              f"FPR={result['false_positive_rate_FPR']:.4f} F1={result['f1']:.4f} "
              f"latency={result['latency_ms_per_sample']:.5f} ms train={result['train_time_s']}s")


if __name__ == "__main__":
    main()
