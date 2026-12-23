"""Metryki klasyfikacji binarnej używane przez baseline ML na CIC-IDS2017 (Etap B).

Trzy wskaźniki z tematu pracy:
- wykrywalność (recall / TPR),
- odsetek fałszywych alarmów (FPR),
- opóźnienie decyzji - mierzone osobno (run_baselines.py, backend nftables).
"""
from __future__ import annotations

from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)


def evaluate(y_true, y_pred, name: str = "model") -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    results = {
        "name": name,
        "detection_rate_TPR": tpr,
        "false_positive_rate_FPR": fpr,
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }

    print(f"\n=== {name} ===")
    print(f"  Wykrywalnosc (TPR): {tpr:.4f}")
    print(f"  Falszywe alarmy (FPR): {fpr:.4f}")
    print(f"  F1: {results['f1']:.4f}")
    print(f"  Macierz: TP={tp} FP={fp} FN={fn} TN={tn}")
    return results
