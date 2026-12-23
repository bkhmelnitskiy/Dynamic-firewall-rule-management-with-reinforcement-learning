"""Etap 1 - archiwum: wykresy do pierwszego raportu dla promotora (PDF, wektorowe).

Uruchomienie: python -m src.archiwum.etap1_transfer.report_figures
Źródła: results/feature_importance.csv, results/feature_shift_run.log, results/context_eval.csv
Wynik: results/waznosc_cech.pdf, results/shap_lab_vs_cic.pdf, results/kontekst_transfer.pdf
"""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from src import config

OUT = config.RESULTS_DIR
BLUE, GREY, INK, MUTED = "#2a78d6", "#9a9ea4", "#1f1f1e", "#6b6b68"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": MUTED,
    "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": INK,
    "axes.spines.top": False, "axes.spines.right": False, "pdf.fonttype": 42,
})


def pl(x: float, nd: int = 1) -> str:
    return f"{x:.{nd}f}".replace(".", ",")


def fig_importance():
    data = pd.read_csv(config.RESULTS_DIR / "feature_importance.csv", index_col=0).head(12)
    rf, xgb = data["rf_impurity"] * 100, data["xgb_gain"] * 100
    y = np.arange(len(data))[::-1]
    fig, ax = plt.subplots(figsize=(6.3, 4.0))
    ax.barh(y + 0.2, rf, 0.38, color=GREY, label="Random Forest (impurity)")
    ax.barh(y - 0.2, xgb, 0.38, color=BLUE, label="XGBoost (gain)")
    for yi, rf_value, xgb_value in zip(y, rf, xgb):
        ax.text(rf_value + 0.4, yi + 0.2, pl(rf_value), va="center", fontsize=7, color=MUTED)
        ax.text(xgb_value + 0.4, yi - 0.2, pl(xgb_value), va="center", fontsize=7, color=MUTED)
    ax.set_yticks(y, data.index)
    ax.set_xlabel("udział w ważności cech [%]")
    ax.legend(frameon=False, loc="lower right")
    ax.grid(axis="x", color="#e6e5e1", linewidth=0.6)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(OUT / "waznosc_cech.pdf")


def fig_shap():
    data = pd.DataFrame({
        "shap_lab_atk": [-6.23, 3.43, -2.30, -0.13, -1.60, -0.32, 0.15, -0.18, -0.30, -0.11],
        "shap_cic_web": [0.43, -0.04, 0.51, 2.13, -0.09, 0.80, 1.11, 0.62, 0.31, 0.41],
    }, index=["Init_Win_bytes_backward", "Bwd Packet Length Std", "Init_Win_bytes_forward",
              "Fwd IAT Min", "Total Length of Bwd Packets", "Average Packet Size",
              "Fwd Header Length", "Fwd Packet Length Max", "Flow IAT Min", "Fwd IAT Total"])
    y = np.arange(len(data))[::-1]
    fig, ax = plt.subplots(figsize=(6.3, 3.8))
    ax.barh(y + 0.2, data["shap_cic_web"], 0.38, color=GREY, label="web-atak z CIC-IDS2017")
    ax.barh(y - 0.2, data["shap_lab_atk"], 0.38, color=BLUE, label="atak z laboratorium")
    ax.axvline(0, color=MUTED, linewidth=0.8)
    for yi, cic_value, lab_value in zip(y, data["shap_cic_web"], data["shap_lab_atk"]):
        for value, offset in ((cic_value, 0.2), (lab_value, -0.2)):
            ax.text(value + (0.12 if value >= 0 else -0.12), yi + offset, pl(value, 2), va="center",
                    ha="left" if value >= 0 else "right", fontsize=7, color=MUTED)
    ax.set_yticks(y, data.index)
    ax.set_xlim(-7.5, 4.5)
    ax.set_xlabel("średni wkład SHAP do log-odds „atak” (← BENIGN | atak →)")
    ax.legend(frameon=False, loc="lower left")
    fig.tight_layout()
    fig.savefig(OUT / "shap_lab_vs_cic.pdf")


def fig_context_transfer():
    results = pd.read_csv(config.RESULTS_DIR / "context_eval.csv")
    results = results[(results["eksperyment"] == "E2 DN->lab") & (results["model"] == "XGBoost")].set_index("cechy")
    paces = ["0s", "0.1s", "0.5s", "2s"]
    names = ["flood", "0,1 s", "0,5 s", "2 s"]
    x = np.arange(len(paces))
    fig, ax = plt.subplots(figsize=(6.3, 2.8))
    for offset, fs, color, label in ((-0.2, "flow", GREY, "cechy przepływu"),
                                     (0.2, "ctx", BLUE, "cechy kontekstu")):
        values = [results.loc[fs, f"rec_tempo_{p}"] * 100 for p in paces]
        ax.bar(x + offset, values, 0.38, color=color, label=label)
        for xi, value in zip(x, values):
            ax.text(xi + offset, value + 2, pl(value, 0), ha="center", fontsize=7, color=MUTED)
    ax.set_xticks(x, [f"tempo ataku: {name}" for name in names])
    ax.set_ylabel("recall ataków w labie [%]")
    ax.set_ylim(0, 105)
    ax.legend(frameon=False, loc="upper right")
    fig.tight_layout()
    fig.savefig(OUT / "kontekst_transfer.pdf")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    fig_importance()
    fig_shap()
    fig_context_transfer()
    print("Zapisano:", sorted(p.name for p in OUT.iterdir()))
