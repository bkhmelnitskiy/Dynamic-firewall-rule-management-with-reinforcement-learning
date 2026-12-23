"""Archiwum (run3/run4): kompromis FP <-> FN - wyniki RL w funkcji stosunku kar |FN| : |FP|.

Łączy results/rl_presets.csv (security_first = 25:15, balanced = 1:1,
availability_first = 15:25) i results/rl_presets_ratio.csv (seria fnfp_*).
Wszystkie warianty mają tę samą sumę kar (FN + FP = -40), więc leżą na jednej osi.
Linia = średnia po ziarnach, pasmo = min-max.

Uruchomienie: python -m src.archiwum.run3_run4.plot_presets
Wynik: results/rl_presets_tradeoff.{pdf,png},
       results/rl_presets_tradeoff.csv (tabela średnich)
"""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.ticker import FixedLocator, FuncFormatter, NullLocator

from src import config
from src.archiwum.run3_run4.plot_learning_curve import COLORS, GRID, INK, MUTED, NAMES, _comma
from src.rl.reward import ALL_PRESETS

PANELS = [("recall", "Recall ataków"), ("FPR", "FPR – blokowany ruch legalny"),
          ("bal_acc", "Zbalansowana trafność")]
SLOW = ("rec_slow_hosts", "Recall – wolni atakujący")


def main():
    parts = [pd.read_csv(config.RESULTS_DIR / f) for f in ("rl_presets.csv", "rl_presets_ratio.csv")
             if (config.RESULTS_DIR / f).exists()]
    runs = pd.concat(parts, ignore_index=True)
    runs["ratio"] = runs["preset"].map(lambda p: ALL_PRESETS[p].false_negative / ALL_PRESETS[p].false_positive)
    labs = sorted(runs["lab"].unique())
    cols = [c for c, _ in PANELS] + ([SLOW[0]] if SLOW[0] in runs else [])

    summary = runs.groupby(["lab", "algo", "preset", "ratio"])[cols].agg(["mean", "min", "max"])
    summary.round(4).to_csv(config.RESULTS_DIR / "rl_presets_tradeoff.csv")

    ticks = sorted(runs["ratio"].unique())
    fig, axes = plt.subplots(len(labs), 4 if SLOW[0] in runs else 3,
                             figsize=(9.5, 2.7 * len(labs)), sharex=True, squeeze=False)
    for row, lab in zip(axes, labs):
        lab_runs = runs[runs.lab == lab]
        panels = PANELS + ([SLOW] if lab_runs[SLOW[0]].notna().any() else [])
        for ax, (metric, title) in zip(row, panels):
            for algo, algo_runs in lab_runs.groupby("algo"):
                stats = algo_runs.groupby("ratio")[metric].agg(["mean", "min", "max"])
                color = COLORS.get(algo, INK)
                ax.fill_between(stats.index, stats["min"], stats["max"], color=color, alpha=0.15, linewidth=0)
                ax.plot(stats.index, stats["mean"], color=color, linewidth=1.6, marker="o", markersize=3,
                        label=NAMES.get(algo, algo))
            ax.axvline(1.0, color=MUTED, linestyle="--", linewidth=0.8)
            ax.set_xscale("log")
            ax.xaxis.set_major_locator(FixedLocator([t for t in ticks if round(t, 2) in (0.2, 0.5, 1.0, 2.0, 5.0)]))
            ax.xaxis.set_minor_locator(NullLocator())
            ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.2g}".replace(".", ",")))
            ax.yaxis.set_major_formatter(_comma)
            ax.set_title(f"{title} ({lab})", fontsize=8.5, loc="left", color=INK)
            ax.grid(color=GRID, linewidth=0.6)
            ax.set_axisbelow(True)
            ax.tick_params(axis="x", labelsize=7)
        for ax in row[len(panels):]:
            ax.set_visible(False)
    for ax in axes[-1]:
        ax.set_xlabel("stosunek kar |FN| : |FP|")
    n_seeds = runs.groupby(["algo", "preset"])["seed"].nunique().max()
    axes[0, 0].legend(frameon=False, fontsize=8, loc="lower right",
                      title=f"średnia, pasmo min–max ({n_seeds} ziarna)", title_fontsize=7)
    fig.text(0.5, 0.005, "trening: CIC-IDS2017 (Distrinet), 150 tys. kroków; test: lab; "
             "suma kar FN+FP = −40; <1 = dostępność ważniejsza, >1 = bezpieczeństwo ważniejsze",
             ha="center", fontsize=7, color=MUTED)
    fig.tight_layout(rect=(0, 0.025, 1, 1))
    for ext in ("pdf", "png"):
        fig.savefig(config.RESULTS_DIR / f"rl_presets_tradeoff.{ext}", dpi=200)
    print("Zapisano: results/rl_presets_tradeoff.{pdf,png,csv}")


if __name__ == "__main__":
    main()
