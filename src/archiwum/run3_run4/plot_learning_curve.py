"""Archiwum (run3/run4): wykres krzywej uczenia RL z results/rl_learning_curve[_run4].csv.

Panele: recall ataków (lab), FPR (lab), zrównoważona trafność (lab), nagroda na krok
w epizodach treningowych (Distrinet); dla run4 dodatkowo recall na atakach hostów
wyłącznie wolnych i recall floodów. Linia = średnia po ziarnach, pasmo = min-max.
Przerywana pionowa linia = budżet użyty w results/rl_results.csv (150 tys. kroków).
Szara pozioma linia = statyczny limit+ban nftables (wybór na Distrinet,
results/ratelimit_results[_run4].csv) - punkt odniesienia.

Moduł definiuje też wspólne kolory i formatowanie, z których korzysta plot_presets.py.

Uruchomienie: python -m src.archiwum.run3_run4.plot_learning_curve [--lab run4]
Wynik: results/rl_learning_curve[_run4].{pdf,png}
"""
from __future__ import annotations

import argparse

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.ticker import FuncFormatter

from src import config

COLORS = {"ppo": "#2a78d6", "a2c": "#d0632a"}
NAMES = {"ppo": "PPO", "a2c": "A2C"}
INK, MUTED, GRID, REF = "#1f1f1e", "#6b6b68", "#e6e5e1", "#8a8f96"
BUDGET = 150_000
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": MUTED,
    "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": INK,
    "axes.spines.top": False, "axes.spines.right": False, "pdf.fonttype": 42,
})
_comma = FuncFormatter(lambda v, _: f"{v:g}".replace(".", ","))

PANELS = [
    ("recall", "Recall ataków (lab)"),
    ("FPR", "FPR – blokowany ruch legalny (lab)"),
    ("bal_acc", "Zbalansowana trafność (lab)"),
    ("train_reward_per_step", "Nagroda / krok (trening, Distrinet)"),
]
PANELS_SLOW = [
    ("rec_slow_hosts", "Recall – hosty tylko z wolnymi atakami"),
    ("rec_0s", "Recall – floody"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", default="run3", choices=["run3", "run4"])
    suffix = "" if (lab := parser.parse_args().lab) == "run3" else f"_{lab}"

    curve = pd.read_csv(config.RESULTS_DIR / f"rl_learning_curve{suffix}.csv")
    curve["k"] = curve["steps"] / 1000
    ref_path = config.RESULTS_DIR / f"ratelimit_results{suffix}.csv"
    ref = None
    if ref_path.exists():
        ref_table = pd.read_csv(ref_path)
        ref = ref_table[ref_table["wariant"].str.startswith("limit+ban (wybór")].iloc[0]

    panels = PANELS[:3] + (PANELS_SLOW if "rec_slow_hosts" in curve else []) + PANELS[3:]
    nrows = (len(panels) + 1) // 2
    fig, axes = plt.subplots(nrows, 2, figsize=(7.0, 2.6 * nrows), sharex=True)
    for ax, (metric, title) in zip(axes.flat, panels):
        for algo, algo_runs in curve.groupby("algo"):
            stats = algo_runs.groupby("k")[metric].agg(["mean", "min", "max"]).dropna()
            color = COLORS.get(algo, INK)
            ax.fill_between(stats.index, stats["min"], stats["max"], color=color, alpha=0.15, linewidth=0)
            ax.plot(stats.index, stats["mean"], color=color, linewidth=1.6, label=NAMES.get(algo, algo))
        if ref is not None and metric in ref.index and pd.notna(ref[metric]):
            ax.axhline(ref[metric], color=REF, linestyle=":", linewidth=1.4,
                       label="limit+ban nftables")
        ax.axvline(BUDGET / 1000, color=MUTED, linestyle="--", linewidth=0.8)
        ax.set_title(title, fontsize=9, loc="left", color=INK)
        ax.grid(color=GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        ax.yaxis.set_major_formatter(_comma)
    for ax in axes[-1]:
        ax.set_xlabel("kroki treningu [tys.]")
    n_seeds = curve.groupby("algo")["seed"].nunique().max()
    axes[0, 0].legend(frameon=False, loc="lower right", fontsize=8,
                      title=f"średnia, pasmo min–max ({n_seeds} ziarna)", title_fontsize=7)
    fig.text(0.5, 0.005, f"lab {lab}; 1 krok = 1 decyzja agenta o jednym przepływie; "
             "przerywana linia = 150 tys. (budżet z rl_results.csv)",
             ha="center", fontsize=7, color=MUTED)
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    for path in (config.RESULTS_DIR / f"rl_learning_curve{suffix}.pdf",
                 config.RESULTS_DIR / f"rl_learning_curve{suffix}.png"):
        fig.savefig(path, dpi=200)
    print(f"Zapisano: results/rl_learning_curve{suffix}.pdf/.png")


if __name__ == "__main__":
    main()
