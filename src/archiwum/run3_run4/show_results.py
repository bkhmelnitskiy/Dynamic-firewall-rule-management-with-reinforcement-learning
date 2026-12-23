"""Archiwum (run3/run4): podsumowanie wyników do pokazania, bez treningu - same tabele z results/.

Uruchomienie:
  python -m src.archiwum.run3_run4.show_results                 # wszystkie tabele
  python -m src.archiwum.run3_run4.show_results --demo          # + ocena zapisanego agenta na labie (ok. 1-2 min)
  python -m src.archiwum.run3_run4.show_results --demo --model experiments/presets/a2c_security_first_s42.zip --lab run3
"""
from __future__ import annotations

import argparse
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import pandas as pd

from src import config

R = config.RESULTS_DIR
pd.set_option("display.width", 220)
pd.set_option("display.max_columns", 30)


def _show(title: str, path, fn=None):
    print(f"\n=== {title} ===  ({path.name})")
    if not path.exists():
        print("  brak pliku - uruchom odpowiedni eksperyment")
        return
    table = pd.read_csv(path)
    print((fn(table) if fn else table).round(3).to_string())


def _curve_at(curve, k=150_000):
    cols = [c for c in ["recall", "FPR", "bal_acc", "rec_0s", "rec_slow_hosts"] if c in curve]
    near = curve[curve.steps.between(k - 1000, k + 1000)]
    return near.groupby("algo")[cols].agg(["mean", "min", "max"])


def _presets(runs):
    cols = [c for c in ["recall", "FPR", "bal_acc", "rec_slow_hosts"] if c in runs]
    return runs.groupby(["lab", "algo", "preset"])[cols].mean()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", action="store_true", help="ocen zapisany model na labie na zywo")
    parser.add_argument("--model", default="experiments/presets/ppo_security_first_s42.zip")
    parser.add_argument("--lab", default="run4", choices=["run3", "run4"])
    args = parser.parse_args()

    ratelimit_cols = ["wariant", "rate", "burst", "ban_s", "recall", "FPR", "bal_acc"]
    _show("Statyczny limit nftables - lab run3", R / "ratelimit_results.csv",
          lambda d: d[[c for c in ratelimit_cols + ["rec_2s"] if c in d]])
    _show("Statyczny limit nftables - lab run4 (wolni atakujacy)", R / "ratelimit_results_run4.csv",
          lambda d: d[[c for c in ratelimit_cols + ["rec_0s", "rec_slow_hosts"] if c in d]])
    _show("RL przy 150 tys. krokow - lab run3 (srednia/min/max z 3 ziaren)",
          R / "rl_learning_curve.csv", _curve_at)
    _show("RL przy 150 tys. krokow - lab run4", R / "rl_learning_curve_run4.csv", _curve_at)
    _show("RL - 150k vs 300k krokow (srednia bal_acc): czy dluzszy trening pomaga?",
          R / "rl_learning_curve_run4.csv",
          lambda d: d[d.steps.isin([150_000, 300_000]) | d.steps.between(149_000, 151_000)
                      | d.steps.between(299_000, 301_000)]
          .assign(k=lambda x: (x.steps / 1000).round(-1))
          .pivot_table(index="algo", columns="k", values="bal_acc"))
    _show("Presety nagrody (security/balanced/availability)", R / "rl_presets.csv", _presets)
    _show("Seria stosunkow kar FN:FP", R / "rl_presets_ratio.csv", _presets)

    print("\nWykresy: results/rl_learning_curve.png, results/rl_learning_curve_run4.png, "
          "results/rl_presets_tradeoff.png")

    if args.demo:
        from src.rl.make_dataset import lab_test_arrays
        from src.rl.reward import ALL_PRESETS
        from src.rl.train import ALGOS, evaluate

        path = config.ROOT / args.model
        algo = path.name.split("_")[0]
        preset = next((p for p in sorted(ALL_PRESETS, key=len, reverse=True) if p in path.name),
                      "security_first")
        print(f"\n=== DEMO: {path.name} ({algo}, {preset}) na labie {args.lab} ===")
        model = ALGOS[algo].load(path)
        X, y, g, _, meta = lab_test_arrays(feature="ctx", lab=args.lab, with_meta=True)
        metrics = evaluate(model, X, y, g, ALL_PRESETS[preset], meta=meta)
        for k, v in metrics.items():
            print(f"  {k:>16}: {v:.4f}" if isinstance(v, float) else f"  {k:>16}: {v}")


if __name__ == "__main__":
    main()
