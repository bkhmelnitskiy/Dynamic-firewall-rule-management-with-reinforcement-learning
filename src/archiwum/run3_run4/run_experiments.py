"""Archiwum (run3): trening i ocena agentów RL - pierwsze porównanie.

Trenuje PPO i A2C (stan = cechy kontekstu) na poprawionym CIC-IDS2017 i ocenia
przeniesienie na lab run3. Różne presety nagrody (security/availability/balanced)
wybiera się flagą --presets.

Uruchomienie: python -m src.archiwum.run3_run4.run_experiments [--algos ppo a2c] [--presets ...]
Wynik: results/rl_results.csv
"""
from __future__ import annotations

import argparse

import pandas as pd

from src import config
from src.rl.train import ALGOS, train


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--presets", nargs="+", default=["security_first"])
    parser.add_argument("--steps", type=int, default=150_000)
    parser.add_argument("--sample", type=int, default=200_000)
    parser.add_argument("--feature", default="ctx", choices=["ctx", "flow", "flow+ctx"])
    args = parser.parse_args()

    rows = []
    for preset in args.presets:
        for algo in args.algos:
            _, metrics = train(algo, preset=preset, total_timesteps=args.steps,
                               train_sample=args.sample, feature=args.feature)
            rows.append({"algo": algo, "preset": preset, "feature": args.feature,
                         "steps": args.steps, **metrics})
            pd.DataFrame(rows).to_csv(config.RESULTS_DIR / "rl_results.csv", index=False)

    res = pd.DataFrame(rows)
    print("\n=== PODSUMOWANIE (transfer CIC-IDS2017 -> lab run3) ===")
    print(res.round(3).to_string(index=False))
    print(f"\nZapisano: {config.RESULTS_DIR / 'rl_results.csv'}")


if __name__ == "__main__":
    main()
