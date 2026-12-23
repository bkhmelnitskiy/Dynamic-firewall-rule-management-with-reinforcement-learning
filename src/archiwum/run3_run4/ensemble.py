"""Archiwum (run3/run4): zespół agentów RL - głosowanie kilku polityk (różne ziarna) nad jedną zaporą.

Wszystkie modele trenowane wyłącznie na Distrinet (CIC-IDS2017), wczytywane z
experiments/presets/ (preset_experiment.py); lab służy tylko do testu.
W każdym kroku każdy agent widzi ten sam stan (wspólna zapora) i proponuje akcję.
Reguła głosowania:
  - większość agentów chce blokować (BLOCK lub ADD_RULE) -> blokada: ADD_RULE,
    jeśli wśród blokujących przeważa ADD_RULE, w przeciwnym razie BLOCK,
  - większość chce REMOVE_RULE -> REMOVE_RULE,
  - w pozostałych przypadkach ALLOW.

Uruchomienie: python -m src.archiwum.run3_run4.ensemble [--presets security_first ...]
Wynik: results/rl_ensemble.csv
"""
from __future__ import annotations

import argparse
from collections import Counter

import numpy as np
import pandas as pd

from src import config
from src.rl.firewall_env import Action
from src.rl.make_dataset import lab_test_arrays
from src.archiwum.run3_run4.preset_experiment import MODEL_DIR
from src.rl.reward import REWARD_PRESETS
from src.rl.train import ALGOS, evaluate

_BLOCKING = (Action.BLOCK, Action.ADD_RULE)


class VotingPolicy:
    def __init__(self, models):
        self.models = models

    def predict(self, obs, deterministic=True):
        votes = [int(m.predict(obs, deterministic=True)[0]) for m in self.models]
        half = len(votes) / 2
        counts = Counter(votes)
        n_block = counts[Action.BLOCK] + counts[Action.ADD_RULE]
        if n_block > half:
            action = Action.ADD_RULE if counts[Action.ADD_RULE] >= counts[Action.BLOCK] else Action.BLOCK
        elif counts[Action.REMOVE_RULE] > half:
            action = Action.REMOVE_RULE
        else:
            action = Action.ALLOW
        return np.int64(action), None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--presets", nargs="+", default=list(REWARD_PRESETS))
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44])
    parser.add_argument("--labs", nargs="+", default=["run3", "run4"])
    args = parser.parse_args()

    labs = {lab: lab_test_arrays(feature="ctx", lab=lab, with_meta=True) for lab in args.labs}
    rows = []
    for preset in args.presets:
        weights = REWARD_PRESETS[preset]
        for algo in args.algos:
            paths = [MODEL_DIR / f"{algo}_{preset}_s{seed}.zip" for seed in args.seeds]
            if not all(path.exists() for path in paths):
                print(f"[ens] brak modeli {algo} {preset} - pomijam")
                continue
            models = [ALGOS[algo].load(path) for path in paths]
            policy = VotingPolicy(models)
            for lab, (X, y, g, _, meta) in labs.items():
                metrics = evaluate(policy, X, y, g, weights, meta=meta)
                rows.append({"preset": preset, "algo": algo, "lab": lab,
                             "ensemble": f"glosowanie {len(models)}", **metrics})
                print(f"  [{preset} {algo} {lab}] ENSEMBLE recall={metrics['recall']:.3f} "
                      f"FPR={metrics['FPR']:.4f} bal={metrics['bal_acc']:.3f}"
                      + (f" wolni={metrics['rec_slow_hosts']:.3f}" if "rec_slow_hosts" in metrics else ""),
                      flush=True)
            pd.DataFrame(rows).to_csv(config.RESULTS_DIR / "rl_ensemble.csv", index=False)
    print(f"Zapisano: {config.RESULTS_DIR / 'rl_ensemble.csv'}")


if __name__ == "__main__":
    main()
