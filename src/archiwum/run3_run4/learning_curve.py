"""Archiwum (run3/run4): krzywa uczenia agentów RL - wyniki w zależności od liczby kroków treningu.

Co --every kroków polityka (deterministyczna) jest oceniana na całym labie run3
(ta sama funkcja evaluate() co w train.py) i zapisywany jest punkt: recall, FPR,
bal_acc, nagroda na krok, liczba reguł oraz średnia nagroda epizodów treningowych
(Distrinet, z Monitor). Kilka ziaren (--seeds) daje średnią i rozrzut na wykresie.

Uwaga metodyczna: lab służy tu wyłącznie do monitorowania przebiegu. Liczba kroków
modelu końcowego jest ustalona z góry (nie wybieramy najlepszego punktu po wyniku
na labie - to byłby wyciek testu do doboru hiperparametrów).

Uruchomienie: python -m src.archiwum.run3_run4.learning_curve --steps 300000 --every 15000 [--lab run4]
Wynik: results/rl_learning_curve[_run4].csv (wykres: plot_learning_curve.py)
"""
from __future__ import annotations

import argparse
import time

import numpy as np
import pandas as pd
from stable_baselines3.common.callbacks import BaseCallback

from src import config
from src.rl.make_dataset import lab_test_arrays, train_arrays
from src.rl.reward import REWARD_PRESETS
from src.rl.train import ALGOS, evaluate, make_train_env

OUT_CSV = config.RESULTS_DIR / "rl_learning_curve.csv"


class LabCurveCallback(BaseCallback):
    def __init__(self, lab, weights, every: int, tag: dict, sink: list, meta=None):
        super().__init__()
        self.lab, self.weights, self.every, self.meta = lab, weights, every, meta
        self.tag, self.sink = tag, sink
        self._next = 0

    def _point(self):
        t0 = time.time()
        metrics = evaluate(self.model, *self.lab, self.weights, meta=self.meta)
        ep_rewards = [e["r"] / e["l"] for e in self.model.ep_info_buffer] if self.model.ep_info_buffer else []
        row = {**self.tag, "steps": self.num_timesteps, **metrics,
               "train_reward_per_step": float(np.mean(ep_rewards)) if ep_rewards else np.nan}
        self.sink.append(row)
        pd.DataFrame(self.sink).to_csv(OUT_CSV, index=False)
        print(f"  [{self.tag['algo']} s{self.tag['seed']}] {self.num_timesteps:>7,} krokow: "
              f"recall={metrics['recall']:.3f} FPR={metrics['FPR']:.4f} bal={metrics['bal_acc']:.3f} "
              f"reguly~{metrics['rules_mean']:.1f}"
              + (f" wolni={metrics['rec_slow_hosts']:.3f}" if "rec_slow_hosts" in metrics else "")
              + f" ({time.time() - t0:.0f}s)", flush=True)

    def _on_training_start(self):
        self._point()
        self._next = self.every

    def _on_step(self) -> bool:
        if self.num_timesteps >= self._next:
            self._point()
            self._next += self.every
        return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--preset", default="security_first", choices=list(REWARD_PRESETS))
    parser.add_argument("--steps", type=int, default=300_000)
    parser.add_argument("--every", type=int, default=15_000)
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44])
    parser.add_argument("--sample", type=int, default=200_000)
    parser.add_argument("--feature", default="ctx", choices=["ctx", "flow", "flow+ctx"])
    parser.add_argument("--lab", default="run3", choices=["run3", "run4"])
    args = parser.parse_args()

    global OUT_CSV
    if args.lab != "run3":
        OUT_CSV = config.RESULTS_DIR / f"rl_learning_curve_{args.lab}.csv"
    weights = REWARD_PRESETS[args.preset]
    X_train, y_train, g_train, _ = train_arrays(feature=args.feature, sample=args.sample)
    X_lab, y_lab, g_lab, _, meta = lab_test_arrays(feature=args.feature, lab=args.lab, with_meta=True)
    print(f"[curve] trening X={X_train.shape}, lab X={X_lab.shape}; {args.steps:,} krokow, ocena co {args.every:,}")

    rows: list = []
    for algo in args.algos:
        for seed in args.seeds:
            t0 = time.time()
            env = make_train_env(X_train, y_train, g_train, weights)
            model = ALGOS[algo]("MlpPolicy", env, verbose=0, seed=seed)
            callback = LabCurveCallback((X_lab, y_lab, g_lab), weights, args.every,
                                        {"algo": algo, "seed": seed, "preset": args.preset, "lab": args.lab}, rows, meta)
            model.learn(total_timesteps=args.steps, callback=callback, progress_bar=False)
            print(f"[curve] {algo} seed={seed} gotowe w {(time.time() - t0) / 60:.1f} min", flush=True)
    print(f"Zapisano: {OUT_CSV}")


if __name__ == "__main__":
    main()
