"""Trening na mieszance domen i wybór punktu kontrolnego po walidacji.

Dwa elementy wspólne dla treningu na run5/run5b (run5_rl.py) i wcześniejszych
eksperymentów z run3/run4 (archiwum/run3_run4/robust_train.py):

- mixed_env - osobne środowisko na każdy strumień danych (np. Distrinet i hosty
  treningowe labu), dzięki czemu każda aktualizacja polityki widzi obie domeny,
- ValCheckpoint - co `every` kroków liczy bal_acc na zbiorach walidacyjnych
  i zapisuje model o najlepszym wyniku (wczesne zatrzymanie).
"""
from __future__ import annotations

import pandas as pd
from stable_baselines3.common.callbacks import BaseCallback
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv

from src.rl.firewall_env import FirewallEnv
from src.rl.train import evaluate


def mixed_env(streams, weights, episode_len=2048):
    def make_env(X, y, g):
        return lambda: Monitor(FirewallEnv(X, y, g, weights=weights,
                                           episode_len=episode_len, random_reset=True))
    return DummyVecEnv([make_env(*stream) for stream in streams])


class ValCheckpoint(BaseCallback):
    def __init__(self, vals, weights, every, path, tag, sink, sink_path, agg="mean"):
        super().__init__()
        self.vals, self.weights, self.every, self.path = vals, weights, every, path
        self.tag, self.sink, self.sink_path = tag, sink, sink_path
        self.agg = min if agg == "min" else (lambda v: sum(v) / len(v))
        self.best, self.best_step, self._next = -1.0, 0, every

    def _on_step(self) -> bool:
        if self.num_timesteps < self._next:
            return True
        self._next += self.every
        scores = {name: evaluate(self.model, X, y, g, self.weights)["bal_acc"]
                  for name, (X, y, g) in self.vals.items()}
        score = self.agg(list(scores.values()))
        self.sink.append({**self.tag, "steps": self.num_timesteps, "val": score,
                          **{f"val_{k}": v for k, v in scores.items()}})
        pd.DataFrame(self.sink).to_csv(self.sink_path, index=False)
        if score > self.best:
            self.best, self.best_step = score, self.num_timesteps
            self.model.save(self.path)
        return True
