"""Wspólne elementy treningu RL: algorytmy, środowisko treningowe i ocena polityki.

Z evaluate() i ALGOS korzystają wszystkie skrypty RL (run5_rl.py, admin_finetune.py,
export_decisions.py i skrypty z archiwum). Funkcja train() to pierwszy, najprostszy
protokół z Etapu D (trening na Distrinet, test na całym nagraniu run3/run4);
główne wyniki pochodzą z run5_rl.py.
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
from stable_baselines3 import A2C, PPO
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv

from src import config
from src.rl.firewall_env import FirewallEnv
from src.rl.make_dataset import lab_test_arrays, train_arrays
from src.rl.reward import REWARD_PRESETS, RewardWeights

ALGOS = {"ppo": PPO, "a2c": A2C}


def make_train_env(X, y, g, weights, episode_len=2048):
    def make_env():
        return Monitor(FirewallEnv(X, y, g, weights=weights,
                                   episode_len=episode_len, random_reset=True))
    return DummyVecEnv([make_env])


def evaluate(model, X, y, g, weights, meta=None) -> dict:
    env = FirewallEnv(X, y, g, weights=weights)
    obs, _ = env.reset()
    blocked = np.zeros(len(y), dtype=bool)
    rewards = np.empty(len(y))
    rules = np.empty(len(y))
    done = False
    i = 0
    while not done:
        action, _ = model.predict(obs, deterministic=True)
        obs, reward, terminated, truncated, info = env.step(int(action))
        blocked[i] = info["blocked"]
        rewards[i] = reward
        rules[i] = info["n_rules"]
        done = terminated or truncated
        i += 1
    y = y.astype(bool)
    recall = blocked[y].mean()
    fpr = blocked[~y].mean()
    out = {"recall": float(recall), "FPR": float(fpr),
           "bal_acc": float((recall + 1 - fpr) / 2),
           "reward_mean": float(rewards.mean()),
           "rules_mean": float(rules.mean()), "rules_max": int(rules.max())}
    if meta is not None:
        pace, role = meta["pace"].to_numpy(), meta["role"].to_numpy()
        for p in sorted(set(pace[y])):
            out[f"rec_{p:g}s"] = float(blocked[y & (pace == p)].mean())
        if (role == "slow").any():
            out["rec_slow_hosts"] = float(blocked[y & (role == "slow")].mean())
        if "Label" in meta:
            labels = meta["Label"].to_numpy()
            for attack_type in sorted(set(labels[y])):
                out[f"rec_{attack_type.split(' - ')[-1].replace(' ', '')}"] = float(
                    blocked[y & (labels == attack_type)].mean())
        if "host" in meta:
            host = meta["host"].to_numpy()
            for name in sorted(set(host[(role == "client") & ~y])):
                out[f"fpr_{name}"] = float(blocked[(host == name) & ~y].mean())
    return out


def _tb_dir(algo: str):
    import tempfile
    tb_dir = config.EXPERIMENTS_DIR / f"tb_{algo}"
    if str(tb_dir).isascii():
        return str(tb_dir)
    alt = Path(tempfile.gettempdir()) / "rl_firewall_tb" / f"tb_{algo}"
    alt.mkdir(parents=True, exist_ok=True)
    print(f"[rl] sciezka projektu ma nie-ASCII; logi TB -> {alt}")
    return str(alt)


def train(algo: str = "ppo", preset: str = "security_first",
          total_timesteps: int = 200_000, train_sample: int = 200_000,
          feature: str = "ctx", tb: bool = False, lab: str = "run3"):
    weights: RewardWeights = REWARD_PRESETS[preset]
    print(f"[rl] algo={algo} preset={preset} feature={feature} steps={total_timesteps:,}")
    X_train, y_train, g_train, cols = train_arrays(feature=feature, sample=train_sample)
    print(f"[rl] trening (Distrinet): X={X_train.shape} ataki={y_train.mean():.1%} "
          f"zrodla={len(set(g_train))}")

    env = make_train_env(X_train, y_train, g_train, weights)
    model = ALGOS[algo](
        "MlpPolicy", env, verbose=0, seed=config.RANDOM_SEED,
        tensorboard_log=_tb_dir(algo) if tb else None,
    )
    model.learn(total_timesteps=total_timesteps, progress_bar=False)
    out = config.EXPERIMENTS_DIR / f"{algo}_{preset}_{feature}_firewall"
    model.save(out)
    print(f"[rl] zapisano model: {out}")

    X_lab, y_lab, g_lab, _ = lab_test_arrays(feature=feature, lab=lab)
    m = evaluate(model, X_lab, y_lab, g_lab, weights)
    print(f"[rl] LAB: recall={m['recall']:.3f} FPR={m['FPR']:.3f} bal={m['bal_acc']:.3f} "
          f"reward/krok={m['reward_mean']:.3f} reguly~{m['rules_mean']:.1f} (max {m['rules_max']})")
    return model, m


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--algo", default="ppo", choices=list(ALGOS))
    parser.add_argument("--preset", default="security_first", choices=list(REWARD_PRESETS))
    parser.add_argument("--steps", type=int, default=200_000)
    parser.add_argument("--sample", type=int, default=200_000)
    parser.add_argument("--feature", default="ctx", choices=["ctx", "flow", "flow+ctx"])
    parser.add_argument("--tb", action="store_true", help="wlacz logi TensorBoard")
    parser.add_argument("--lab", default="run3", choices=["run3", "run4"])
    args = parser.parse_args()
    train(args.algo, args.preset, args.steps, args.sample, args.feature, tb=args.tb, lab=args.lab)
