"""Pokaz na żywo, krok 0: eksport sieci polityki agenta SB3 do numpy (.npz).

Agent na żywo działa w lekkim kontenerze z Linuksem, bez torch i SB3. Polityka PPO/A2C
z MlpPolicy to sieć MLP 28 -> 64 -> 64 -> 5 z aktywacją tanh, a decyzja deterministyczna
to argmax logitów action_net. Zapisujemy wagi i kolejność cech, a potem sprawdzamy,
że numpy daje dokładnie te same akcje co model.predict(deterministic=True) na prawdziwych
obserwacjach z hostów testowych run5.

Uruchomienie: python -m src.live.export_policy [--model a2c_avail_s43]
Wynik: experiments/live/policy_<model>.npz
"""
from __future__ import annotations

import argparse
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np

from src import config
from src.data.context_features import add_context_features
from src.data.distrinet import load_lab_run5
from src.firewall.export_decisions import MODELS
from src.rl.firewall_env import FirewallEnv
from src.rl.reward import REWARD_PRESETS
from src.rl.run5_rl import HOST_SPLIT, host_arrays
from src.rl.train import ALGOS

OUT = config.EXPERIMENTS_DIR / "live"


def numpy_policy(weights, obs):
    hidden = np.tanh(obs @ weights["W1"].T + weights["b1"])
    hidden = np.tanh(hidden @ weights["W2"].T + weights["b2"])
    return int(np.argmax(hidden @ weights["W3"].T + weights["b3"]))


def policy_arrays(model) -> dict:
    state = {k: v.cpu().numpy() for k, v in model.policy.state_dict().items()}
    return {"W1": state["mlp_extractor.policy_net.0.weight"], "b1": state["mlp_extractor.policy_net.0.bias"],
            "W2": state["mlp_extractor.policy_net.2.weight"], "b2": state["mlp_extractor.policy_net.2.bias"],
            "W3": state["action_net.weight"], "b3": state["action_net.bias"]}


def verify_numpy(model, weights_np, X, y, g, weights, tag="") -> None:
    env = FirewallEnv(X, y, g, weights=weights)
    obs, _ = env.reset()
    same = 0
    for _ in range(len(y)):
        sb3_action = int(model.predict(obs, deterministic=True)[0])
        same += sb3_action == numpy_policy(weights_np, obs.astype(np.float32))
        obs, *_ = env.step(sb3_action)
    print(f"[export] {tag}: zgodnosc akcji numpy vs SB3 = {same}/{len(y)}")
    assert same == len(y), "numpy nie odtwarza polityki"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="a2c_avail_s43", choices=list(MODELS))
    key = parser.parse_args().model
    algo, preset, fname = MODELS[key]
    model = ALGOS[algo].load(config.EXPERIMENTS_DIR / "run5" / fname, device="cpu")
    df = add_context_features(load_lab_run5()).sort_values("Timestamp", kind="stable").reset_index(drop=True)
    X, y, g, cols = host_arrays(df, HOST_SPLIT["test"], "ctx_log")
    weights_np = policy_arrays(model)
    verify_numpy(model, weights_np, X, y, g, REWARD_PRESETS[preset], key)

    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"policy_{key}.npz"
    np.savez(path, **weights_np, cols=np.array(cols), model=key, preset=preset)
    print(f"[export] zapisano {path}")


if __name__ == "__main__":
    main()
