"""Archiwum (run3/run4): diagnoza polityk RL - wykrywanie wolnych ataków, użycie reguł, wpływ grup cech.

Odpowiada na trzy pytania o zapisane modele z experiments/presets (trenowane
wyłącznie na Distrinet; lab tylko do testu):

  1) Recall dla każdego wolnego hosta (rola "slow", run4) - czy zachowanie jest typu
     „wszystko albo nic” (wszystkie hosty slow naraz ~0 albo ~1).
  2) Skąd pochodzą trafienia: z trwałej reguły (źródło miało już regułę), z
     jednorazowego BLOCK czy z ADD_RULE; ile razy agent dodał i zdjął regułę.
  3) Która grupa cech kontekstu decyduje o blokadzie wolnych ataków: w próbce
     przepływów wolnych ataków podmieniamy grupę cech (bajty odpowiedzi bwd,
     bajty żądań fwd, tempo/liczba połączeń, czas trwania) na medianę ruchu
     legalnego labu i sprawdzamy, jak zmienia się P(blokada). Stan zapory = 0
     (źródło bez reguły), więc mierzymy samą decyzję polityki.

Historia: na run3/run4 z błędem sesji DVWA (302 -> login.php, zob. init_dvwa.sh)
decyzja zależała w 100% od cech bwd (stałe 287 B odpowiedzi ataków).

Uruchomienie: python -m src.archiwum.run3_run4.slow_diagnosis [--lab run4]
Wynik: results/slow_diagnosis_{lab}.csv
"""
from __future__ import annotations

import argparse
import sys

import numpy as np
import pandas as pd

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from src import config
from src.rl.firewall_env import Action, FirewallEnv
from src.rl.make_dataset import lab_test_arrays
from src.archiwum.run3_run4.preset_experiment import MODEL_DIR
from src.rl.reward import ALL_PRESETS, REWARD_PRESETS
from src.rl.train import ALGOS

GROUPS = {
    "bwd": lambda col: "bwd" in col,
    "fwd": lambda col: "fwd" in col,
    "tempo": lambda col: col.endswith("_n") or "dt" in col,
    "dur": lambda col: "dur" in col,
}


def trace(model, X, y, g, weights):
    env = FirewallEnv(X, y, g, weights=weights)
    obs, _ = env.reset()
    n = len(y)
    actions = np.empty(n, np.int8)
    blocked = np.zeros(n, bool)
    had_rule = np.zeros(n, bool)
    for i in range(n):
        had_rule[i] = g[i] in env._active_rules
        action, _ = model.predict(obs, deterministic=True)
        actions[i] = action
        obs, _, _, _, info = env.step(int(action))
        blocked[i] = info["blocked"]
    return actions, blocked, had_rule


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", default="run4", choices=["run3", "run4"])
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"])
    parser.add_argument("--presets", nargs="+", default=list(REWARD_PRESETS))
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44])
    parser.add_argument("--probe", type=int, default=3000, help="probka do podmiany cech")
    args = parser.parse_args()

    X, y, g, cols, meta = lab_test_arrays(lab=args.lab, with_meta=True)
    is_attack = y.astype(bool)
    role, host = meta["role"].to_numpy(), meta["host"].to_numpy()
    slow = is_attack & (role == "slow") if (role == "slow").any() else is_attack & (meta["pace"].to_numpy() >= 0.5)
    slow_hosts = sorted(set(host[is_attack & (role == "slow")]))
    rng = np.random.default_rng(0)
    slow_sample = X[rng.choice(np.where(slow)[0], min(args.probe, int(slow.sum())), replace=False)]
    benign_sample = X[rng.choice(np.where(~is_attack)[0], min(args.probe, int((~is_attack).sum())), replace=False)]
    benign_median = np.median(X[~is_attack], axis=0)

    def p_block(model, X_probe):
        firewall_state = np.zeros((len(X_probe), 3), np.float32)
        actions = model.predict(np.hstack([X_probe, firewall_state]), deterministic=True)[0]
        return float(np.isin(actions, [Action.BLOCK, Action.ADD_RULE]).mean())

    rows = []
    for algo in args.algos:
        for preset in args.presets:
            for seed in args.seeds:
                path = MODEL_DIR / f"{algo}_{preset}_s{seed}"
                model = ALGOS[algo].load(path, device="cpu")
                actions, blocked, had_rule = trace(model, X, y, g, ALL_PRESETS[preset])
                true_pos = is_attack & blocked
                row = {"algo": algo, "preset": preset, "seed": seed, "lab": args.lab,
                       "recall": blocked[is_attack].mean(), "FPR": blocked[~is_attack].mean(),
                       "rec_slow": blocked[slow].mean(),
                       "tp_z_reguly": had_rule[true_pos].mean() if true_pos.any() else np.nan,
                       "tp_z_BLOCK": ((~had_rule) & (actions == Action.BLOCK))[true_pos].mean() if true_pos.any() else np.nan,
                       "n_ADD": int(((~had_rule) & (actions == Action.ADD_RULE)).sum()),
                       "n_REMOVE": int((had_rule & (actions == Action.REMOVE_RULE)).sum()),
                       "p_blok_slow": p_block(model, slow_sample), "p_blok_benign": p_block(model, benign_sample)}
                for name, matches in GROUPS.items():
                    idx = [i for i, col in enumerate(cols) if matches(col)]
                    X_probe = slow_sample.copy()
                    X_probe[:, idx] = benign_median[idx]
                    row[f"p_blok_slow_{name}=benign"] = p_block(model, X_probe)
                for h in slow_hosts:
                    row[f"rec_{h}"] = blocked[is_attack & (host == h)].mean()
                rows.append(row)
                print(f"[diag] {algo} {preset} s{seed}: rec={row['recall']:.3f} slow={row['rec_slow']:.3f} "
                      f"P(blok|slow)={row['p_blok_slow']:.2f} "
                      + " ".join(f"{group}={row[f'p_blok_slow_{group}=benign']:.2f}" for group in GROUPS)
                      + (" | per host slow: " + " ".join(f"{row[f'rec_{h}']:.2f}" for h in slow_hosts)
                         if slow_hosts else ""), flush=True)

    res = pd.DataFrame(rows)
    out = config.RESULTS_DIR / f"slow_diagnosis_{args.lab}.csv"
    res.to_csv(out, index=False)
    print(f"Zapisano: {out}")


if __name__ == "__main__":
    main()
