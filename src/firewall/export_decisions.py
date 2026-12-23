"""Etap E, krok 1: eksport decyzji agenta RL jako strumienia operacji na zaporze.

Agent (Windows, torch) przechodzi przez hosty testowe run5 dokładnie tak jak
w evaluate() (deterministycznie, w FirewallEnv), a każdy krok zapisujemy jako wiersz:
  t          - czas startu przepływu [s od początku testu],
  src        - Src IP (używany tylko do reguł, tak jak w nftables),
  y          - etykieta (1 = atak),
  action     - akcja agenta (ALLOW/BLOCK/ADD_RULE/REMOVE_RULE/NO_OP),
  op         - faktyczna operacja na zaporze: add (nowa reguła), del (zdjęcie
               reguły), once (jednorazowa blokada), "" (bez zmian),
  blocked    - czy przepływ został zablokowany w symulacji,
  infer_us   - czas decyzji agenta (model.predict na jednej obserwacji) [µs].
Plik odtwarza potem nftables_backend.py w WSL.

Uruchomienie: python -m src.firewall.export_decisions [--model ...]
Wynik: results/nft_decisions_<model>.csv
"""
from __future__ import annotations

import argparse
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import pandas as pd

from src import config
from src.data.context_features import add_context_features
from src.data.distrinet import load_lab_run5
from src.rl.firewall_env import Action, FirewallEnv
from src.rl.reward import REWARD_PRESETS
from src.rl.run5_rl import HOST_SPLIT, host_arrays
from src.rl.train import ALGOS

ACTION_NAMES = {Action.ALLOW: "ALLOW", Action.BLOCK: "BLOCK", Action.ADD_RULE: "ADD_RULE",
                Action.REMOVE_RULE: "REMOVE_RULE", Action.NO_OP: "NO_OP"}
MODELS = {
    "a2c_balanced_s46": ("a2c", "balanced", "run5_hostsplit_ctx_log_balanced_a2c_s46"),
    "a2c_avail_s43": ("a2c", "availability_first", "run5_hostsplit_ctx_log_avail_a2c_s43"),
    "ppo_balanced_s44": ("ppo", "balanced", "run5_hostsplit_ctx_log_balanced_ppo_s44"),
    "ppo_avail_s44": ("ppo", "availability_first", "run5_hostsplit_ctx_log_avail_ppo_s44"),
}


def export(key: str, df: pd.DataFrame):
    algo, preset, fname = MODELS[key]
    model = ALGOS[algo].load(config.EXPERIMENTS_DIR / "run5" / fname, device="cpu")
    X, y, sources = host_arrays(df, HOST_SPLIT["test"], "ctx_log")[:3]
    test_flows = df[df["host"].isin(HOST_SPLIT["test"])].sort_values("Timestamp", kind="stable")
    timestamps = pd.to_datetime(test_flows["Timestamp"].astype(str), format="ISO8601")
    start_times = (timestamps - timestamps.iloc[0]).dt.total_seconds().to_numpy()

    env = FirewallEnv(X, y, sources, weights=REWARD_PRESETS[preset])
    obs, _ = env.reset()
    rows = []
    for i in range(len(y)):
        had_rule = sources[i] in env._active_rules
        t0 = time.perf_counter()
        action, _ = model.predict(obs, deterministic=True)
        infer_us = (time.perf_counter() - t0) * 1e6
        action_id = int(action)
        obs, _, _, truncated, info = env.step(action_id)
        if had_rule:
            op = "del" if action_id == Action.REMOVE_RULE else ""
        else:
            op = {Action.ADD_RULE: "add", Action.BLOCK: "once"}.get(action_id, "")
        rows.append({"t": start_times[i], "src": sources[i], "y": int(y[i]), "action": ACTION_NAMES[action_id],
                     "op": op, "blocked": int(info["blocked"]), "infer_us": infer_us})
    out = pd.DataFrame(rows)
    path = config.RESULTS_DIR / f"nft_decisions_{key}.csv"
    out.to_csv(path, index=False)

    is_attack, is_blocked = out.y.astype(bool), out.blocked.astype(bool)
    recall, fpr = is_blocked[is_attack].mean(), is_blocked[~is_attack].mean()
    print(f"[{key}] {len(out):,} decyzji | recall={recall:.3f} FPR={fpr:.4f} bal={(recall + 1 - fpr) / 2:.3f}")
    print("  akcje:", out.action.value_counts().to_dict())
    print("  operacje na zaporze:", out.op.replace("", "brak").value_counts().to_dict())
    print(f"  czas decyzji agenta: mediana {out.infer_us.median():.0f} us, p99 {out.infer_us.quantile(.99):.0f} us")
    print(f"  zapisano {path}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", nargs="+", default=list(MODELS), choices=list(MODELS))
    args = parser.parse_args()
    df = add_context_features(load_lab_run5()).sort_values("Timestamp", kind="stable").reset_index(drop=True)
    for key in args.model:
        export(key, df)


if __name__ == "__main__":
    main()
