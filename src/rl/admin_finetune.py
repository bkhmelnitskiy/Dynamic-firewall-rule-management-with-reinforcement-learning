"""Douczenie agenta na podstawie zgłoszeń administratora (fałszywe bany legalnych klientów).

Skąd ten skrypt: w pokazie na żywo legalny klient po jednym nietypowym żądaniu
dostawał bana. Z punktu widzenia agenta to poprawne działanie (wzorzec przypominał
atak), ale w prawdziwej sieci taki błąd jest kosztowny. Administrator oznacza ban jako
fałszywy alarm (`run_live_demo.sh fp <host>`), a agent na żywo (src/live/live_agent.py)
zdejmuje ban i zapisuje obserwacje tego źródła do captures/admin_feedback/*.npz.

Douczenie odbywa się wsadowo, poza działającym agentem (agent na żywo ma stałe wagi):
  1. zgłoszenia -> obserwacje z etykietą "legalny" (y = 0),
  2. douczenie modelu bazowego w FirewallEnv na kilku strumieniach naraz (osobne
     środowisko na strumień, każda aktualizacja widzi wszystkie):
       - próbka Distrinet i hosty treningowe run5 - chronią przed zapomnieniem
         wykrywania ataków,
       - obserwacje ze zgłoszeń z karą za blokadę --fp-weight (domyślnie -40, mocniej
         niż zwykły FP, bo to potwierdzony fałszywy alarm),
     z augmentacją (--augment): warianty "to samo żądanie w innej chwili", zob. augment(),
  3. bramka na walidacji (hosty walidacyjne run5 i walidacja Distrinet): jeśli bal_acc
     spadnie o więcej niż --max-val-drop, nowa polityka nie jest wdrażana (chyba że
     --force), bo douczenie nie może "oślepić" agenta na ataki,
  4. eksport do numpy -> captures/policy_update.npz; agent na żywo sam ją przeładowuje.

Zawsze startujemy od modelu bazowego i bierzemy wszystkie dotychczasowe zgłoszenia
(wynik powtarzalny, bez dryfu po kolejnych douczeniach). Wynik na hostach testowych
run5 jest tylko raportowany, nic na nim nie wybieramy.

Uruchomienie: python -m src.rl.admin_finetune [--model a2c_avail_s43 --steps 60000]
              (albo bash src/live/run_live_demo.sh finetune)
Wynik: results/admin_finetune.csv, experiments/live/admin/*.zip,
       experiments/live/policy_<model>_admin.npz, captures/policy_update.npz
"""
from __future__ import annotations

import argparse
import dataclasses
import os
import sys
import time
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv

from src import config
from src.data.context_features import add_context_features
from src.data.distrinet import LAB_LOADERS
from src.firewall.export_decisions import MODELS
from src.live.export_policy import policy_arrays, verify_numpy
from src.live.live_agent import ContextTracker
from src.rl.firewall_env import FirewallEnv
from src.rl.make_dataset import distrinet_splits
from src.rl.reward import REWARD_PRESETS
from src.rl.run5_rl import HOST_SPLITS, host_arrays
from src.rl.train import ALGOS, evaluate

CAPTURES = config.ROOT / "src" / "capture" / "docker" / "captures"
OUT = config.EXPERIMENTS_DIR / "live"


def augment(flows: np.ndarray, k: int, jitter: float, rng) -> list[np.ndarray]:
    flows_sorted = flows[np.argsort(flows[:, 0], kind="stable")]
    triggering = ((flows_sorted[:, 5] == 1) & np.isin(flows_sorted[:, 4], (1, 2))
                  & ((flows_sorted[:, 1] > 0) | (flows_sorted[:, 2] > 0)))
    if not triggering.any() or k <= 0:
        return []
    out = []
    for _ in range(k):
        shifted = flows_sorted.copy()
        shifted[triggering, 0] += rng.uniform(-jitter, jitter, triggering.sum())
        shifted = shifted[np.argsort(shifted[:, 0], kind="stable")]
        tracker, X = ContextTracker(), []
        for start, fwd, bwd, dur, _, in_report in shifted:
            tracker.add("s", start, fwd, bwd, dur)
            if in_report == 1 and (fwd > 0 or bwd > 0):
                X.append(np.log1p(np.maximum(np.array(tracker.features("s", start), dtype=np.float32), 0)))
        out.append(np.stack(X))
    return out


def load_feedback(fb_dir: Path, n_feat: int, k: int = 0, jitter: float = 3.0, seed: int = 0):
    files = sorted(fb_dir.glob("fb_*.npz"))
    rng = np.random.default_rng(seed)
    X_parts, group_ids, info = [], [], []
    for i, path in enumerate(files):
        data = np.load(path)
        X = data["X"].astype(np.float32)
        if X.shape[1] != n_feat:
            raise ValueError(f"{path.name}: {X.shape[1]} cech, model oczekuje {n_feat}")
        variants = augment(data["flows"], k, jitter, rng) if "flows" in data.files else []
        for v, X_variant in enumerate([X] + variants):
            X_parts.append(X_variant)
            group_ids += [f"fb{i}_v{v}_{data['src']}"] * len(X_variant)
        info.append({"plik": path.name, "host": str(data["host"]), "obserwacji": len(X),
                     "zablokowane_wtedy": int(np.isin(data["action"], (1, 2)).sum()),
                     "wariantow": len(variants)})
    if not X_parts:
        return None, info
    X = np.concatenate(X_parts)
    return (X, np.zeros(len(X), dtype=np.int64), np.array(group_ids)), info


def blocked_share(model, X, y, g, weights) -> float:
    env = FirewallEnv(X, y, g, weights=weights)
    obs, _ = env.reset()
    blocked = []
    for _ in range(len(y)):
        obs, _, _, _, info = env.step(int(model.predict(obs, deterministic=True)[0]))
        blocked.append(info["blocked"])
    return float(np.mean(blocked))


def report(model, sets, weights, fb, holdout=None, fb_aug=None):
    out = {}
    for name, (X, y, g, meta) in sets.items():
        m = evaluate(model, X, y, g, weights, meta=meta)
        out.update({f"{name}_bal": m["bal_acc"], f"{name}_recall": m["recall"], f"{name}_FPR": m["FPR"]})
    out["admin_FPR"] = blocked_share(model, *fb, weights)
    if fb_aug is not None:
        out["admin_aug_FPR"] = blocked_share(model, *fb_aug, weights)
    if holdout is not None:
        out["holdout_FPR"] = blocked_share(model, *holdout, weights)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="a2c_avail_s43", choices=list(MODELS))
    parser.add_argument("--feedback-dir", type=Path, default=CAPTURES / "admin_feedback")
    parser.add_argument("--steps", type=int, default=60_000)
    parser.add_argument("--lr", type=float, default=1e-4, help="mniejszy niz w treningu - douczenie")
    parser.add_argument("--fp-weight", type=float, default=-40.0,
                        help="kara za blokade ruchu potwierdzonego przez administratora")
    parser.add_argument("--max-val-drop", type=float, default=0.02)
    parser.add_argument("--no-dn", action="store_true", help="bez Distrinet (szybciej, ryzyko zapomnienia)")
    parser.add_argument("--force", action="store_true", help="wdroz mimo nieudanej bramki walidacji")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--augment", type=int, default=20, help="wariantow czasowych na zgloszenie (0 = bez)")
    parser.add_argument("--jitter", type=float, default=3.0, help="maks. przesuniecie (s) przeplywow, ktore wywolaly ban")
    parser.add_argument("--holdout-dir", type=Path, default=None,
                        help="zgloszenia TYLKO do oceny (nie do treningu) - test uogolnienia")
    args = parser.parse_args()

    algo, preset, fname = MODELS[args.model]
    weights = REWARD_PRESETS[preset]
    admin_weights = dataclasses.replace(weights, false_positive=args.fp_weight)

    df = add_context_features(LAB_LOADERS["run5"]()).sort_values("Timestamp", kind="stable").reset_index(drop=True)
    split = HOST_SPLITS["run5"]
    meta_all = df[["pace", "role", "host", "Label"]].reset_index(drop=True)
    train_part = host_arrays(df, split["train"], "ctx_log")
    val_part = host_arrays(df, split["val"], "ctx_log")
    test_part = host_arrays(df, split["test"], "ctx_log")
    meta = {k: meta_all[df["host"].isin(split[k]).to_numpy()].reset_index(drop=True) for k in ("val", "test")}
    cols = train_part[3]

    fb, info = load_feedback(args.feedback_dir, len(cols), args.augment, args.jitter, args.seed)
    fb_eval = load_feedback(args.feedback_dir, len(cols))[0]
    holdout = load_feedback(args.holdout_dir, len(cols))[0] if args.holdout_dir else None
    fb_aug = load_feedback(args.feedback_dir, len(cols), 50, args.jitter, args.seed + 1000)[0]
    if fb is None:
        print(f"[admin] brak zgloszen w {args.feedback_dir} - nic do douczenia")
        return
    print(f"[admin] zgloszenia administratora ({len(info)}), z augmentacja {len(fb[0])} obserwacji:")
    print(pd.DataFrame(info).to_string(index=False))

    streams = [(train_part[:3], weights), (fb, admin_weights)]
    sets = {"val_lab": (*val_part[:3], meta["val"]), "test_lab": (*test_part[:3], meta["test"])}
    if not args.no_dn:
        dn_train, dn_val, _ = distrinet_splits("ctx_log")
        streams.insert(0, (dn_train[:3], weights))
        sets["val_dn"] = (*dn_val[:3], None)

    def make_env(X, y, g, stream_weights):
        return lambda: Monitor(FirewallEnv(X, y, g, weights=stream_weights, episode_len=2048, random_reset=True))
    vec_env = DummyVecEnv([make_env(*stream, stream_weights) for stream, stream_weights in streams])

    base_path = config.EXPERIMENTS_DIR / "run5" / fname
    base = ALGOS[algo].load(base_path, device="cpu")
    t0 = time.time()
    before = report(base, sets, weights, fb_eval, holdout, fb_aug)

    model = ALGOS[algo].load(base_path, env=vec_env, device="cpu",
                             custom_objects={"learning_rate": args.lr, "lr_schedule": lambda _: args.lr})
    model.set_random_seed(args.seed)
    model.learn(total_timesteps=args.steps, reset_num_timesteps=True, progress_bar=False)
    after = report(model, sets, weights, fb_eval, holdout, fb_aug)

    val_keys = [k for k in before if k.startswith("val_") and k.endswith("_bal")]
    drops = {k: before[k] - after[k] for k in val_keys}
    ok = all(drop <= args.max_val_drop for drop in drops.values())

    print(f"\n[admin] {args.model}: douczenie {args.steps:,} krokow, lr={args.lr:g}, kara admin FP={args.fp_weight:g} "
          f"({(time.time() - t0) / 60:.1f} min)")
    table = pd.DataFrame({"przed": before, "po": after}).round(4)
    print(table.to_string())
    print("[admin] bramka walidacji: " + ", ".join(f"{k} spadek {drop:+.4f}" for k, drop in drops.items())
          + f" -> {'OK' if ok else 'ODRZUCONO'} (limit {args.max_val_drop})")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    (OUT / "admin").mkdir(parents=True, exist_ok=True)
    model.save(OUT / "admin" / f"{args.model}_admin_{stamp}")

    deployed = ""
    if ok or args.force:
        arrays = policy_arrays(model)
        verify_numpy(model, arrays, *test_part[:3], weights, f"{args.model}+admin")
        name = f"{args.model}+admin({len(info)} zgl.)"
        archive = OUT / f"policy_{args.model}_admin.npz"
        np.savez(archive, **arrays, cols=np.array(cols), model=name, preset=preset)
        tmp = CAPTURES / "policy_update.tmp.npz"
        np.savez(tmp, **arrays, cols=np.array(cols), model=name, preset=preset)
        os.replace(tmp, CAPTURES / "policy_update.npz")
        deployed = str(CAPTURES / "policy_update.npz")
        print(f"[admin] wdrozono: {deployed} (agent na zywo przeladuje); archiwum {archive}")
    else:
        print("[admin] NIE wdrozono - douczenie pogorszyloby wykrywanie (uzyj --force, by wymusic)")

    row = {"czas": stamp, "model": args.model, "zgloszen": len(info), "obserwacji": len(fb_eval[0]),
           "augment": args.augment, "jitter": args.jitter, "holdout": str(args.holdout_dir or ""),
           "steps": args.steps, "lr": args.lr, "fp_weight": args.fp_weight, "dn": not args.no_dn,
           "seed": args.seed, "bramka_ok": ok, "wdrozono": bool(deployed),
           **{f"przed_{k}": v for k, v in before.items()}, **{f"po_{k}": v for k, v in after.items()}}
    out_csv = config.RESULTS_DIR / "admin_finetune.csv"
    pd.concat([pd.read_csv(out_csv), pd.DataFrame([row])] if out_csv.exists() else [pd.DataFrame([row])]
              ).to_csv(out_csv, index=False)
    print(f"[admin] wynik dopisany do {out_csv}")


if __name__ == "__main__":
    main()
