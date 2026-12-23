"""Trening agentów RL na labie trudnym run5/run5b z podziałem rozłącznym po hostach.

Główny eksperyment RL pracy. W run5 nie ma już skrótu "rozmiar żądania", więc agent
musi nauczyć się zachowania źródła (tempo, wzorzec odpowiedzi). Audyt run3/run4
pokazał, że niezależną jednostką jest host, a nie przepływ, dlatego:

  - hosty dzielimy rozłącznie na trening / walidację / test (w każdej części są
    atakujący i klienci, żaden host nie trafia do dwóch części),
  - trening: próbka Distrinet (ta sama 200 tys. co w eksperymencie presetów) i hosty
    treningowe labu, w dwóch równoległych środowiskach (mixed_training.mixed_env);
    mieszanka chroni przed przeuczeniem do labu i przed zapomnieniem CIC,
  - walidacja: hosty walidacyjne labu i próbka Distrinet; co --every kroków liczymy
    bal_acc i zapisujemy najlepszy punkt (mixed_training.ValCheckpoint),
  - test: hosty testowe labu i test Distrinet, liczony raz, na wybranym punkcie.
Cechy ctx_log (log1p), budżet kroków --steps ustalony z góry.

Podział hostów (HOST_SPLITS): w każdej części są atakujący mieszani i wolni oraz
klienci o różnych profilach. Walidacja musi zawierać ruchliwego klienta users:3
(client5) - bez niego polityka "dużo żądań = atak" blokowała go dopiero na teście,
a wybór punktu po walidacji tego nie wychwytywał. W run5b test ma pięciu legalnych
klientów, po jednym z każdego profilu (forms, poller, batch, users:3, single).

Uruchomienie (przykład):
  python -m src.rl.run5_rl --lab run5b --preset availability_first --tag avail
Wynik: results/rl_<lab>_hostsplit_<cechy>_<tag>.csv (+ _val.csv z przebiegiem walidacji),
       modele experiments/<lab>/.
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
from src.data.distrinet import LAB_LOADERS
from src.rl.make_dataset import _to_arrays, distrinet_splits
from src.rl.reward import REWARD_PRESETS
from src.rl.mixed_training import ValCheckpoint, mixed_env
from src.rl.train import ALGOS, evaluate


HOST_SPLIT = {
    "train": ["attacker1", "attacker2", "slow1", "slow2", "slow3", "slow4",
              "client1", "client2", "client4"],
    "val":   ["attacker3", "slow5", "slow6", "client5", "client3"],
    "test":  ["attacker4", "slow7", "slow8", "client6"],
}
HOST_SPLITS = {
    "run5": HOST_SPLIT,
    "run5b": {
        "train": HOST_SPLIT["train"] + ["client7"],
        "val":   HOST_SPLIT["val"] + ["client8"],
        "test":  HOST_SPLIT["test"] + ["client9", "client10", "client11", "client12"],
    },
}


def host_arrays(df, hosts, feature):
    subset = df[df["host"].isin(hosts)].copy()
    return _to_arrays(subset, feature)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--feature", default="ctx_log")
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--preset", default="security_first", choices=list(REWARD_PRESETS))
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44, 45, 46, 47])
    parser.add_argument("--steps", type=int, default=300_000)
    parser.add_argument("--every", type=int, default=10_000)
    parser.add_argument("--agg", default="min", choices=["mean", "min"],
                        help="wybor punktu po sredniej czy najgorszej z domen walidacji")
    parser.add_argument("--tag", default="valfix", help="sufiks nazwy wynikow/modeli")
    parser.add_argument("--lab", default="run5", choices=list(HOST_SPLITS))
    args = parser.parse_args()

    weights = REWARD_PRESETS[args.preset]
    split = HOST_SPLITS[args.lab]
    out_dir = config.EXPERIMENTS_DIR / args.lab
    df = add_context_features(LAB_LOADERS[args.lab]()).sort_values("Timestamp", kind="stable").reset_index(drop=True)
    meta_all = df[["pace", "role", "host", "Label"]].reset_index(drop=True)
    train_part = host_arrays(df, split["train"], args.feature)
    val_part = host_arrays(df, split["val"], args.feature)
    test_part = host_arrays(df, split["test"], args.feature)
    meta_test = meta_all[df["host"].isin(split["test"]).to_numpy()].reset_index(drop=True)
    dn_train, dn_val, dn_test = distrinet_splits(args.feature)

    for part, arrays in (("train", train_part), ("val", val_part), ("test", test_part)):
        X, y, groups = arrays[:3]
        print(f"[run5-rl] {part}: X={X.shape} ataki={y.mean():.1%} hosty={sorted(set(groups))}", flush=True)

    name = f"{args.lab}_hostsplit_{args.feature}_{args.tag}"
    out_csv = config.RESULTS_DIR / f"rl_{name}.csv"
    val_csv = config.RESULTS_DIR / f"rl_{name}_val.csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    vals = {"lab": val_part[:3], "dn": dn_val[:3]}

    rows, val_rows = [], []
    for algo in args.algos:
        for seed in args.seeds:
            t0 = time.time()
            env = mixed_env([dn_train[:3], train_part[:3]], weights)
            model = ALGOS[algo]("MlpPolicy", env, verbose=0, seed=seed, device="cpu")
            path = out_dir / f"{name}_{algo}_s{seed}"
            tag = {"feature": args.feature, "algo": algo, "seed": seed}
            checkpoint = ValCheckpoint(vals, weights, args.every, path, tag, val_rows, val_csv, agg=args.agg)
            model.learn(total_timesteps=args.steps, callback=checkpoint, progress_bar=False)

            best = ALGOS[algo].load(path, device="cpu")
            m_test = evaluate(best, *test_part[:3], weights, meta=meta_test)
            m_dn = evaluate(best, *dn_test[:3], weights)
            rows.append({**tag, "best_step": checkpoint.best_step, "val": checkpoint.best, **m_test,
                         "dn_test_bal": m_dn["bal_acc"]})
            pd.DataFrame(rows).to_csv(out_csv, index=False)
            print(f"  [{algo} s{seed}] best@{checkpoint.best_step:,} val={checkpoint.best:.3f} | TEST {args.lab}: "
                  f"rec={m_test['recall']:.3f} FPR={m_test['FPR']:.4f} bal={m_test['bal_acc']:.3f} "
                  + " ".join(f"{k[4:]}={v:.2f}" for k, v in m_test.items()
                             if k in ("rec_XSS", "rec_SqlInjection", "rec_BruteForce", "rec_slow_hosts"))
                  + " fpr_max_klient=" + f"{max([v for k, v in m_test.items() if k.startswith('fpr_')] or [0]):.3f}"
                  + f" | DN test bal={m_dn['bal_acc']:.3f} ({(time.time() - t0) / 60:.1f} min)", flush=True)

    res = pd.DataFrame(rows)
    cols = [c for c in ["bal_acc", "recall", "FPR", "rec_slow_hosts", "rec_SqlInjection",
                        "rec_XSS", "dn_test_bal"] if c in res]
    pd.set_option("display.width", 220)
    print(res.groupby("algo")[cols].agg(["mean", "min", "max"]).round(3).to_string())
    print(f"Zapisano: {out_csv}")


if __name__ == "__main__":
    main()
