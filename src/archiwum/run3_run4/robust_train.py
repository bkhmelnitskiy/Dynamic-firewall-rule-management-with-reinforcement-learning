"""Archiwum (run3/run4): trening RL odporny na przeuczenie - Distrinet + lab A, wybór po walidacji, test na labie B.

Odpowiedź na dwa problemy:
  (1) agenci uczeni tylko na Distrinet przenoszą na lab skrót „stały rozmiar
      odpowiedzi = atak” (bal ~0,65-0,72),
  (2) samo dotrenowanie na labie (finetune_lab.py) grozi przeuczeniem do jednego
      nagrania i zapomnieniem domeny źródłowej.

Protokół (lab B i test Distrinet są używane dokładnie raz, na końcu):
  trening   - dwa równoległe środowiska: próbka Distrinet (200 tys., ta sama co w
              presets) i pierwsze 75% (po czasie) nagrania A - po równo z obu domen,
  walidacja - ostatnie 25% nagrania A + osobna próbka Distrinet (50 tys.); co --every
              kroków liczona jest bal_acc na obu, wynik = średnia; zapisywany jest punkt
              kontrolny z najlepszym wynikiem walidacji (wczesne zatrzymanie),
  test      - całe nagranie B (inna sesja, inne IP; w run4 hosty tylko z wolnymi
              atakami) + test Distrinet (100 tys., rozłączny z treningiem i walidacją).
Budżet kroków (--steps) jest ustalony z góry; punkt wybierany jest tylko po walidacji.

Warianty stanu (--feature): ctx (jak wcześniej), ctx_log (log1p - wyrównanie skal cech),
ctx_nofwd_log (bez rozmiarów żądań klienta - ablacja artefaktu labu: sam średni
rozmiar żądania rozdzielał klasy labu w 99,7%).
Inicjalizacja (--init): scratch (od zera na mieszance) albo dn (model z
experiments/presets, tylko dla --feature ctx; wtedy to dotrenowanie z powtórką
Distrinet zamiast samego labu).

Funkcje mixed_env i ValCheckpoint, pierwotnie zdefiniowane w tym pliku, są teraz
w src/rl/mixed_training.py (korzysta z nich też run5_rl.py).

Uruchomienie: python -m src.archiwum.run3_run4.robust_train --train-lab run3 --test-lab run4 --feature ctx_log
Wynik: results/rl_robust_{A}_{B}_{feature}_{init}.csv (+ _val.csv z przebiegiem walidacji)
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
from src.rl.make_dataset import distrinet_splits, lab_test_arrays
from src.rl.mixed_training import ValCheckpoint, mixed_env
from src.archiwum.run3_run4.preset_experiment import MODEL_DIR as DN_MODEL_DIR
from src.rl.reward import REWARD_PRESETS
from src.rl.train import ALGOS, evaluate

OUT_DIR = config.EXPERIMENTS_DIR / "robust"
VAL_FRAC = 0.25


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-lab", default="run3", choices=["run3", "run4", "run5"])
    parser.add_argument("--test-lab", default="run4", choices=["run3", "run4", "run5"])
    parser.add_argument("--feature", default="ctx_log", choices=["ctx", "ctx_log", "ctx_nofwd_log"])
    parser.add_argument("--init", default="scratch", choices=["scratch", "dn"])
    parser.add_argument("--algos", nargs="+", default=["ppo", "a2c"], choices=list(ALGOS))
    parser.add_argument("--preset", default="security_first", choices=list(REWARD_PRESETS))
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44])
    parser.add_argument("--steps", type=int, default=200_000)
    parser.add_argument("--every", type=int, default=10_000)
    args = parser.parse_args()
    assert args.train_lab != args.test_lab
    assert args.init == "scratch" or args.feature == "ctx", "modele presets maja stan 'ctx'"

    weights = REWARD_PRESETS[args.preset]
    dn_train, dn_val, dn_test = distrinet_splits(args.feature)
    X_a, y_a, g_a, _ = lab_test_arrays(feature=args.feature, lab=args.train_lab)
    cut = int(len(y_a) * (1 - VAL_FRAC))
    lab_train, lab_val = (X_a[:cut], y_a[:cut], g_a[:cut]), (X_a[cut:], y_a[cut:], g_a[cut:])
    X_b, y_b, g_b, _, meta_b = lab_test_arrays(feature=args.feature, lab=args.test_lab, with_meta=True)
    vals = {"lab": lab_val, "dn": dn_val[:3]}

    name = f"{args.train_lab}_{args.test_lab}_{args.feature}_{args.init}"
    if args.steps != 200_000:
        name += f"_{args.steps // 1000}k"
    if len(args.algos) == 1:
        name += f"_{args.algos[0]}"
    out_csv = config.RESULTS_DIR / f"rl_robust_{name}.csv"
    val_csv = config.RESULTS_DIR / f"rl_robust_{name}_val.csv"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[robust] {name}: trening DN {dn_train[0].shape} + {args.train_lab}[:75%] {lab_train[0].shape}; "
          f"walidacja {args.train_lab}[75%:] {lab_val[0].shape} + DN {dn_val[0].shape}; "
          f"test {args.test_lab} {X_b.shape} + DN {dn_test[0].shape}; {args.steps:,} krokow", flush=True)

    rows, val_rows = [], []
    for algo in args.algos:
        for seed in args.seeds:
            t0 = time.time()
            env = mixed_env([dn_train[:3], lab_train], weights)
            if args.init == "dn":
                model = ALGOS[algo].load(DN_MODEL_DIR / f"{algo}_{args.preset}_s{seed}", env=env, device="cpu")
            else:
                model = ALGOS[algo]("MlpPolicy", env, verbose=0, seed=seed, device="cpu")
            path = OUT_DIR / f"{name}_{algo}_s{seed}"
            tag = {"train_lab": args.train_lab, "test_lab": args.test_lab, "feature": args.feature,
                   "init": args.init, "algo": algo, "seed": seed}
            checkpoint = ValCheckpoint(vals, weights, args.every, path, tag, val_rows, val_csv)
            model.learn(total_timesteps=args.steps, callback=checkpoint, progress_bar=False)

            best = ALGOS[algo].load(path, device="cpu")
            m_b = evaluate(best, X_b, y_b, g_b, weights, meta=meta_b)
            m_dn = evaluate(best, *dn_test[:3], weights)
            rows.append({**tag, "best_step": checkpoint.best_step, "val": checkpoint.best, **m_b,
                         "dn_test_bal": m_dn["bal_acc"], "dn_test_recall": m_dn["recall"],
                         "dn_test_FPR": m_dn["FPR"]})
            pd.DataFrame(rows).to_csv(out_csv, index=False)
            print(f"  [{algo} s{seed}] best@{checkpoint.best_step:,} val={checkpoint.best:.3f} | TEST {args.test_lab}: "
                  f"rec={m_b['recall']:.3f} FPR={m_b['FPR']:.4f} bal={m_b['bal_acc']:.3f} "
                  + " ".join(f"{key[4:]}={value:.2f}" for key, value in m_b.items()
                             if key in ("rec_XSS", "rec_SqlInjection", "rec_BruteForce", "rec_slow_hosts"))
                  + f" | DN test bal={m_dn['bal_acc']:.3f} ({(time.time() - t0) / 60:.1f} min)", flush=True)

    res = pd.DataFrame(rows)
    cols = [c for c in ["bal_acc", "recall", "FPR", "rec_slow_hosts", "rec_SqlInjection", "dn_test_bal"] if c in res]
    pd.set_option("display.width", 220)
    print(res.groupby("algo")[cols].agg(["mean", "min", "max"]).round(3).to_string())
    print(f"Zapisano: {out_csv}")


if __name__ == "__main__":
    main()
