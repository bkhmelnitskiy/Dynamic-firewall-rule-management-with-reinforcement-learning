"""Archiwum (run3/run4): punkty odniesienia dla dotrenowania RL w tym samym protokole lab A -> lab B.

Wszystkie metody są kalibrowane na jednym nagraniu labu (A) i testowane na innym (B),
tak samo jak w finetune_lab.py:
  - modele nadzorowane (RandomForest, XGBoost, LightGBM) na cechach kontekstu (ctx) oraz
    przepływu i kontekstu (flow+ctx), trenowane na A (bez IP - adres nie jest cechą),
  - statyczny limit nftables (meter + opcjonalny @ban): konfiguracja z siatki
    src/firewall/ratelimit_rules.py wybrana po bal_acc na A i oceniona na B
    (osobno najlepsza bez bana i z banem).

Dodatkowo (tak jak robust_train.py): modele nadzorowane uczone na mieszance
Distrinet (ta sama próbka 200 tys. co dla RL) + lab A, oceniane na labie B oraz na
teście Distrinet (czy uczenie na labie nie psuje wyników w domenie źródłowej);
dla porównania też modele uczone tylko na labie A, ocenione na teście Distrinet.

Uruchomienie: python -m src.archiwum.run3_run4.lab_to_lab_baselines [--train-lab run3 --test-lab run4]
Wynik: results/lab_to_lab_baselines_{A}_{B}.csv
"""
from __future__ import annotations

import argparse
import sys
from itertools import product

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd

from src import config
from src.data.context_features import add_context_features
from src.data.distrinet import LAB_LOADERS
from src.archiwum.etap1_transfer.context_eval import feature_sets, lab_metrics, models
from src.firewall.ratelimit_rules import BANS, BURSTS, RATES, metrics, prepare, simulate
from src.rl.make_dataset import distrinet_splits, lab_test_arrays


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-lab", default="run3", choices=list(LAB_LOADERS))
    parser.add_argument("--test-lab", default="run4", choices=list(LAB_LOADERS))
    args = parser.parse_args()
    lab_a = add_context_features(LAB_LOADERS[args.train_lab]())
    lab_b = add_context_features(LAB_LOADERS[args.test_lab]())
    slow_b = (lab_b["role"] == "slow").to_numpy() if "role" in lab_b else np.zeros(len(lab_b), bool)
    rows = []

    feature_cols = feature_sets(lab_a)
    pos_weight = (lab_a.y == 0).sum() / max((lab_a.y == 1).sum(), 1)
    for feature_set in ("ctx", "flow+ctx"):
        cols = feature_cols[feature_set]
        for name, make_model in models(pos_weight).items():
            pred = make_model().fit(lab_a[cols], lab_a["y"]).predict(lab_b[cols]).astype(int)
            scores = lab_metrics(pred, lab_b)
            if slow_b.any():
                scores["rec_slow_hosts"] = pred[(lab_b.y == 1).to_numpy() & slow_b].mean()
            rows.append({"metoda": f"{name} ({feature_set})", **scores})
            print(f"  {name:12s} {feature_set:9s} rec={scores['recall']:.3f} FPR={scores['FPR']:.4f} "
                  f"bal={scores['bal_acc']:.3f}", flush=True)

    dn_train, _, dn_test = distrinet_splits("ctx")
    X_a, y_a, _, cols_a = lab_test_arrays(lab=args.train_lab)
    X_b, y_b, _, _ = lab_test_arrays(lab=args.test_lab)

    def bal(pred, y):
        return (pred[y == 1].mean() + 1 - pred[y == 0].mean()) / 2

    for mix in ("tylko lab A", "Distrinet + lab A"):
        X_train = X_a if mix == "tylko lab A" else np.vstack([dn_train[0], X_a])
        y_train = y_a if mix == "tylko lab A" else np.r_[dn_train[1], y_a]
        for name, make_model in models((y_train == 0).sum() / max((y_train == 1).sum(), 1)).items():
            model = make_model().fit(X_train, y_train)
            pred_b, pred_dn = model.predict(X_b).astype(int), model.predict(dn_test[0]).astype(int)
            rows.append({"metoda": f"{name} (ctx, {mix})", "recall": pred_b[y_b == 1].mean(),
                         "FPR": pred_b[y_b == 0].mean(), "bal_acc": bal(pred_b, y_b),
                         "dn_test_bal": bal(pred_dn, dn_test[1])})
            print(f"  {rows[-1]['metoda']}: bal B={rows[-1]['bal_acc']:.3f} "
                  f"DN test={rows[-1]['dn_test_bal']:.3f}", flush=True)

    prepared_a, prepared_b = prepare(LAB_LOADERS[args.train_lab]()), prepare(LAB_LOADERS[args.test_lab]())
    grid = []
    for rate, burst, ban in product(RATES, BURSTS, BANS):
        grid.append((rate, burst, ban, metrics(simulate(prepared_a, rate, burst, ban), prepared_a)["bal_acc"]))
    grid_df = pd.DataFrame(grid, columns=["rate", "burst", "ban_s", "bal_A"])
    for kind, sub in (("limit", grid_df[grid_df.ban_s == 0]), ("limit+ban", grid_df[grid_df.ban_s > 0])):
        best = sub.loc[sub.bal_A.idxmax()]
        scores = metrics(simulate(prepared_b, best.rate, int(best.burst), best.ban_s), prepared_b)
        rows.append({"metoda": f"{kind} nftables (wybór na {args.train_lab}: "
                               f"{best.rate:g}/s b{int(best.burst)} ban{int(best.ban_s)}s)",
                     **scores, "bal_A": best.bal_A})
        print(f"  {rows[-1]['metoda']}: rec={scores['recall']:.3f} FPR={scores['FPR']:.4f} "
              f"bal={scores['bal_acc']:.3f}", flush=True)

    res = pd.DataFrame(rows)
    out = config.RESULTS_DIR / f"lab_to_lab_baselines_{args.train_lab}_{args.test_lab}.csv"
    res.to_csv(out, index=False)
    pd.set_option("display.width", 220)
    print(res.round(3).to_string(index=False))
    print(f"Zapisano: {out}")


if __name__ == "__main__":
    main()
