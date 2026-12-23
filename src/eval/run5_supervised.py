"""Klasyczny ML (Random Forest, XGBoost, LightGBM) na labie trudnym run5/run5b.

Protokoły dobrane tak, żeby wynik był porównywalny z RL (src/rl/run5_rl.py):
  hostsplit        - ten sam rozłączny podział hostów co RL: trening na próbce Distrinet
                     (te same 200 tys.) i hostach treningowych, test na hostach testowych
                     (+ test Distrinet, czy model nie zapomniał CIC); raportujemy też
                     wynik na hostach walidacyjnych, bo po nich RL wybiera punkt,
  hostsplit_dombal - jak wyżej, ale z równymi wagami domen Distrinet : lab, tak jak
                     RL uczy się na obu środowiskach po równo (uczciwe porównanie),
  hostsplit_trval  - trening obejmuje też hosty walidacyjne (więcej danych niż RL;
                     tylko tu model widzi profil "forms" spoza testu - client3),
  dn_only          - trening wyłącznie na Distrinet, test na całym nagraniu.
Zestawy cech: ctx / ctx_nofwd / ctx_tempo (drzewom log1p nic nie zmienia).
Dodatkowo czas predykcji na jeden przepływ w mikrosekundach.

Uruchomienie: python -m src.eval.run5_supervised [--lab run5|run5b]
Wynik: results/<lab>_supervised.csv
"""
from __future__ import annotations

import argparse
import sys
import time

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier

from src import config
from src.data.context_features import add_context_features
from src.data.distrinet import LAB_LOADERS
from src.rl.make_dataset import _to_arrays, distrinet_splits
from src.rl.run5_rl import HOST_SPLITS

SEED = config.RANDOM_SEED
FEATURES = ["ctx", "ctx_nofwd", "ctx_tempo"]


def models():
    return {
        "RandomForest": lambda: RandomForestClassifier(200, class_weight="balanced", n_jobs=-1,
                                                       random_state=SEED),
        "XGBoost": lambda: XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1,
                                         n_jobs=-1, random_state=SEED),
        "LightGBM": lambda: LGBMClassifier(n_estimators=300, num_leaves=63, is_unbalance=True,
                                           random_state=SEED, verbose=-1),
    }


def metrics(pred, y, meta=None):
    pred, y = pred.astype(bool), y.astype(bool)
    recall, fpr = float(pred[y].mean()), float(pred[~y].mean())
    out = {"recall": recall, "FPR": fpr, "bal_acc": (recall + 1 - fpr) / 2}
    if meta is not None:
        role, labels = meta["role"].to_numpy(), meta["Label"].to_numpy()
        if (role == "slow").any():
            out["rec_slow_hosts"] = float(pred[y & (role == "slow")].mean())
        for attack_type in sorted(set(labels[y])):
            out[f"rec_{attack_type.split(' - ')[-1].replace(' ', '')}"] = float(
                pred[y & (labels == attack_type)].mean())
        host = meta["host"].to_numpy()
        for name in sorted(set(host[(role == "client") & ~y])):
            out[f"fpr_{name}"] = float(pred[(host == name) & ~y].mean())
    return out


def part(df, hosts, feature):
    mask = df["host"].isin(hosts).to_numpy()
    X, y = _to_arrays(df[mask], feature)[:2]
    return X, y, df.loc[mask, ["role", "Label", "host"]].reset_index(drop=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", default="run5", choices=list(HOST_SPLITS))
    lab = parser.parse_args().lab
    split = HOST_SPLITS[lab]
    out_csv = config.RESULTS_DIR / f"{lab}_supervised.csv"
    df = add_context_features(LAB_LOADERS[lab]()).sort_values("Timestamp", kind="stable").reset_index(drop=True)
    all_hosts = sorted(df["host"].unique())
    rows = []
    for feature in FEATURES:
        (X_dn, y_dn, *_), _, (X_dn_test, y_dn_test, *_) = distrinet_splits(feature)
        train_part, val_part, test_part = (part(df, split[k], feature) for k in ("train", "val", "test"))
        full = part(df, all_hosts, feature)
        X_mixed = np.vstack([X_dn, train_part[0]])
        y_mixed = np.concatenate([y_dn, train_part[1]])
        domain_weights = np.concatenate([np.ones(len(y_dn)),
                                         np.full(len(train_part[1]), len(y_dn) / len(train_part[1]))])
        protocols = {
            "hostsplit": (X_mixed, y_mixed, None, {"val": val_part, "test": test_part}),
            "hostsplit_dombal": (X_mixed, y_mixed, domain_weights, {"val": val_part, "test": test_part}),
            "hostsplit_trval": (np.vstack([X_dn, train_part[0], val_part[0]]),
                                np.concatenate([y_dn, train_part[1], val_part[1]]),
                                None, {"test": test_part}),
            "dn_only": (X_dn, y_dn, None, {"test": full}),
        }
        for proto, (X_train, y_train, sample_weight, evals) in protocols.items():
            for name, build in models().items():
                t0 = time.time()
                model = build().fit(X_train, y_train, sample_weight=sample_weight)
                row = {"protocol": proto, "feature": feature, "model": name}
                for split_name, (X, y, meta) in evals.items():
                    t1 = time.perf_counter()
                    pred = model.predict(X)
                    us_per_flow = (time.perf_counter() - t1) / len(X) * 1e6
                    m = metrics(pred, y, meta)
                    if split_name == "val":
                        row.update({"val_bal": m["bal_acc"], "val_FPR": m["FPR"]})
                    else:
                        row.update(m)
                        row["pred_us_per_flow"] = us_per_flow
                row["dn_test_bal"] = metrics(model.predict(X_dn_test), y_dn_test)["bal_acc"]
                rows.append(row)
                pd.DataFrame(rows).to_csv(out_csv, index=False)
                print(f"[{proto:9s} {feature:9s} {name:12s}] rec={row['recall']:.3f} "
                      f"FPR={row['FPR']:.4f} bal={row['bal_acc']:.3f}"
                      + (f" | val bal={row['val_bal']:.3f}" if "val_bal" in row else "")
                      + f" | DN test bal={row['dn_test_bal']:.3f} ({time.time() - t0:.0f}s)",
                      flush=True)
    res = pd.DataFrame(rows)
    for proto in ("hostsplit", "hostsplit_dombal"):
        subset = res[res.protocol == proto]
        best = subset.loc[subset.val_bal.idxmax()]
        print(f"WYBOR PO WALIDACJI [{proto}]: {best.model} {best.feature} val={best.val_bal:.3f} -> "
              f"test rec={best.recall:.3f} FPR={best.FPR:.4f} bal={best.bal_acc:.3f}")
    print(f"Zapisano: {out_csv}")


if __name__ == "__main__":
    main()
