"""Ocena nagrania run5 (lab trudny): czy maskowanie ataków usunęło skróty z run3/run4.

Audyt run3/run4 (archiwum/run3_run4/lab_audit.py) pokazał, że jedna cecha
("średni rozmiar żądania > ok. 190 B") dawała bal 0,99, a podszycie się pod rozmiar
żądań zbijało recall do 0. Ten skrypt sprawdza run5:

  1. rozkłady cech - czy klasy nachodzą na siebie w rozmiarze żądania (fwd) i tempie,
  2. pojedyncza cecha - próg dobrany na run3/run4 i sprawdzony na run5: ile cech
     nadal samodzielnie daje wysoki bal (powinno być dużo mniej niż w run3/run4),
  3. transfer - LightGBM uczony na run3 / run4 / run3+run4, test na run5 (spadek bal
     oznacza, że detektor opierał się na skrótach, których w run5 nie ma; wykres 6),
  4. rozdzielność wewnątrz run5 - GroupKFold po hoście (host nie trafia do dwóch
     foldów): czy run5 w ogóle da się nauczyć,
  5. ablacje grup cech na run5 (ctx / bez fwd / samo tempo / cechy przepływu).

Uruchomienie: python -m src.eval.run5_eval
Wynik: results/run5_eval_single_feature.csv, run5_eval_transfer.csv, run5_eval_internal.csv
"""
from __future__ import annotations

import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold

from src import config
from src.data.context_features import add_context_features, context_columns
from src.data.distrinet import LAB_LOADERS
from src.rl.make_dataset import feature_columns

SEED = config.RANDOM_SEED
OUT = config.RESULTS_DIR
FWD, BWD = "Total Length of Fwd Packet", "Total Length of Bwd Packet"
pd.set_option("display.width", 250, "display.max_columns", 40, "display.max_rows", 120)


def lgbm():
    return LGBMClassifier(n_estimators=300, num_leaves=63, is_unbalance=True,
                          random_state=SEED, verbose=-1)


def bal(pred, y):
    pred, y = np.asarray(pred).astype(bool), np.asarray(y).astype(bool)
    return (pred[y].mean() + 1 - pred[~y].mean()) / 2


def load(run):
    return add_context_features(LAB_LOADERS[run]()).sort_values("Timestamp", kind="stable") \
        .reset_index(drop=True)


def per_type(pred, df):
    y = df.y.to_numpy().astype(bool)
    out = {"recall": pred[y].mean(), "FPR": pred[~y].mean(), "bal": bal(pred, y)}
    for attack_type in sorted(df.loc[y, "Label"].unique()):
        out[f"rec_{attack_type.split(' - ')[-1]}"] = pred[(df.Label == attack_type).to_numpy()].mean()
    if (df.role == "slow").any():
        out["rec_slow"] = pred[y & (df.role == "slow").to_numpy()].mean()
    return out


def groups_of(df):
    ctx = context_columns(df)
    return {
        "ctx (wszystkie)": ctx,
        "ctx bez fwd": [c for c in ctx if "fwd" not in c],
        "tempo (n, dt)": [c for c in ctx if c.endswith("_n") or "_dt_" in c],
        "tylko fwd": [c for c in ctx if "fwd" in c],
        "tylko bwd": [c for c in ctx if "bwd" in c],
        "przeplyw (bez ctx)": feature_columns(df, "flow"),
    }


def section_dist(labs):
    print("\n=== 1. Rozklady rozmiaru zadania (fwd) i odpowiedzi (bwd) per klasa ===")
    for run, df in labs.items():
        raw = LAB_LOADERS[run]()
        print(f"\n[{run}] {len(df):,} przeplywow, ataki {df.y.mean():.1%}")
        stats = raw.groupby("Label")[FWD].describe(percentiles=[.5, .95]).round(0)
        print("  fwd:", {k: (int(v["50%"]), int(v["95%"])) for k, v in stats.iterrows()})
        benign_fwd = raw.loc[raw.y == 0, FWD]
        for label in raw.Label.unique():
            if label == "BENIGN":
                continue
            attack_fwd = raw.loc[raw.Label == label, FWD]
            print(f"    {label.split(' - ')[-1]:12s} fwd<=95pct(BENIGN={int(benign_fwd.quantile(.95))}): "
                  f"{(attack_fwd <= benign_fwd.quantile(.95)).mean():.3f}")


def section_single(labs, trains):
    print("\n=== 2. Separowalnosc pojedyncza cecha (prog na A, test na run5) ===")
    run5 = labs["run5"]
    rows = []
    feats = context_columns(run5) + feature_columns(run5, "flow")
    for train_lab in trains:
        train_df = labs[train_lab]
        results = []
        for c in feats:
            x_train, x_run5 = train_df[c].to_numpy(float), run5[c].to_numpy(float)
            if np.nanstd(x_train) == 0:
                continue
            auc = roc_auc_score(train_df.y, np.nan_to_num(x_train))
            sign = 1 if auc >= 0.5 else -1
            candidates = np.unique(np.nanquantile(x_train, np.linspace(0.001, 0.999, 400)))
            threshold = max(candidates, key=lambda q: bal(sign * x_train > sign * q, train_df.y))
            results.append({"A": train_lab, "cecha": c, "bal_A": bal(sign * x_train > sign * threshold, train_df.y),
                            "bal_run5": bal(sign * x_run5 > sign * threshold, run5.y)})
        ranked = pd.DataFrame(results).sort_values("bal_run5", ascending=False)
        rows.append(ranked)
        print(f"\n[{train_lab} -> run5] top 8 pojedynczych cech wg bal_run5:")
        print(ranked.head(8).round(4).to_string(index=False))
        for level in (0.99, 0.95, 0.9, 0.8):
            print(f"  cech z bal_run5 >= {level}: {(ranked.bal_run5 >= level).sum()} / {len(ranked)}")
    pd.concat(rows).to_csv(OUT / "run5_eval_single_feature.csv", index=False)


def section_transfer(labs):
    print("\n=== 3. Transfer: LightGBM uczony na A -> test na run5 (ctx) ===")
    run5 = labs["run5"]
    cols = context_columns(run5)
    rows = []
    trains = {"run3": [labs["run3"]], "run4": [labs["run4"]],
              "run3+run4": [labs["run3"], labs["run4"]]}
    for name, parts in trains.items():
        train_df = pd.concat(parts)
        pred = lgbm().fit(train_df[cols], train_df.y).predict(run5[cols]).astype(bool)
        m = per_type(pred, run5)
        rows.append({"trening": name, **m})
        print(f"  [{name:9s} -> run5] " + " ".join(f"{k}={v:.3f}" for k, v in m.items()), flush=True)
    pd.DataFrame(rows).to_csv(OUT / "run5_eval_transfer.csv", index=False)


def section_internal(labs):
    print("\n=== 4. run5 wewnetrznie: GroupKFold po HOSCIE (uczciwa walidacja) ===")
    run5 = labs["run5"]
    hosts = run5.host.to_numpy()
    rows = []
    for name, cols in groups_of(run5).items():
        pred = np.zeros(len(run5), int)
        for train_idx, test_idx in GroupKFold(min(5, len(set(hosts)))).split(run5, run5.y, hosts):
            pred[test_idx] = (lgbm().fit(run5.iloc[train_idx][cols], run5.iloc[train_idx].y)
                              .predict(run5.iloc[test_idx][cols]))
        m = per_type(pred.astype(bool), run5)
        rows.append({"cechy": name, "n_cech": len(cols), **m})
        print(f"  {name:20s} ({len(cols):2d}) " + " ".join(f"{k}={v:.3f}" for k, v in m.items()), flush=True)
    pd.DataFrame(rows).to_csv(OUT / "run5_eval_internal.csv", index=False)


def main():
    labs = {run: load(run) for run in ("run3", "run4", "run5")}
    section_dist(labs)
    section_single(labs, ["run3", "run4"])
    section_transfer(labs)
    section_internal(labs)
    print("\nZapisano: results/run5_eval_*.csv")


if __name__ == "__main__":
    main()
