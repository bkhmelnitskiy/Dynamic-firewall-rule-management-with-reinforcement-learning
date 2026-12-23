"""Etap 1 - archiwum: ocena cech kontekstu na labie run2 (poprawiony CICFlowMeter) i poprawionym CIC-IDS2017.

Zestawy cech:
  flow     - cechy pojedynczego przepływu (bez identyfikatorów i odcisku hosta),
  ctx      - tylko cechy kontekstu (agregaty źródła w oknach 1/5/30 s),
  flow+ctx - oba.
Eksperymenty:
  E1 lab      - tylko lab run2: (a) GroupKFold po oknach ataków (przepływy jednego
                przebiegu ataku nie trafiają jednocześnie do treningu i testu; ruch legalny
                w 60-sekundowych blokach), (b) podział czasowy 50/50.
  E2 DN->lab  - trening na poprawionym CIC-IDS2017 (Distrinet), test na całym labie.
  E3 DN+lab   - Distrinet + pierwsza połowa labu (po czasie) -> druga połowa labu.
Metryki: recall, FPR, zrównoważona trafność, recall dla każdego tempa ataku i każdej klasy.

Uruchomienie: python -m src.archiwum.etap1_transfer.context_eval
Wynik: results/context_eval.csv (+ log)
"""
from __future__ import annotations

import time

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from xgboost import XGBClassifier

from src import config
from src.data.context_features import add_context_features, context_columns
from src.data.distrinet import DISTRINET_FINGERPRINT, load_distrinet_processed, load_lab_run2
from src.data.preprocess import IDENTIFIER_COLUMNS

SEED = config.RANDOM_SEED
EXTRA = ["y", "pace", "window", "ICMP Code", "ICMP Type"]
PACES = [0.0, 0.1, 0.5, 2.0]


def models(pos_weight):
    return {
        "RandomForest": lambda: RandomForestClassifier(200, class_weight="balanced", n_jobs=-1,
                                                       random_state=SEED),
        "XGBoost": lambda: XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1,
                                         scale_pos_weight=pos_weight, n_jobs=-1, random_state=SEED),
        "LightGBM": lambda: LGBMClassifier(n_estimators=300, num_leaves=63, is_unbalance=True,
                                           random_state=SEED, verbose=-1),
    }


def feature_sets(df):
    ctx = context_columns(df)
    flow = [c for c in df.select_dtypes("number").columns
            if c not in IDENTIFIER_COLUMNS + DISTRINET_FINGERPRINT + EXTRA + ctx]
    return {"flow": flow, "ctx": ctx, "flow+ctx": flow + ctx}


def lab_metrics(pred, lab):
    y = lab["y"].to_numpy()
    recall, fpr = pred[y == 1].mean(), pred[y == 0].mean()
    out = {"recall": recall, "FPR": fpr, "bal_acc": (recall + 1 - fpr) / 2}
    for pace in PACES:
        mask = (lab["pace"] == pace).to_numpy()
        out[f"rec_tempo_{pace:g}s"] = pred[mask].mean() if mask.any() else np.nan
    for lab_name in ["Web Attack - Brute Force", "Web Attack - Sql Injection", "Web Attack - XSS"]:
        mask = (lab["Label"] == lab_name).to_numpy()
        out[f"rec_{lab_name.split(' - ')[1]}"] = pred[mask].mean()
    return out


def time_halves(lab):
    times = pd.to_datetime(lab["Timestamp"].astype(str), format="ISO8601")
    first = times <= times.quantile(0.5)
    return lab[first], lab[~first]


def main():
    rows = []

    def log(exp, model, feature_set, pred, lab, extra=None):
        row = {"eksperyment": exp, "model": model, "cechy": feature_set, **lab_metrics(pred, lab), **(extra or {})}
        rows.append(row)
        print(f"  {exp:12s} {model:12s} {feature_set:9s} rec={row['recall']:.3f} FPR={row['FPR']:.3f} "
              f"bal={row['bal_acc']:.3f} | tempo 0/0.1/0.5/2: "
              + "/".join(f"{row[f'rec_tempo_{p:g}s']:.2f}" for p in PACES), flush=True)

    lab = add_context_features(load_lab_run2())
    print("Lab run2:", lab["Label"].value_counts().to_dict())
    print("Tempo ataku (liczba przeplywow):", lab.loc[lab.y == 1, "pace"].value_counts().sort_index().to_dict())
    fsets = feature_sets(lab)
    pos_weight_lab = (lab.y == 0).sum() / max((lab.y == 1).sum(), 1)

    times = pd.to_datetime(lab["Timestamp"].astype(str), format="ISO8601")
    groups = np.where(lab["window"] >= 0, lab["window"],
                      1000 + ((times - times.min()).dt.total_seconds() // 60).astype(int))
    for fs, cols in fsets.items():
        for name, make_model in models(pos_weight_lab).items():
            pred = np.zeros(len(lab), int)
            for train_idx, test_idx in GroupKFold(5).split(lab, lab["y"], groups):
                pred[test_idx] = (make_model().fit(lab.iloc[train_idx][cols], lab.iloc[train_idx]["y"])
                                  .predict(lab.iloc[test_idx][cols]))
            log("E1a lab-CV", name, fs, pred, lab)

    first, second = time_halves(lab)
    for fs, cols in fsets.items():
        for name, make_model in models(pos_weight_lab).items():
            log("E1b lab-czas", name, fs, make_model().fit(first[cols], first["y"]).predict(second[cols]), second)

    t0 = time.time()
    dn = add_context_features(load_distrinet_processed())
    print(f"Distrinet + kontekst: {len(dn):,} wierszy ({time.time() - t0:.0f}s)", flush=True)
    dn_train = dn.sample(frac=0.7, random_state=SEED)
    dn_test = dn.drop(dn_train.index).sample(100_000, random_state=SEED)
    pos_weight_dn = (dn_train.y == 0).sum() / max((dn_train.y == 1).sum(), 1)
    for fs, cols in fsets.items():
        for name, make_model in models(pos_weight_dn).items():
            train_df = dn_train.sample(500_000, random_state=SEED) if name == "RandomForest" else dn_train
            model = make_model().fit(train_df[cols], train_df["y"])
            pred_dn = model.predict(dn_test[cols])
            f1 = 2 * (pred_dn & dn_test.y.to_numpy()).sum() / (pred_dn.sum() + dn_test.y.sum())
            log("E2 DN->lab", name, fs, model.predict(lab[cols]), lab, {"F1_DN": f1})
            train_e3 = pd.concat([train_df, first])
            model_e3 = make_model().fit(train_e3[cols], train_e3["y"])
            log("E3 DN+lab", name, fs, model_e3.predict(second[cols]), second)

    res = pd.DataFrame(rows)
    res.to_csv(config.RESULTS_DIR / "context_eval.csv", index=False)
    pd.set_option("display.width", 250, "display.max_columns", 30)
    print(res.round(3).to_string())


if __name__ == "__main__":
    main()
