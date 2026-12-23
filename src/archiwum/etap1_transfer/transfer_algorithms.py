"""Etap 1 - archiwum: trening na CIC-IDS2017, test na CIC-IDS2017 i na własnym labie.

Pytanie: czy któraś rodzina algorytmów przenosi się z danych publicznych na lab?
Algorytmy:
  LogReg     - regresja logistyczna (model liniowy),
  NaiveBayes - Gaussian Naive Bayes (probabilistyczny),
  kNN        - k najbliższych sąsiadów (oparty na przykładach),
  MLP        - sieć neuronowa (perceptron wielowarstwowy),
  LightGBM, CatBoost - inne implementacje gradient boostingu,
  IsoForest  - Isolation Forest, wykrywanie anomalii uczone tylko na ruchu legalnym
               (próg = 5% FPR na legalnym ruchu walidacyjnym z CIC),
  + RF i XGBoost jako punkt odniesienia.

Cechy skalowane: sign(x)*log1p(|x|), potem StandardScaler (cechy przepływu mają ciężkie ogony).
Wynik tego etapu: żadna rodzina algorytmów nie przeniosła się z CIC-IDS2017 na lab.

Uruchomienie: python -m src.archiwum.etap1_transfer.transfer_algorithms --feature-set all|knowledge|adversarial
              [--lab-train-frac 0.5] [--source cic|distrinet] --out plik.csv
"""
from __future__ import annotations

import argparse
import time

import numpy as np
import pandas as pd
import threadpoolctl

_make_ctl = threadpoolctl.ThreadpoolController._make_controller_from_path


def _safe_make_ctl(self, filepath):
    try:
        return _make_ctl(self, filepath)
    except OSError:
        return None


threadpoolctl.ThreadpoolController._make_controller_from_path = _safe_make_ctl

from catboost import CatBoostClassifier
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from src import config
from src.data.distrinet import DISTRINET_FINGERPRINT
from src.data.preprocess import drop_identifiers, load_own_processed, load_processed, split
from src.ml_baseline import random_forest, xgboost_model

pd.set_option("display.width", 220, "display.max_columns", 40)
SEED = config.RANDOM_SEED


def slog(X):
    return np.sign(X) * np.log1p(np.abs(X))


def scaled(model):
    return make_pipeline(FunctionTransformer(slog), StandardScaler(), model)


def stratified_sample(X, y, n, seed=SEED):
    if len(X) <= n:
        return X, y
    idx = (pd.Series(np.arange(len(y)), index=y.index).groupby(y.to_numpy(), group_keys=False)
           .apply(lambda group: group.sample(int(round(n * len(group) / len(y))), random_state=seed)))
    return X.iloc[idx.to_numpy()], y.iloc[idx.to_numpy()]


def build_models(pos_weight: float):
    return {
        "LogReg": (scaled(LogisticRegression(max_iter=2000, class_weight="balanced")), 300_000),
        "NaiveBayes": (scaled(GaussianNB()), None),
        "kNN (k=5)": (scaled(KNeighborsClassifier(n_neighbors=5, n_jobs=-1)), 200_000),
        "MLP": (scaled(MLPClassifier(hidden_layer_sizes=(64, 32), early_stopping=True,
                                     max_iter=50, random_state=SEED)), 300_000),
        "LightGBM": (LGBMClassifier(n_estimators=300, num_leaves=63, is_unbalance=True,
                                    random_state=SEED, verbose=-1), None),
        "CatBoost": (CatBoostClassifier(iterations=300, depth=8, auto_class_weights="Balanced",
                                        random_seed=SEED, verbose=0, thread_count=-1), None),
        "RandomForest": (random_forest.build_model(), None),
        "XGBoost": (xgboost_model.build_model(scale_pos_weight=pos_weight), None),
    }


def lab_metrics(pred, own):
    y = own["y"].to_numpy()
    recall = pred[y == 1].mean()
    fpr = pred[y == 0].mean()
    out = {"recall_lab": recall, "FPR_lab": fpr, "bal_acc_lab": (recall + 1 - fpr) / 2}
    for label in sorted(own.Label.unique()):
        if label != "BENIGN":
            out[f"rec_{label.replace('Web Attack - ', '')}"] = pred[(own.Label == label).to_numpy()].mean()
    return out


KNOWLEDGE_DROP = {
    "stala": ["Bwd PSH Flags", "Bwd URG Flags", "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk",
              "Fwd Avg Bulk Rate", "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"],
    "duplikat": ["Fwd Header Length.1", "Avg Fwd Segment Size"],
    "artefakt narzedzia": ["FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
                           "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
                           "Fwd PSH Flags", "Fwd URG Flags", "Subflow Fwd Packets", "Subflow Fwd Bytes",
                           "Subflow Bwd Packets", "Subflow Bwd Bytes", "Init_Win_bytes_backward"],
    "odcisk hosta": ["Init_Win_bytes_forward", "Fwd Header Length", "Bwd Header Length",
                     "min_seg_size_forward"],
}


def load_source(source: str):
    if source == "distrinet":
        from src.data.distrinet import load_distrinet_processed, load_own_engelen_processed
        return load_distrinet_processed(), load_own_engelen_processed()
    return load_processed(), load_own_processed()


def feature_set(name: str, all_cols: list[str], source: str = "cic") -> list[str]:
    if name == "all":
        return all_cols
    if name == "knowledge" and source == "distrinet":
        return [c for c in all_cols if c not in DISTRINET_FINGERPRINT]
    if name == "knowledge":
        drop = {c for group in KNOWLEDGE_DROP.values() for c in group}
        return [c for c in all_cols if c not in drop]
    if name == "adversarial":
        return (config.RESULTS_DIR / "selected_features.txt").read_text(encoding="utf-8").splitlines()
    raise ValueError(name)


def lab_time_split(own: pd.DataFrame, frac: float):
    iso = own["Timestamp"].astype(str).str.match(r"\d{4}-").all()
    times = pd.to_datetime(own["Timestamp"], dayfirst=not iso)
    order = np.argsort(times.to_numpy(), kind="stable")
    cut = int(len(own) * frac)
    return own.iloc[order[:cut]], own.iloc[order[cut:]]


def run(cols, label="", lab_train_frac=0.0, lab_eval_mask=None, source="cic"):
    cic, own = load_source(source)
    (X_train, y_train), (X_val, y_val), (X_test, y_test) = split(cic)
    cols = [c for c in cols if c in X_train.columns]
    X_train, X_val, X_test = X_train[cols], X_val[cols], X_test[cols]
    if lab_train_frac > 0:
        own_train, own_eval = lab_time_split(own, lab_train_frac)
        X_lab, y_lab = drop_identifiers(own_train)[cols], own_train["y"]
    else:
        own_eval = own if lab_eval_mask is None else own[lab_eval_mask]
        X_lab, y_lab = X_train.iloc[:0], y_train.iloc[:0]
    X_own = drop_identifiers(own_eval)[cols]
    X_test_s, y_test_s = stratified_sample(X_test, y_test, 100_000)
    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    print(f"Trening: CIC {len(X_train):,} + lab {len(X_lab):,}; test lab: {len(own_eval):,} "
          f"(BENIGN {(own_eval.y == 0).sum()})", flush=True)

    rows = []
    for name, (model, n_train) in build_models(pos_weight).items():
        t0 = time.time()
        X_fit, y_fit = stratified_sample(X_train, y_train, n_train) if n_train else (X_train, y_train)
        X_fit, y_fit = pd.concat([X_fit, X_lab]), pd.concat([y_fit, y_lab])
        model.fit(X_fit, y_fit)
        pred_cic, pred_lab = model.predict(X_test_s), model.predict(X_own)
        rows.append({"model": name, "n_train": len(X_fit), "F1_CIC": f1_score(y_test_s, pred_cic),
                     "FPR_CIC": pred_cic[y_test_s.to_numpy() == 0].mean(), **lab_metrics(pred_lab, own_eval),
                     "czas_s": time.time() - t0})
        print(f"  {name:12s} F1_CIC={rows[-1]['F1_CIC']:.3f} recall_lab={rows[-1]['recall_lab']:.3f} "
              f"FPR_lab={rows[-1]['FPR_lab']:.3f} ({rows[-1]['czas_s']:.0f}s)", flush=True)

    t0 = time.time()
    benign = pd.concat([X_train[y_train == 0].sample(500_000, random_state=SEED), X_lab[y_lab == 0]])
    iso = scaled(IsolationForest(n_estimators=200, max_samples=4096, random_state=SEED, n_jobs=-1))
    iso.fit(benign)
    threshold = np.quantile(iso.score_samples(X_val[y_val == 0]), 0.05)
    pred_cic = (iso.score_samples(X_test_s) < threshold).astype(int)
    pred_lab = (iso.score_samples(X_own) < threshold).astype(int)
    rows.append({"model": "IsoForest (anomalie)", "n_train": len(benign), "F1_CIC": f1_score(y_test_s, pred_cic),
                 "FPR_CIC": pred_cic[y_test_s.to_numpy() == 0].mean(), **lab_metrics(pred_lab, own_eval),
                 "czas_s": time.time() - t0})
    print(f"  IsoForest    F1_CIC={rows[-1]['F1_CIC']:.3f} recall_lab={rows[-1]['recall_lab']:.3f} "
          f"FPR_lab={rows[-1]['FPR_lab']:.3f}", flush=True)

    res = pd.DataFrame(rows).set_index("model")
    print(f"\n=== {label}; cech: {len(cols)} ===")
    print(res.round(3))
    return res


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--feature-set", default="all", choices=["all", "knowledge", "adversarial"])
    parser.add_argument("--lab-train-frac", type=float, default=0.0,
                        help="czesc labu (pierwsza po czasie) dolaczana do treningu; reszta = test")
    parser.add_argument("--source", default="cic", choices=["cic", "distrinet"],
                        help="cic = oryginalny CIC-IDS2017 + lab (stary CICFlowMeter); "
                             "distrinet = poprawiony CIC-IDS2017 + lab (poprawiony CICFlowMeter)")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    X_train0 = split(load_source(args.source)[0])[0][0]
    all_cols = [c for c in X_train0.columns if X_train0[c].nunique() > 1]
    cols = [c for c in feature_set(args.feature_set, all_cols, args.source) if c]
    print(f"Zestaw cech '{args.feature_set}' ({len(cols)}): {cols}")
    mask = None
    if args.feature_set == "adversarial" and args.lab_train_frac == 0:
        mask = np.load(config.RESULTS_DIR / "lab_test_mask.npy")
    label = f"zrodlo={args.source}, cechy={args.feature_set}, lab w treningu={args.lab_train_frac:.0%}"
    run(cols, label=label, lab_train_frac=args.lab_train_frac, lab_eval_mask=mask, source=args.source).to_csv(
        config.RESULTS_DIR / args.out)


if __name__ == "__main__":
    main()
