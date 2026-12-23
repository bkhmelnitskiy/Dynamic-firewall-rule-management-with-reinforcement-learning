"""Etap 1 - archiwum: na jakich cechach opierają się modele ML i dlaczego model z CIC-IDS2017
nie wykrywa ataków z własnego labu.

1. Ważność cech: RF (impurity), XGBoost (gain), permutation importance (F1).
2. Wkład cech w decyzje XGBoost na naszych atakach (pred_contribs = SHAP dla drzew):
   które cechy "ciągną" predykcję w stronę BENIGN.
3. Porównanie rozkładów kluczowych cech: CIC legalny / CIC atak webowy / lab legalny / lab atak.
4. Test "pustych" przepływów: jak model radzi sobie z atakami webowymi z CIC, na które
   serwer odpowiedział.

Uruchomienie: python -m src.archiwum.etap1_transfer.feature_shift_analysis
Wynik: results/feature_importance.csv, results/feature_shift.csv (log: results/feature_shift_run.log)
"""
from __future__ import annotations

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.inspection import permutation_importance
from sklearn.metrics import recall_score

from src import config
from src.data.preprocess import drop_identifiers, load_own_processed, load_processed, split
from src.ml_baseline import random_forest, xgboost_model

pd.set_option("display.width", 220, "display.max_columns", 40)


def empty_mask(df: pd.DataFrame) -> pd.Series:
    return df["Total Length of Bwd Packets"] == 0


def main():
    cic = load_processed()
    own = load_own_processed()
    (X_train, y_train), _, (X_test, y_test) = split(cic)
    cols = list(X_train.columns)
    X_own = drop_identifiers(own)[cols]
    y_own = own["y"].to_numpy()

    print(">>> Trening RF i XGBoost (jak w baseline)...")
    rf = random_forest.build_model().fit(X_train, y_train)
    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    xgb_model = xgboost_model.build_model(scale_pos_weight=pos_weight).fit(X_train, y_train)

    gain = pd.Series(xgb_model.get_booster().get_score(importance_type="gain")).reindex(cols).fillna(0)
    rng = np.random.RandomState(config.RANDOM_SEED)
    idx = rng.choice(len(X_test), 50_000, replace=False)
    perm = {}
    for name, model in [("rf", rf), ("xgb", xgb_model)]:
        result = permutation_importance(model, X_test.iloc[idx], y_test.iloc[idx], scoring="f1",
                                        n_repeats=3, random_state=config.RANDOM_SEED, n_jobs=1)
        perm[name] = pd.Series(result.importances_mean, index=cols)
    importance = pd.DataFrame({
        "rf_impurity": pd.Series(rf.feature_importances_, index=cols),
        "xgb_gain": gain / gain.sum(),
        "rf_perm_f1": perm["rf"],
        "xgb_perm_f1": perm["xgb"],
    })
    importance["rank_mean"] = importance[["rf_impurity", "xgb_gain"]].rank(ascending=False).mean(axis=1)
    importance = importance.sort_values("rank_mean")
    print("\n=== Waznosc cech (top 15 wg sredniej rangi RF+XGB) ===")
    print(importance.head(15).round(4))

    proba_rf = rf.predict_proba(X_own)[:, 1]
    proba_xgb = xgb_model.predict_proba(X_own)[:, 1]
    print(f"\nRecall na labie: RF={recall_score(y_own, proba_rf > .5):.3f}  XGB={recall_score(y_own, proba_xgb > .5):.3f}")
    contrib = xgb_model.get_booster().predict(xgb.DMatrix(X_own[y_own == 1]), pred_contribs=True)
    shap_own = pd.Series(contrib[:, :-1].mean(axis=0), index=cols)
    cic_web = cic[cic.Label.str.startswith("Web")]
    contrib_cic = xgb_model.get_booster().predict(xgb.DMatrix(drop_identifiers(cic_web)[cols]), pred_contribs=True)
    shap_cic = pd.Series(contrib_cic[:, :-1].mean(axis=0), index=cols)
    print(f"Bias (log-odds bazowe): {contrib[0, -1]:.2f}")
    shap = pd.DataFrame({"shap_lab_atk": shap_own, "shap_cic_web": shap_cic})
    shap["roznica"] = shap.shap_lab_atk - shap.shap_cic_web
    print("\n=== Sredni wklad cech do log-odds 'atak' (XGB): lab vs CIC web-atak; top 12 wg |roznicy| ===")
    print(shap.reindex(shap.roznica.abs().sort_values(ascending=False).index).head(12).round(2))
    print(f"Suma log-odds: lab atak={contrib[:, :].sum(1).mean():.2f}, CIC web={contrib_cic.sum(1).mean():.2f}")

    top = importance.head(10).index.tolist()
    for extra in ["Total Length of Bwd Packets", "Total Backward Packets", "Flow Duration", "Init_Win_bytes_backward"]:
        if extra in cols and extra not in top:
            top.append(extra)
    groups = {
        "CIC_benign": cic[cic.y == 0], "CIC_web_atk": cic_web,
        "LAB_benign": own[own.y == 0], "LAB_atk": own[own.y == 1],
    }
    shift = pd.DataFrame({group: frame[top].median() for group, frame in groups.items()})
    for group, frame in groups.items():
        shift[f"zero%_{group}"] = (frame[top] == 0).mean() * 100
    low, high = cic_web[top].quantile(.05), cic_web[top].quantile(.95)
    lab_attacks = groups["LAB_atk"][top]
    shift["lab_poza_q05_q95_%"] = ((lab_attacks < low) | (lab_attacks > high)).mean() * 100
    print("\n=== Mediany i % zer kluczowych cech ===")
    print(shift.round(1))

    print("\n=== Udzial przeplywow 'pustych' (0 B od serwera) ===")
    for group, frame in groups.items():
        print(f"  {group:12s} {empty_mask(frame).mean()*100:5.1f}%  (n={len(frame)})")
    for label in sorted(cic_web.Label.unique()):
        frame = cic_web[cic_web.Label == label]
        print(f"  CIC {label:28s} pustych {empty_mask(frame).mean()*100:5.1f}%  (n={len(frame)})")

    X_web = drop_identifiers(cic_web)[cols]
    is_empty = empty_mask(cic_web).to_numpy()
    pred_web = xgb_model.predict_proba(X_web)[:, 1] > .5
    print(f"\nXGB na web-atakach CIC (caly zbior, w tym trening): puste recall={pred_web[is_empty].mean():.3f}, "
          f"niepuste recall={pred_web[~is_empty].mean():.3f} (n niepustych={int((~is_empty).sum())})")

    out = config.RESULTS_DIR
    importance.to_csv(out / "feature_importance.csv")
    shift.join(shap, how="left").to_csv(out / "feature_shift.csv")
    print(f"\nZapisano: {out/'feature_importance.csv'}, {out/'feature_shift.csv'}")


if __name__ == "__main__":
    main()
