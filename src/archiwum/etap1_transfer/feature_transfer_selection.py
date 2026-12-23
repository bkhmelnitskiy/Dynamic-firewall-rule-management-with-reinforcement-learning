"""Etap 1 - archiwum: porównanie cech CIC-IDS2017 i własnego labu, wybór cech, które się przenoszą.

Krok 1 - filtr formalny: cechy stałe (w CIC) i duplikaty innych kolumn.
Krok 2 - przesunięcie rozkładu każdej cechy (test KS):
          legalny CIC (port 80) vs legalny lab -> różnica środowiska,
          atak webowy CIC vs atak z labu       -> różnica ataków.
Krok 3 - adversarial validation (walidacja domeny): klasyfikator RF uczy się
          odróżniać legalny ruch CIC:80 od legalnego ruchu labu. Iteracyjnie usuwamy cechę,
          po której najłatwiej rozpoznać domenę, aż AUC domeny spadnie poniżej PROG_AUC.
          Używamy tylko połowy legalnego ruchu z labu (bez etykiet ataków) - druga połowa
          legalnego ruchu i wszystkie ataki z labu zostają na uczciwy test.

Uruchomienie: python -m src.archiwum.etap1_transfer.feature_transfer_selection
Wynik: results/feature_comparison.csv, results/feature_selection_curve.csv,
       results/selected_features.txt (zestaw cech "adversarial" dla transfer_algorithms.py),
       results/lab_test_mask.npy (które przepływy labu zostały na test)
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_score

from src import config
from src.data.preprocess import drop_identifiers, load_own_processed, load_processed, split
from src.ml_baseline import xgboost_model

pd.set_option("display.width", 220, "display.max_columns", 40, "display.max_rows", 100)
SEED = config.RANDOM_SEED
PROG_AUC = 0.75


def main():
    cic = load_processed()
    own = load_own_processed()
    (X_train, y_train), _, _ = split(cic)
    cols = list(X_train.columns)
    X_cic = drop_identifiers(cic)[cols]
    X_own = drop_identifiers(own)[cols]

    rng = np.random.RandomState(SEED)
    benign_idx = np.where(own.y == 0)[0]
    rng.shuffle(benign_idx)
    sel_idx, test_benign_idx = benign_idx[: len(benign_idx) // 2], benign_idx[len(benign_idx) // 2:]
    test_mask = np.zeros(len(own), bool)
    test_mask[test_benign_idx] = True
    test_mask[own.y.to_numpy() == 1] = True

    const = [c for c in cols if X_cic[c].nunique() <= 1]
    sample = X_cic.sample(200_000, random_state=SEED)
    dup = {}
    keep_first = []
    for c in cols:
        if c in const:
            continue
        twin = next((k for k in keep_first if np.array_equal(sample[c].to_numpy(), sample[k].to_numpy())), None)
        if twin:
            dup[c] = twin
        else:
            keep_first.append(c)
    print(f"Stale w CIC ({len(const)}): {const}")
    print(f"Duplikaty ({len(dup)}): {dup}")

    cic_benign80 = cic[(cic["Destination Port"] == 80) & (cic.y == 0)]
    cic_web = cic[cic.Label.str.startswith("Web")]
    lab_benign, lab_attack = own[own.y == 0], own[own.y == 1]
    comp = pd.DataFrame(index=cols)
    comp["KS_benign"] = [ks_2samp(cic_benign80[c], lab_benign[c]).statistic for c in cols]
    comp["KS_atak"] = [ks_2samp(cic_web[c], lab_attack[c]).statistic for c in cols]
    comp["med_CIC_benign80"] = cic_benign80[cols].median()
    comp["med_LAB_benign"] = lab_benign[cols].median()
    comp["med_CIC_web"] = cic_web[cols].median()
    comp["med_LAB_atak"] = lab_attack[cols].median()
    comp["status"] = ""
    comp.loc[const, "status"] = "stala"
    for c, original in dup.items():
        comp.loc[c, "status"] = f"duplikat: {original}"

    dom_X = pd.concat([cic_benign80[cols].sample(4000, random_state=SEED), own.iloc[sel_idx][cols]])
    dom_y = np.r_[np.zeros(4000), np.ones(len(sel_idx))]
    feats = [c for c in keep_first]
    pos_weight = (y_train == 0).sum() / max((y_train == 1).sum(), 1)
    train_idx = y_train.sample(300_000, random_state=SEED).index
    X_train_s, y_train_s = X_train.loc[train_idx], y_train.loc[train_idx]
    X_own_test, y_own_test = X_own[test_mask], own.y.to_numpy()[test_mask]

    curve, removed, selected = [], [], None
    while len(feats) > 3:
        domain_clf = RandomForestClassifier(n_estimators=150, max_depth=8, class_weight="balanced",
                                            random_state=SEED, n_jobs=-1)
        auc = cross_val_score(domain_clf, dom_X[feats], dom_y, cv=5, scoring="roc_auc").mean()
        model = xgboost_model.build_model(scale_pos_weight=pos_weight).fit(X_train_s[feats], y_train_s)
        pred = model.predict(X_own_test[feats])
        recall, fpr = pred[y_own_test == 1].mean(), pred[y_own_test == 0].mean()
        curve.append({"krok": len(removed), "usunieta": removed[-1] if removed else "-", "n_cech": len(feats),
                      "AUC_domeny": auc, "XGB_recall_lab": recall, "XGB_FPR_lab": fpr})
        print(f"  [{len(removed):2d}] n={len(feats):2d} AUC_dom={auc:.3f} XGB rec={recall:.3f} FPR={fpr:.3f}  "
              f"(usunieto: {curve[-1]['usunieta']})", flush=True)
        if auc < PROG_AUC and selected is None:
            selected = list(feats)
            break
        domain_clf.fit(dom_X[feats], dom_y)
        worst = feats[int(np.argmax(domain_clf.feature_importances_))]
        removed.append(worst)
        feats.remove(worst)
        comp.loc[worst, "status"] = f"przesuniecie domeny (krok {len(removed)})"
    if selected is None:
        selected = feats
    comp.loc[selected, "status"] = "WYBRANA"

    print(f"\nWybrane cechy ({len(selected)}): {selected}")
    print("\n=== Porownanie cech (posortowane wg KS_benign) ===")
    print(comp.sort_values("KS_benign", ascending=False).round(3))
    comp.to_csv(config.RESULTS_DIR / "feature_comparison.csv")
    pd.DataFrame(curve).to_csv(config.RESULTS_DIR / "feature_selection_curve.csv", index=False)
    (config.RESULTS_DIR / "selected_features.txt").write_text("\n".join(selected), encoding="utf-8")
    np.save(config.RESULTS_DIR / "lab_test_mask.npy", test_mask)


if __name__ == "__main__":
    main()
