"""Etap 1 - archiwum: czy przepływy z labu (legalne vs atak) da się rozróżnić - stary i poprawiony CICFlowMeter.

Model RF uczony tylko na labie: losowy 5-fold CV oraz podział czasowy 50/50.
Stary CICFlowMeter kończył przepływ TCP na pierwszym FIN. Skrypty ataków wysyłały wtedy
"Connection: close" (pierwszy FIN od serwera), a generator ruchu legalnego nie (pierwszy
FIN od klienta) - stary program odcinał więc od ataków charakterystyczne
"przepływy-ogony", po których model rozpoznawał atak. Poprawiony CICFlowMeter tworzy
jeden przepływ na połączenie TCP i ta sztuczna różnica znika.

Uruchomienie: python -m src.archiwum.etap1_transfer.lab_separability
Wynik: results/lab_separability.csv, results/lab_ks_benign_vs_attack.csv
"""
from __future__ import annotations

import pandas as pd
from scipy.stats import ks_2samp
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

from src import config
from src.archiwum.etap1_transfer.transfer_algorithms import lab_time_split
from src.data.distrinet import DISTRINET_FINGERPRINT, load_own_engelen_processed
from src.data.preprocess import drop_identifiers, load_own_processed


def features(own, drop=()):
    X = drop_identifiers(own).select_dtypes("number").drop(columns=["y"])
    return X.drop(columns=[c for c in drop if c in X.columns])


def evaluate(own, name, drop=()):
    X, y = features(own, drop), own["y"].to_numpy()
    rf = RandomForestClassifier(300, class_weight="balanced", n_jobs=-1, random_state=config.RANDOM_SEED)
    cv_pred = cross_val_predict(rf, X, y, cv=StratifiedKFold(5, shuffle=True, random_state=config.RANDOM_SEED))
    train_part, test_part = lab_time_split(own, 0.5)
    time_pred = rf.fit(X.loc[train_part.index], train_part["y"]).predict(X.loc[test_part.index])
    y_time = test_part["y"].to_numpy()
    row = {"wariant": name, "n_przeplywow": len(own), "n_BENIGN": int((y == 0).sum()),
           "cv_recall": recall_score(y, cv_pred), "cv_FPR": cv_pred[y == 0].mean(),
           "czas_recall": recall_score(y_time, time_pred), "czas_FPR": time_pred[y_time == 0].mean()}
    print({k: (round(v, 3) if isinstance(v, float) else v) for k, v in row.items()})
    return row


def main():
    old, new = load_own_processed(), load_own_engelen_processed()
    rows = [evaluate(old, "stary CICFlowMeter"),
            evaluate(new, "poprawiony CICFlowMeter"),
            evaluate(new, "poprawiony, bez odcisku hosta", DISTRINET_FINGERPRINT)]
    pd.DataFrame(rows).to_csv(config.RESULTS_DIR / "lab_separability.csv", index=False)

    X = features(new)
    benign, attack = X[new["y"].to_numpy() == 0], X[new["y"].to_numpy() == 1]
    ks = pd.DataFrame({"KS": {c: ks_2samp(benign[c], attack[c]).statistic for c in X.columns if X[c].nunique() > 1}})
    ks["med_BENIGN"], ks["med_atak"] = benign.median(), attack.median()
    ks = ks.sort_values("KS", ascending=False)
    print(ks.head(10).round(3))
    ks.to_csv(config.RESULTS_DIR / "lab_ks_benign_vs_attack.csv")


if __name__ == "__main__":
    main()
