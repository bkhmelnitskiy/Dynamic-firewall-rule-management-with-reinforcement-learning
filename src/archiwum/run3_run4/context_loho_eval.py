"""Archiwum (run3/run4): leave-one-host-out (LOHO) na labie run3 oraz główny protokół CIC-IDS2017 -> lab.

Kontekst: w run2 cechy kontekstu dały recall 1,000, ale były tam tylko 2 źródła
(1 klient + 1 atakujący), więc „kontekst” mógł być po prostu odciskiem konkretnego
hosta. run3 ma 6 klientów BENIGN i 4 atakujących (osobne IP, każdy atakujący miesza
tempa i typy ataków). Dwa uzupełniające się eksperymenty:

  E1 (główny protokół) Distrinet -> lab: trening wyłącznie na poprawionym CIC-IDS2017
     (Distrinet), test na całym labie. Wyniki rozbite na hosty i tempa - model nigdy
     nie widzi IP (adres nie jest cechą), więc jeśli kontekst pomaga, to dlatego, że
     niesie wzorzec zachowania przenoszalny między hostami.

  E2 (diagnostyka zarzutu „kontekst = IP”) leave-one-host-out wewnątrz labu:
     trening na wszystkich hostach oprócz jednego, test na hoście wyłączonym.
     Uwaga: tu lab służy do treningu (to nie jest główny protokół) - eksperyment
     sprawdza tylko, czy cechy kontekstu działają na niewidzianym hoście tej samej roli.
     Jeśli recall na wyłączonych atakujących zostaje wysoki, a FPR na wyłączonych
     klientach niski, to kontekst opisuje zachowanie, a nie tożsamość adresu.

Metryki: recall (na atakach), FPR (na BENIGN), bal_acc; dla E1 także per tempo i klasa.

Uruchomienie: python -m src.archiwum.run3_run4.context_loho_eval [--lab run4]
Wynik: results/context_loho.csv (dla run4: results/context_loho_run4.csv)
"""
from __future__ import annotations

import time

import numpy as np
import pandas as pd
from sklearn.model_selection import LeaveOneGroupOut

from src import config
from src.data.context_features import add_context_features
from src.data.distrinet import LAB_LOADERS, load_distrinet_processed
from src.archiwum.etap1_transfer.context_eval import PACES, feature_sets, lab_metrics, models

SEED = config.RANDOM_SEED


def main(lab_name: str = "run3"):
    rows = []
    lab = add_context_features(LAB_LOADERS[lab_name]())
    print(f"Lab {lab_name}:", lab["Label"].value_counts().to_dict())
    print("Hosty (liczba przeplywow):", lab["host"].value_counts().to_dict())
    print("Tempo ataku:", lab.loc[lab.y == 1, "pace"].value_counts().sort_index().to_dict())
    feature_cols = feature_sets(lab)
    pos_weight_lab = (lab.y == 0).sum() / max((lab.y == 1).sum(), 1)

    print("\n=== E2: leave-one-host-out w labie ===")
    logo = LeaveOneGroupOut()
    groups = lab["host"].to_numpy()
    for feature_set, cols in feature_cols.items():
        for name, make_model in models(pos_weight_lab).items():
            pred = np.zeros(len(lab), int)
            for train_idx, test_idx in logo.split(lab, lab["y"], groups):
                pred[test_idx] = (make_model().fit(lab.iloc[train_idx][cols], lab.iloc[train_idx]["y"])
                                  .predict(lab.iloc[test_idx][cols]))
            scores = lab_metrics(pred, lab)
            rows.append({"eksperyment": "E2 LOHO", "model": name, "cechy": feature_set, **scores})
            print(f"  {name:12s} {feature_set:9s} rec={scores['recall']:.3f} FPR={scores['FPR']:.3f} "
                  f"bal={scores['bal_acc']:.3f}", flush=True)
            for host in sorted(lab["host"].unique()):
                host_mask = (lab["host"] == host).to_numpy()
                y_host = lab.loc[host_mask, "y"].to_numpy()
                recall_host = pred[host_mask][y_host == 1].mean() if (y_host == 1).any() else np.nan
                fpr_host = pred[host_mask][y_host == 0].mean() if (y_host == 0).any() else np.nan
                rows.append({"eksperyment": f"E2 host={host}", "model": name, "cechy": feature_set,
                             "recall": recall_host, "FPR": fpr_host, "n": int(host_mask.sum())})

    print("\n=== E1: Distrinet -> lab (glowny protokol) ===")
    t0 = time.time()
    dn = add_context_features(load_distrinet_processed())
    print(f"Distrinet + kontekst: {len(dn):,} wierszy ({time.time() - t0:.0f}s)", flush=True)
    dn_train = dn.sample(frac=0.7, random_state=SEED)
    pos_weight_dn = (dn_train.y == 0).sum() / max((dn_train.y == 1).sum(), 1)
    for feature_set, cols in feature_cols.items():
        for name, make_model in models(pos_weight_dn).items():
            train_df = dn_train.sample(500_000, random_state=SEED) if name == "RandomForest" else dn_train
            model = make_model().fit(train_df[cols], train_df["y"])
            scores = lab_metrics(model.predict(lab[cols]), lab)
            rows.append({"eksperyment": "E1 DN->lab", "model": name, "cechy": feature_set, **scores})
            print(f"  {name:12s} {feature_set:9s} rec={scores['recall']:.3f} FPR={scores['FPR']:.3f} "
                  f"bal={scores['bal_acc']:.3f} | tempo "
                  + "/".join(f"{scores[f'rec_tempo_{pace:g}s']:.2f}" for pace in PACES), flush=True)
            pred = model.predict(lab[cols])
            for host in sorted(lab["host"].unique()):
                host_mask = (lab["host"] == host).to_numpy()
                y_host = lab.loc[host_mask, "y"].to_numpy()
                rows.append({"eksperyment": f"E1 host={host}", "model": name, "cechy": feature_set,
                             "recall": pred[host_mask][y_host == 1].mean() if (y_host == 1).any() else np.nan,
                             "FPR": pred[host_mask][y_host == 0].mean() if (y_host == 0).any() else np.nan,
                             "n": int(host_mask.sum())})

    res = pd.DataFrame(rows)
    suffix = "" if lab_name == "run3" else f"_{lab_name}"
    res.to_csv(config.RESULTS_DIR / f"context_loho{suffix}.csv", index=False)
    pd.set_option("display.width", 250, "display.max_columns", 30)
    print("\n", res.round(3).to_string())


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", default="run3", choices=list(LAB_LOADERS))
    main(parser.parse_args().lab)
