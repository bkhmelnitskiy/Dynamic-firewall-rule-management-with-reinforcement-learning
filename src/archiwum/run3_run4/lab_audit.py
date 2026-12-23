"""Archiwum (run3/run4): audyt wyników lab A -> lab B - czy ~1,000 modeli nadzorowanych jest uczciwe i co oznacza.

Sekcje (każda wypisuje tabele; zbiorczo results/lab_audit_*.csv):
  A  integralność danych - liczby dla hostów i klas, wspólne IP między nagraniami,
     duplikaty, porty/protokoły/cele dla każdej klasy (czy są trywialne separatory),
  B  separowalność - AUC pojedynczych cech na A i B; próg na jednej cesze dobrany na A
     i oceniony na B (ile cech samodzielnie daje ~1,0),
  C  kontrole wycieku - test permutacyjny etykiet (trening na A z przetasowanym y),
     ablacje grup cech (bez fwd, bez fwd i bwd = samo tempo, sam fwd, sam bwd,
     same cechy przepływu), „zimny start” (recall dla pierwszych k przepływów hosta),
  D  testy obciążeniowe realizmu - (1) wspólny adres (NAT): ruch atakującego i
     klienta legalnego pod jednym IP, (2) atakujący dopasowuje rozmiar żądania do
     ruchu legalnego (przesunięcie fwd), (3) jednostką jest host (ile niezależnych
     próbek naprawdę mamy),
  E  test Distrinet - czy losowy podział wierszy (użyty w distrinet_splits) zawyża
     wynik: duplikaty cech między treningiem a testem, podział czasowy.

Wnioski z audytu (jedna cecha rozmiaru żądania rozdziela klasy labu) były powodem
nagrania trudniejszego labu run5 - zob. src/eval/run5_eval.py.

Uruchomienie: python -m src.archiwum.run3_run4.lab_audit [--sections A B C D E]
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
from sklearn.metrics import roc_auc_score

from src import config
from src.data.context_features import add_context_features, context_columns
from src.data.distrinet import LAB_LOADERS, load_distrinet_processed
from src.rl.make_dataset import feature_columns

SEED = config.RANDOM_SEED
OUT = config.RESULTS_DIR
pd.set_option("display.width", 250, "display.max_columns", 40, "display.max_rows", 200)


def lgbm():
    return LGBMClassifier(n_estimators=300, num_leaves=63, is_unbalance=True,
                          random_state=SEED, verbose=-1)


def bal(pred, y):
    pred, y = np.asarray(pred).astype(bool), np.asarray(y).astype(bool)
    return (pred[y].mean() + 1 - pred[~y].mean()) / 2


def load_lab(run):
    return add_context_features(LAB_LOADERS[run]()).sort_values("Timestamp", kind="stable") \
        .reset_index(drop=True)


def groups_of(df):
    ctx = context_columns(df)
    groups = {
        "ctx (wszystkie)": ctx,
        "ctx bez fwd": [c for c in ctx if "fwd" not in c],
        "ctx bez fwd i bwd": [c for c in ctx if "fwd" not in c and "bwd" not in c],
        "tempo (n, dt)": [c for c in ctx if c.endswith("_n") or "_dt_" in c],
        "tylko fwd": [c for c in ctx if "fwd" in c],
        "tylko bwd": [c for c in ctx if "bwd" in c],
        "tylko dur": [c for c in ctx if "dur" in c],
        "przeplyw (bez ctx)": feature_columns(df, "flow"),
    }
    return groups


def section_a(labs):
    print("\n=== A. Integralnosc danych ===")
    for run, df in labs.items():
        print(f"\n[{run}] {len(df):,} przeplywow, czas {df.Timestamp.min()} .. {df.Timestamp.max()}")
        hosts_table = df.groupby(["role", "host"]).agg(n=("y", "size"), ataki=("y", "sum"),
                                                        ip=("Src IP", "first")).reset_index()
        print(hosts_table.to_string(index=False))
        print("Etykiety:", df.Label.value_counts().to_dict())
        for col in ("Dst IP", "Dst Port", "Protocol"):
            if col in df:
                print(f"  {col} per klasa:",
                      df.groupby("y")[col].agg(lambda values: values.value_counts().head(3).to_dict()).to_dict())
        attack_share = df.groupby("host").y.agg(["mean", "size"])
        print("  hosty z oboma klasami:",
              attack_share[(attack_share["mean"] > 0) & (attack_share["mean"] < 1)].to_dict("index") or "brak")
        numeric = df.select_dtypes("number").drop(columns=["y"], errors="ignore")
        print(f"  duplikaty pelnych wierszy numerycznych: {numeric.duplicated().sum():,}")
    src_ips = [set(df["Src IP"]) for df in labs.values()]
    print(f"\nWspolne Src IP miedzy nagraniami: {sorted(src_ips[0] & src_ips[1])}")
    lab3, lab4 = labs["run3"], labs["run4"]
    host_by_ip3 = lab3.groupby("Src IP").host.first().to_dict()
    host_by_ip4 = lab4.groupby("Src IP").host.first().to_dict()
    print("  ten sam IP -> host run3 / run4:",
          {ip: (host_by_ip3[ip], host_by_ip4[ip]) for ip in sorted(src_ips[0] & src_ips[1])})


def single_feature(labs, train_run, test_run):
    lab_a, lab_b = labs[train_run], labs[test_run]
    rows = []
    for col in context_columns(lab_a) + feature_columns(lab_a, "flow"):
        x_a, x_b = lab_a[col].to_numpy(float), lab_b[col].to_numpy(float)
        if np.nanstd(x_a) == 0:
            continue
        auc_a = roc_auc_score(lab_a.y, np.nan_to_num(x_a))
        auc_b = roc_auc_score(lab_b.y, np.nan_to_num(x_b))
        sign = 1 if auc_a >= 0.5 else -1
        thresholds = np.unique(np.nanquantile(x_a, np.linspace(0.001, 0.999, 400)))
        best = max(thresholds, key=lambda q: bal(sign * x_a > sign * q, lab_a.y))
        rows.append({"cecha": col, "AUC_A": max(auc_a, 1 - auc_a), "AUC_B_ten_sam_kierunek":
                     auc_b if sign == 1 else 1 - auc_b, "prog_A": best,
                     "kierunek": ">" if sign == 1 else "<",
                     "bal_A": bal(sign * x_a > sign * best, lab_a.y),
                     "bal_B": bal(sign * x_b > sign * best, lab_b.y)})
    table = pd.DataFrame(rows).sort_values("bal_B", ascending=False)
    return table


def section_b(labs):
    print("\n=== B. Separowalnosc pojedynczymi cechami (prog dobrany na A, test na B) ===")
    tables = []
    for train_run, test_run in (("run3", "run4"), ("run4", "run3")):
        table = single_feature(labs, train_run, test_run)
        table.insert(0, "kierunek_AB", f"{train_run}->{test_run}")
        tables.append(table)
        print(f"\n[{train_run} -> {test_run}] top 15 cech wg bal_B:")
        print(table.head(15).round(4).to_string(index=False))
        for threshold in (0.99, 0.95, 0.9):
            print(f"  cech z bal_B >= {threshold}: {(table.bal_B >= threshold).sum()} / {len(table)}")
    pd.concat(tables).to_csv(OUT / "lab_audit_single_feature.csv", index=False)


def per_type(pred, df):
    y = df.y.to_numpy().astype(bool)
    scores = {"recall": pred[y].mean(), "FPR": pred[~y].mean(), "bal": bal(pred, y)}
    for label in sorted(df.loc[y, "Label"].unique()):
        scores[f"rec_{label.split(' - ')[-1]}"] = pred[(df.Label == label).to_numpy()].mean()
    if (df.role == "slow").any():
        scores["rec_slow"] = pred[y & (df.role == "slow").to_numpy()].mean()
    return scores


def section_c(labs):
    print("\n=== C. Kontrole wycieku i ablacje (LightGBM, trening na A, test na B) ===")
    rows = []
    rng = np.random.default_rng(SEED)
    for train_run, test_run in (("run3", "run4"), ("run4", "run3")):
        lab_a, lab_b = labs[train_run], labs[test_run]
        for name, cols in groups_of(lab_a).items():
            model = lgbm().fit(lab_a[cols], lab_a.y)
            pred = model.predict(lab_b[cols]).astype(bool)
            rows.append({"test": "ablacja", "kierunek": f"{train_run}->{test_run}", "cechy": name,
                         "n_cech": len(cols), **per_type(pred, lab_b)})
            print(f"  [{train_run}->{test_run}] {name:22s} ({len(cols):2d}) " +
                  " ".join(f"{key}={value:.3f}" for key, value in rows[-1].items() if isinstance(value, float)),
                  flush=True)
        cols = context_columns(lab_a)
        for kind in ("per przeplyw", "per host"):
            if kind == "per przeplyw":
                y_perm = rng.permutation(lab_a.y.to_numpy())
            else:
                hosts = lab_a.host.unique()
                host_label = dict(zip(hosts, rng.permutation([lab_a.y[lab_a.host == h].max() for h in hosts])))
                y_perm = lab_a.host.map(host_label).to_numpy()
            pred = lgbm().fit(lab_a[cols], y_perm).predict(lab_b[cols]).astype(bool)
            rows.append({"test": f"permutacja {kind}", "kierunek": f"{train_run}->{test_run}", "cechy": "ctx",
                         **per_type(pred, lab_b)})
            print(f"  [{train_run}->{test_run}] PERMUTACJA {kind}: bal={rows[-1]['bal']:.3f}", flush=True)
        model = lgbm().fit(lab_a[cols], lab_a.y)
        pred = model.predict(lab_b[cols]).astype(bool)
        attacks = lab_b[lab_b.y == 1].copy()
        attacks["pred"] = pred[lab_b.y.to_numpy() == 1]
        attacks["k"] = attacks.groupby(["host", "window"]).cumcount()
        positions = [0, 1, 2, 4, 9, 19]
        cold_start = {f"k={k + 1}": attacks.loc[attacks.k == k, "pred"].mean() for k in positions}
        cold_start["n_okien"] = attacks.groupby(["host", "window"]).ngroups
        print(f"  [{train_run}->{test_run}] zimny start - recall k-tego przeplywu okna ataku: "
              + " ".join(f"{key}:{value:.3f}" if isinstance(value, float) else f"{key}:{value}"
                         for key, value in cold_start.items()))
        rows.append({"test": "zimny start", "kierunek": f"{train_run}->{test_run}", "cechy": "ctx", **cold_start})
        benign = lab_b[lab_b.y == 0].copy()
        benign["pred"] = pred[lab_b.y.to_numpy() == 0]
        benign["k"] = benign.groupby("host").cumcount()
        print(f"  [{train_run}->{test_run}] FPR pierwszych przeplywow klientow: "
              + " ".join(f"k<={k}:{benign.loc[benign.k < k, 'pred'].mean():.3f}" for k in (1, 5, 20, 100)))
    pd.DataFrame(rows).to_csv(OUT / "lab_audit_leakage.csv", index=False)


def merge_hosts(raw, pairs):
    raw = raw.copy()
    for attacker, client in pairs:
        ip = raw.loc[raw.host == client, "Src IP"].iloc[0]
        raw.loc[raw.host == attacker, "Src IP"] = ip
    return raw


def section_d(labs):
    print("\n=== D. Testy obciazeniowe realizmu ===")
    rows = []
    for train_run, test_run in (("run3", "run4"), ("run4", "run3")):
        lab_a = labs[train_run]
        cols = context_columns(lab_a)
        model = lgbm().fit(lab_a[cols], lab_a.y)
        raw_b = LAB_LOADERS[test_run]()
        attackers = sorted(raw_b.loc[raw_b.y == 1, "host"].unique())
        clients = sorted(raw_b.loc[raw_b.role == "client", "host"].unique())
        pairs = [(h, clients[i % len(clients)]) for i, h in enumerate(attackers)]
        merged = add_context_features(merge_hosts(raw_b, pairs)).sort_values("Timestamp", kind="stable") \
            .reset_index(drop=True)
        pred = model.predict(merged[cols]).astype(bool)
        shared_clients = merged.host.isin(clients).to_numpy() & (merged.y == 0).to_numpy()
        scores = per_type(pred, merged)
        scores["FPR_klienci_za_NAT"] = pred[shared_clients].mean()
        first_detection = merged.assign(p=pred).groupby("Src IP").apply(
            lambda ip_flows: ip_flows.index[ip_flows.p].min() if ip_flows.p.any() else np.inf,
            include_groups=False)
        ip_blocked = merged.index.to_numpy() >= merged["Src IP"].map(first_detection).to_numpy()
        scores["FPR_klienci_za_NAT_przy_banie_IP"] = ip_blocked[shared_clients].mean()
        rows.append({"test": "NAT (atakujacy+klient pod 1 IP)", "kierunek": f"{train_run}->{test_run}", **scores})
        print(f"  [{train_run}->{test_run}] NAT: " + " ".join(f"{key}={value:.3f}" for key, value in scores.items()),
              flush=True)

        lab_b = labs[test_run].copy()
        median_fwd = raw_b.loc[raw_b.y == 0, "Total Length of Fwd Packet"].median()
        for scale_name, factor in (("fwd ataku = mediana BENIGN", None), ("fwd ataku x0.5", 0.5)):
            raw_mimic = raw_b.copy()
            is_attack = raw_mimic.y == 1
            raw_mimic.loc[is_attack, "Total Length of Fwd Packet"] = median_fwd if factor is None else \
                raw_mimic.loc[is_attack, "Total Length of Fwd Packet"] * factor
            mimic = add_context_features(raw_mimic).sort_values("Timestamp", kind="stable").reset_index(drop=True)
            for feature_set in ("ctx (wszystkie)", "ctx bez fwd"):
                group_cols = groups_of(lab_a)[feature_set]
                pred = lgbm().fit(lab_a[group_cols], lab_a.y).predict(mimic[group_cols]).astype(bool)
                scores = per_type(pred, mimic)
                rows.append({"test": f"mimikra: {scale_name}", "cechy": feature_set,
                             "kierunek": f"{train_run}->{test_run}", **scores})
                print(f"  [{train_run}->{test_run}] {scale_name:28s} {feature_set:16s} " +
                      " ".join(f"{key}={value:.3f}" for key, value in scores.items()), flush=True)

        pred = model.predict(lab_b[cols]).astype(bool)
        per_host = lab_b.assign(p=pred).groupby(["role", "host"]).agg(n=("y", "size"), y=("y", "max"),
                                                                       pred_rate=("p", "mean")).reset_index()
        print(f"  [{train_run}->{test_run}] per host (jednostki niezalezne: {len(per_host)} hostow, "
              f"{int(per_host.y.sum())} atakujacych):")
        print(per_host.round(4).to_string(index=False))
    pd.DataFrame(rows).to_csv(OUT / "lab_audit_stress.csv", index=False)


def section_e():
    print("\n=== E. Distrinet: czy losowy podzial wierszy zawyza wynik ===")
    t0 = time.time()
    dn = add_context_features(load_distrinet_processed())
    print(f"  Distrinet {len(dn):,} wierszy ({time.time() - t0:.0f}s); atakow {dn.y.mean():.1%}")
    cols = context_columns(dn)
    rows = []
    timestamps = pd.to_datetime(dn.Timestamp.astype(str), format="ISO8601")
    day = timestamps.dt.date
    rank = timestamps.groupby(day).rank(pct=True)
    rng = np.random.default_rng(SEED)
    random_mask = rng.random(len(dn)) < 0.7
    splits = {"losowy 70/30 (jak distrinet_splits)": (random_mask, ~random_mask),
              "czasowy: pierwsze 70% kazdego dnia -> reszta": ((rank <= 0.7).to_numpy(),
                                                              (rank > 0.7).to_numpy())}
    for name, (train_mask, test_mask) in splits.items():
        train_df, test_df = dn[train_mask], dn[test_mask]
        train_df = pd.concat([train_df[train_df.y == 1].sample(min(100_000, (train_df.y == 1).sum()), random_state=SEED),
                              train_df[train_df.y == 0].sample(100_000, random_state=SEED)])
        n_test_attacks = min((test_df.y == 1).sum(), 50_000)
        test_df = pd.concat([test_df[test_df.y == 1].sample(n_test_attacks, random_state=SEED),
                             test_df[test_df.y == 0].sample(50_000, random_state=SEED)])
        pred = lgbm().fit(train_df[cols], train_df.y).predict(test_df[cols]).astype(bool)
        dup_share = test_df[cols].round(4).merge(train_df[cols].round(4).drop_duplicates(),
                                                 how="inner").shape[0] / len(test_df)
        row = {"podzial": name, "bal": bal(pred, test_df.y), "recall": pred[test_df.y == 1].mean(),
               "FPR": pred[test_df.y == 0].mean(), "test_wiersze_z_identycznym_wektorem_w_treningu": dup_share,
               "n_test_atak": n_test_attacks}
        rows.append(row)
        print("  " + " ".join(f"{key}={value:.4f}" if isinstance(value, float) else f"{key}={value}"
                              for key, value in row.items()), flush=True)
    for test_day in sorted(day.unique()):
        test_mask = (day == test_day).to_numpy()
        if dn.y[test_mask].sum() < 1000:
            continue
        train_df, test_df = dn[~test_mask], dn[test_mask]
        train_df = pd.concat([train_df[train_df.y == 1].sample(min(100_000, (train_df.y == 1).sum()), random_state=SEED),
                              train_df[train_df.y == 0].sample(100_000, random_state=SEED)])
        pred = lgbm().fit(train_df[cols], train_df.y).predict(test_df[cols]).astype(bool)
        top_attacks = dn.loc[test_mask & (dn.y == 1).to_numpy(), "Label"].value_counts().head(3).to_dict()
        row = {"podzial": f"bez dnia {test_day} (ataki: {top_attacks})", "bal": bal(pred, test_df.y),
               "recall": pred[test_df.y == 1].mean(), "FPR": pred[test_df.y == 0].mean()}
        rows.append(row)
        print(f"  LODO {test_day}: bal={row['bal']:.3f} rec={row['recall']:.3f} FPR={row['FPR']:.3f}  {top_attacks}",
              flush=True)
    pd.DataFrame(rows).to_csv(OUT / "lab_audit_distrinet.csv", index=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sections", nargs="+", default=list("ABCDE"))
    sections = parser.parse_args().sections
    labs = {run: load_lab(run) for run in ("run3", "run4")} if set(sections) & set("ABCD") else {}
    for key, section in (("A", section_a), ("B", section_b), ("C", section_c), ("D", section_d)):
        if key in sections:
            section(labs)
    if "E" in sections:
        section_e()


if __name__ == "__main__":
    main()
