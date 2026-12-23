"""Tabela porównawcza wszystkich metod na hostach testowych run5b (Etap F).

Wszystkie metody oceniane są na tych samych hostach testowych run5b
(HOST_SPLITS["run5b"] z src/rl/run5_rl.py: attacker4, slow7, slow8 i pięciu
legalnych klientów o profilach forms, poller, batch, users:3, single):

  - statyczna zapora nftables (gotowe wzorce limit / limit+ban, ratelimit_rules.py):
      parametry wybrane na Distrinet (jak w pracy) oraz na hostach train+val run5b
      (ten sam dostęp do danych co RL - uczciwszy punkt odniesienia),
  - klasyczny ML (RF / XGBoost / LightGBM, cechy ctx): trening na train (te same dane
      co RL) i na train+val, z results/run5b_supervised.csv,
  - RL (PPO, A2C) x 3 presety nagrody: model wybrany po walidacji ("trenuj 6 ziaren,
      wybierz po walidacji") oraz średnia/min/max po ziarnach,
      z results/rl_run5b_hostsplit_ctx_log_*.csv.

Uruchomienie: python -m src.eval.run5b_comparison
Wyniki: results/porownanie_run5b.csv, porownanie_run5b_rl_ziarna.csv, porownanie_run5b.tex
"""
from __future__ import annotations

import json
import sys
from itertools import product

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd

from src import config
from src.data.distrinet import LAB_LOADERS
from src.firewall.ratelimit_rules import BANS, BURSTS, RATES, metrics, prepare, simulate
from src.rl.run5_rl import HOST_SPLITS

R = config.RESULTS_DIR
SPLIT = HOST_SPLITS["run5b"]
PRESETS = {"valfix": "security_first", "balanced": "balanced", "avail": "availability_first"}
COLS = ["recall", "FPR", "bal_acc", "rec_slow_hosts", "fpr_max_klient"]


def fpr_max(row) -> float:
    return max(row[c] for c in row.index if c.startswith("fpr_") and pd.notna(row[c])
               and c[4:] in ("client6", "client9", "client10", "client11", "client12"))


def nftables_rows(df: pd.DataFrame) -> list[dict]:
    train_val = prepare(df[df["host"].isin(SPLIT["train"] + SPLIT["val"])])
    test_df = df[df["host"].isin(SPLIT["test"])]
    test = prepare(test_df)
    flow_time = pd.to_datetime(test_df["Timestamp"].astype(str), format="ISO8601").to_numpy()
    hosts = test_df["host"].to_numpy()[np.argsort(flow_time, kind="stable")]
    benign_hosts = [c for c in SPLIT["test"] if c.startswith("client")]

    def evaluate(rate, burst, ban):
        blocked = simulate(test, rate, burst, ban)
        m = metrics(blocked, test)
        m["fpr_max_klient"] = max(blocked[hosts == c].mean() for c in benign_hosts)
        return m

    rows = []
    dn = pd.read_csv(R / "ratelimit_results_run5.csv")
    for _, cfg in dn[dn.wariant.str.contains("Distrinet|poradnik")].iterrows():
        rows.append({"metoda": "nftables (statyczny)", "wariant": f"{cfg.wariant} R={cfg.rate}/s B={cfg.burst} T={cfg.ban_s}s",
                     **evaluate(int(cfg.rate), int(cfg.burst), int(cfg.ban_s))})
    for kind, bans in (("limit", [0]), ("limit+ban", [b for b in BANS if b])):
        best, best_params = -1.0, None
        for rate, burst, ban in product(RATES, BURSTS, bans):
            score = metrics(simulate(train_val, rate, burst, ban), train_val)["bal_acc"]
            if score > best:
                best, best_params = score, (rate, burst, ban)
        rate, burst, ban = best_params
        rows.append({"metoda": "nftables (statyczny)",
                     "wariant": f"{kind} (wybór na train+val run5b) R={rate}/s B={burst} T={ban}s",
                     **evaluate(rate, burst, ban)})
    return rows


def ml_rows() -> list[dict]:
    ml = pd.read_csv(R / "run5b_supervised.csv")
    ml = ml[(ml.feature == "ctx") & ml.protocol.isin(["hostsplit", "hostsplit_trval"])]
    out = []
    for _, row in ml.iterrows():
        protocol = "trening: train" if row.protocol == "hostsplit" else "trening: train+val"
        out.append({"metoda": f"ML {row.model}", "wariant": protocol,
                    **{c: row[c] for c in COLS[:-1]}, "fpr_max_klient": fpr_max(row),
                    "czas_decyzji_us": row.pred_us_per_flow})
    return out


def rl_rows() -> tuple[list[dict], pd.DataFrame]:
    out, all_runs = [], []
    for tag, preset in PRESETS.items():
        preset_runs = pd.read_csv(R / f"rl_run5b_hostsplit_ctx_log_{tag}.csv")
        preset_runs["fpr_max_klient"] = preset_runs.apply(fpr_max, axis=1)
        preset_runs["preset"] = preset
        all_runs.append(preset_runs)
        for algo, algo_runs in preset_runs.groupby("algo"):
            best = algo_runs.loc[algo_runs.val.idxmax()]
            out.append({"metoda": f"RL {algo.upper()}",
                        "wariant": f"{preset}, wybór po val (s{int(best.seed)})",
                        **{c: best[c] for c in COLS}})
    runs = pd.concat(all_runs)
    return out, runs


def main():
    df = LAB_LOADERS["run5b"]()
    print(f"[porownanie] run5b: {len(df):,} przeplywow; test: {SPLIT['test']}", flush=True)
    rows = nftables_rows(df) + ml_rows()
    rl, runs = rl_rows()
    rows += rl
    latency = json.load(open(R / "nft_replay_a2c_avail_s43.json"))["latency_ms"]
    for row in rows:
        if row["metoda"].startswith("RL"):
            row["czas_decyzji_us"] = latency["agent_inference"]["median"] * 1000.0
    res = pd.DataFrame(rows)[["metoda", "wariant", *COLS, "czas_decyzji_us"]]
    res.to_csv(R / "porownanie_run5b.csv", index=False)

    spread = (runs.groupby(["preset", "algo"])[["bal_acc", "recall", "FPR"]]
              .agg(["mean", "min", "max"]).round(3))
    spread.to_csv(R / "porownanie_run5b_rl_ziarna.csv")

    pd.set_option("display.width", 250, "display.max_colwidth", 70)
    print("\n=== Tabela porownawcza: hosty testowe run5b (host-disjoint) ===")
    print(res.round(3).to_string(index=False))
    print("\n=== RL: rozrzut po 6 ziarnach (wszystkie przebiegi, bez wyboru po val) ===")
    print(spread.to_string())

    def fmt(x, nd=3):
        return "--" if pd.isna(x) else f"{x:.{nd}f}"
    lines = [r"\begin{tabular}{llrrrrr}", r"\toprule",
             r"Metoda & Wariant & Recall & FPR & Bal.\ acc. & FPR max (klient) & Czas [\textmu s] \\",
             r"\midrule"]
    for _, row in res.iterrows():
        lines.append(f"{row.metoda} & {row.wariant.replace('_', ' ')} & {fmt(row.recall)} & {fmt(row.FPR)} & "
                     f"{fmt(row.bal_acc)} & {fmt(row.fpr_max_klient)} & {fmt(row.get('czas_decyzji_us'), 1)} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    (R / "porownanie_run5b.tex").write_text("\n".join(lines), encoding="utf-8")
    print(f"\nZapisano: results/porownanie_run5b.csv, porownanie_run5b_rl_ziarna.csv, porownanie_run5b.tex")


if __name__ == "__main__":
    main()
