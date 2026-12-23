"""Poprawiony CIC-IDS2017 (Distrinet) i nagrania własnego labu run1-run5b.

Poprawiony zbiór pochodzi z prac Engelen i in. (2021) oraz Liu i in. (2022):
https://intrusion-detection.distrinet-research.be/CNS2022/
Nagrania labu przetwarza ten sam poprawiony CICFlowMeter (commit 13a0615, obraz
cicflowmeter-engelen), więc nazwy i definicje cech są po obu stronach identyczne.

Etykiety "<atak> - Attempted" w Distrinet to przepływy od atakującego, w których
atak faktycznie nie nastąpił (np. sam handshake). Domyślnie je usuwamy
(attempted="drop"), bo nie są ani ruchem legalnym, ani atakiem; wariant "benign"
traktuje je jak ruch nieszkodliwy.

DISTRINET_FINGERPRINT to cechy, które mimo wspólnego CICFlowMetera nadal zdradzają
host (odcisk stosu TCP: okno początkowe, długości nagłówków, minimalny segment).
Nie trafiają do cech modeli.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from src import config
from src.data.preprocess import make_binary_label

DISTRINET_DIR = config.RAW_DIR / "distrinet_cicids2017"
DISTRINET_PARQUET = config.PROCESSED_DIR / "distrinet_clean.parquet"
OWN_ENGELEN_CSV = (config.ROOT / "src" / "capture" / "docker" / "captures" / "engelen"
                   / "run1_labeled_engelen.csv")
OWN_ENGELEN_PARQUET = config.PROCESSED_DIR / "own_engelen_clean.parquet"

STRING_COLS = ["Flow ID", "Src IP", "Dst IP", "Timestamp", "Label"]

DISTRINET_FINGERPRINT = ["FWD Init Win Bytes", "Bwd Init Win Bytes", "Fwd Header Length",
                         "Bwd Header Length", "Fwd Seg Size Min"]


def _clean(df: pd.DataFrame) -> pd.DataFrame:
    df.columns = df.columns.str.strip()
    numeric_cols = df.columns.difference(STRING_COLS)
    df[numeric_cols] = df[numeric_cols].apply(pd.to_numeric, errors="coerce").astype("float32")
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=list(numeric_cols))
    return df


def _handle_attempted(df: pd.DataFrame, attempted: str) -> pd.DataFrame:
    is_attempted = df["Label"].str.endswith("- Attempted")
    print(f"  przeplywy 'Attempted': {is_attempted.sum():,} -> {attempted}")
    if attempted == "drop":
        return df[~is_attempted]
    df.loc[is_attempted, "Label"] = config.BENIGN_LABEL
    return df


def load_distrinet_processed(rebuild: bool = False, attempted: str = "drop") -> pd.DataFrame:
    if DISTRINET_PARQUET.exists() and not rebuild:
        df = pd.read_parquet(DISTRINET_PARQUET)
    else:
        frames = []
        for day in ["monday", "tuesday", "wednesday", "thursday", "friday"]:
            print(f"Wczytuje Distrinet: {day}.csv")
            frames.append(_clean(pd.read_csv(DISTRINET_DIR / f"{day}.csv", low_memory=False)))
        df = pd.concat(frames, ignore_index=True)
        df.to_parquet(DISTRINET_PARQUET, index=False)
        print(f"Zapisano cache: {DISTRINET_PARQUET} ({len(df):,} wierszy)")
    df = _handle_attempted(df, attempted)
    return make_binary_label(df)


def load_own_engelen_processed(rebuild: bool = False) -> pd.DataFrame:
    if OWN_ENGELEN_PARQUET.exists() and not rebuild:
        return pd.read_parquet(OWN_ENGELEN_PARQUET)
    df = make_binary_label(_clean(pd.read_csv(OWN_ENGELEN_CSV, low_memory=False)))
    df["source"] = "own"
    df.to_parquet(OWN_ENGELEN_PARQUET, index=False)
    print(f"Zapisano cache: {OWN_ENGELEN_PARQUET} ({len(df):,} wierszy)")
    return df


RUN2_DIR = config.ROOT / "src" / "capture" / "docker" / "captures"
RUN2_CSV = RUN2_DIR / "engelen" / "run2_labeled.csv"
RUN2_LOG = RUN2_DIR / "attack_log_run2.jsonl"


def load_lab_run2() -> pd.DataFrame:
    import json

    df = _clean(pd.read_csv(RUN2_CSV, low_memory=False))
    df = df[df["Label"] != "UNLABELED"].copy()
    windows = [json.loads(line) for line in open(RUN2_LOG, encoding="utf-8") if line.strip()]
    flow_time = pd.to_datetime(df["Timestamp"].astype(str), format="ISO8601")
    df["pace"], df["window"] = -1.0, -1
    attack = df["Label"] != config.BENIGN_LABEL
    for i, window in enumerate(windows):
        start = pd.Timestamp(window["start"].replace(",", ".")).tz_convert("UTC").tz_localize(None)
        end = pd.Timestamp(window["end"].replace(",", ".")).tz_convert("UTC").tz_localize(None)
        in_window = attack & (flow_time >= start) & (flow_time <= end)
        df.loc[in_window, "pace"], df.loc[in_window, "window"] = float(window["pace"]), i
    df = make_binary_label(df)
    df["source"] = "own_run2"
    return df.reset_index(drop=True)


RUN3_CSV = RUN2_DIR / "engelen" / "run3_labeled.csv"
RUN3_LOG = RUN2_DIR / "attack_log_run3.jsonl"
RUN3_HOSTS = RUN2_DIR / "run3_hosts.json"


def _load_lab_multihost(run: str) -> pd.DataFrame:
    import json

    hosts = json.load(open(RUN2_DIR / f"{run}_hosts.json", encoding="utf-8"))
    slow = set(hosts.get("slow_attackers", {}))
    ip2host = {ip: name for name, ip in {**hosts["attackers"], **hosts["clients"]}.items()}

    df = _clean(pd.read_csv(RUN2_DIR / "engelen" / f"{run}_labeled.csv", low_memory=False))
    df = df[df["Label"] != "UNLABELED"].copy()
    df["host"] = df["Src IP"].map(ip2host).fillna("other")
    df["role"] = np.where(df["host"].isin(slow), "slow",
                          np.where(df["host"].isin(list(hosts["attackers"])), "mixed",
                                   np.where(df["host"] == "other", "other", "client")))

    windows = [json.loads(line) for line in open(RUN2_DIR / f"attack_log_{run}.jsonl",
                                                 encoding="utf-8") if line.strip()]
    flow_time = pd.to_datetime(df["Timestamp"].astype(str), format="ISO8601")
    df["pace"], df["window"] = -1.0, -1
    attack = df["Label"] != config.BENIGN_LABEL
    for i, window in enumerate(windows):
        start = pd.Timestamp(window["start"].replace(",", ".")).tz_convert("UTC").tz_localize(None)
        end = pd.Timestamp(window["end"].replace(",", ".")).tz_convert("UTC").tz_localize(None)
        in_window = attack & (df["Src IP"] == window.get("src")) & (flow_time >= start) & (flow_time <= end)
        df.loc[in_window, "pace"], df.loc[in_window, "window"] = float(window["pace"]), i
    df = make_binary_label(df)
    df["source"] = f"own_{run}"
    return df.reset_index(drop=True)


def load_lab_run3() -> pd.DataFrame:
    return _load_lab_multihost("run3")


def load_lab_run4() -> pd.DataFrame:
    return _load_lab_multihost("run4")


def load_lab_run5() -> pd.DataFrame:
    return _load_lab_multihost("run5")


def load_lab_run5b() -> pd.DataFrame:
    return _load_lab_multihost("run5b")


LAB_LOADERS = {"run3": load_lab_run3, "run4": load_lab_run4, "run5": load_lab_run5,
               "run5b": load_lab_run5b}


if __name__ == "__main__":
    d = load_distrinet_processed(rebuild=True)
    print(d["Label"].value_counts())
    o = load_own_engelen_processed(rebuild=True)
    print(o["Label"].value_counts())
