"""Przygotowanie macierzy (X, y, groups) dla środowiska FirewallEnv.

Stanem agenta są domyślnie cechy kontekstu (ctx*), bo cechy pojedynczego przepływu
nie przenoszą się z CIC-IDS2017 na ruch z labu. Przepływy są sortowane po czasie, żeby
reguły działały przyczynowo (reguła założona teraz blokuje dopiero przyszłe przepływy
źródła). groups to Src IP - używany tylko wewnątrz środowiska, nie jest cechą.

Dane: poprawiony CIC-IDS2017 (Distrinet) jako domena źródłowa i nagrania labu.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from src.data.context_features import add_context_features, context_columns
from src.data.distrinet import DISTRINET_FINGERPRINT, LAB_LOADERS, load_distrinet_processed
from src.data.preprocess import IDENTIFIER_COLUMNS

SRC = "Src IP"
TS = "Timestamp"
_EXTRA = ["y", "pace", "window", "host", "source", "ICMP Code", "ICMP Type"]


def feature_columns(df: pd.DataFrame, feature: str = "ctx") -> list[str]:
    base = feature[:-4] if feature.endswith("_log") else feature
    ctx = context_columns(df)
    flow = [c for c in df.select_dtypes("number").columns
            if c not in IDENTIFIER_COLUMNS + DISTRINET_FINGERPRINT + _EXTRA + ctx]
    tempo = [c for c in ctx if c.endswith("_n") or "_dt_" in c]
    nofwd = [c for c in ctx if "fwd" not in c]
    return {"ctx": ctx, "flow": flow, "flow+ctx": flow + ctx, "ctx_tempo": tempo,
            "ctx_nofwd": nofwd}[base]


def _to_arrays(df: pd.DataFrame, feature: str):
    df = df.sort_values(TS, kind="stable").reset_index(drop=True)
    cols = feature_columns(df, feature)
    X = df[cols].to_numpy(np.float32)
    if feature.endswith("_log"):
        X = np.log1p(np.maximum(X, 0)).astype(np.float32)
    y = df["y"].to_numpy(np.int64)
    groups = df[SRC].astype(str).to_numpy()
    return X, y, groups, cols


def _balanced_sample(df: pd.DataFrame, sample: int, seed: int) -> pd.DataFrame:
    attacks, benign = df[df["y"] == 1], df[df["y"] == 0]
    half = sample // 2
    n_att = min(len(attacks), max(half, sample - len(benign)))
    n_ben = min(len(benign), sample - n_att)
    return pd.concat([attacks.sample(n_att, random_state=seed),
                      benign.sample(n_ben, random_state=seed)])


def build_arrays(df: pd.DataFrame, feature: str = "ctx", sample: int | None = None,
                 seed: int = 42):
    df = add_context_features(df)
    if sample and sample < len(df):
        df = _balanced_sample(df, sample, seed)
    return _to_arrays(df, feature)


def distrinet_splits(feature: str = "ctx", train: int = 200_000, val: int = 50_000,
                     test: int = 100_000, seed: int = 42):
    df = add_context_features(load_distrinet_processed())
    train_df = _balanced_sample(df, train, seed)
    rest = df.drop(index=train_df.index)
    val_df = _balanced_sample(rest, val, seed + 1)
    test_df = _balanced_sample(rest.drop(index=val_df.index), test, seed + 2)
    return _to_arrays(train_df, feature), _to_arrays(val_df, feature), _to_arrays(test_df, feature)


def train_arrays(feature: str = "ctx", sample: int | None = 200_000, seed: int = 42):
    return build_arrays(load_distrinet_processed(), feature, sample, seed)


def lab_test_arrays(feature: str = "ctx", lab: str = "run3", with_meta: bool = False):
    df = LAB_LOADERS[lab]()
    X, y, groups, cols = build_arrays(df, feature, sample=None)
    if not with_meta:
        return X, y, groups, cols
    meta = df.sort_values(TS, kind="stable")[["pace", "role", "host", "Label"]].reset_index(drop=True)
    return X, y, groups, cols, meta


if __name__ == "__main__":
    X, y, g, cols = train_arrays(sample=20_000)
    print(f"train: X={X.shape} ataki={int(y.sum())} zrodla={len(set(g))}")
    print("cechy:", len(cols), cols[:6], "...")
    Xl, yl, gl, _ = lab_test_arrays()
    print(f"lab:   X={Xl.shape} ataki={int(yl.sum())} zrodla={len(set(gl))}")
