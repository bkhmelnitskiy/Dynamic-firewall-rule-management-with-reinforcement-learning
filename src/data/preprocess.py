"""Czyszczenie danych CIC-IDS2017, etykieta binarna, cache parquet i podział train/val/test.

Etap A. Z tego modułu korzysta baseline klasycznego ML na CIC-IDS2017 (src/ml_baseline)
oraz lista IDENTIFIER_COLUMNS, używana w całym projekcie.

IDENTIFIER_COLUMNS (IP, porty, Flow ID, protokół, czas, a w Distrinet także numer
wiersza i "Attempted Category", która koduje etykietę) usuwamy z wejścia modelu, żeby
uczył się zachowania ruchu, a nie tożsamości hosta. W zbiorze zostają, bo nftables
blokuje właśnie adres IP.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from src import config


IDENTIFIER_COLUMNS = [
    "Flow ID",
    "Source IP", "Src IP",
    "Destination IP", "Dst IP",
    "Source Port", "Src Port",
    "Destination Port", "Dst Port",
    "Protocol",
    "Timestamp",
    "id", "Attempted Category",
]


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()
    df = df.drop_duplicates()
    return df


def drop_identifiers(df: pd.DataFrame) -> pd.DataFrame:
    to_drop = [c for c in IDENTIFIER_COLUMNS if c in df.columns]
    if to_drop:
        print(f"Usuwam kolumny-identyfikatory (anty-leakage): {to_drop}")
    return df.drop(columns=to_drop)


def make_binary_label(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["y"] = (df[config.LABEL_COLUMN] != config.BENIGN_LABEL).astype(int)
    return df


PROCESSED_PARQUET = config.PROCESSED_DIR / "cicids_clean.parquet"


def build_processed(save: bool = True) -> pd.DataFrame:
    from src.data.load import load_cicids_csvs

    df = clean(load_cicids_csvs())
    df = make_binary_label(df)
    if save:
        df.to_parquet(PROCESSED_PARQUET, index=False)
        print(f"Zapisano cache: {PROCESSED_PARQUET} ({len(df):,} wierszy)")
    return df


def load_processed(rebuild: bool = False) -> pd.DataFrame:
    if PROCESSED_PARQUET.exists() and not rebuild:
        from src.data.load import normalize_labels

        print(f"Wczytuje cache: {PROCESSED_PARQUET}")
        df = pd.read_parquet(PROCESSED_PARQUET)
        df[config.LABEL_COLUMN] = normalize_labels(df[config.LABEL_COLUMN])
        return df
    return build_processed(save=True)


OWN_PARQUET = config.PROCESSED_DIR / "own_clean.parquet"


def load_own_processed(rebuild: bool = False) -> pd.DataFrame:
    if OWN_PARQUET.exists() and not rebuild:
        return pd.read_parquet(OWN_PARQUET)
    from src.data.load import load_own_capture

    df = make_binary_label(clean(load_own_capture()))
    df["source"] = "own"
    df.to_parquet(OWN_PARQUET, index=False)
    print(f"Zapisano cache: {OWN_PARQUET} ({len(df):,} wierszy)")
    return df


def load_combined(rebuild: bool = False) -> pd.DataFrame:
    cic = load_processed(rebuild=rebuild)
    cic["source"] = "cicids2017"
    own = load_own_processed(rebuild=rebuild)
    missing = [c for c in cic.columns if c not in own.columns]
    if missing:
        raise ValueError(f"Wlasny zbior nie ma kolumn CIC-IDS2017: {missing}")
    df = pd.concat([cic, own], ignore_index=True, sort=False)
    print("Rozklad zrodel:", df["source"].value_counts().to_dict())
    return df


def split(df: pd.DataFrame):
    df = drop_identifiers(df)
    feature_cols = df.select_dtypes(include=[np.number]).columns.drop("y")
    X, y = df[feature_cols], df["y"]

    X_tmp, X_test, y_tmp, y_test = train_test_split(
        X, y, test_size=config.TEST_SIZE,
        stratify=y, random_state=config.RANDOM_SEED,
    )
    val_ratio = config.VAL_SIZE / (1 - config.TEST_SIZE)
    X_train, X_val, y_train, y_val = train_test_split(
        X_tmp, y_tmp, test_size=val_ratio,
        stratify=y_tmp, random_state=config.RANDOM_SEED,
    )
    return (X_train, y_train), (X_val, y_val), (X_test, y_test)


if __name__ == "__main__":
    from src.data.load import load_cicids_csvs

    df = clean(load_cicids_csvs())
    df = make_binary_label(df)
    (X_train, y_train), *_ = split(df)
    print("Train:", X_train.shape, "rozklad klas:", y_train.value_counts().to_dict())
