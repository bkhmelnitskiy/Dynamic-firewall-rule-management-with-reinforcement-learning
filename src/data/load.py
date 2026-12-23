"""Wczytywanie surowych danych: CIC-IDS2017 oraz pierwszego własnego nagrania (run1).

Etap A. Dalsze nagrania labu (run2-run5b) wczytuje src/data/distrinet.py.
"""
from __future__ import annotations

import pandas as pd

from src import config


def load_cicids_csvs(raw_dir=config.RAW_DIR) -> pd.DataFrame:
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            f"Brak plikow CSV w {raw_dir}. Pobierz CIC-IDS2017 do data/raw/."
        )

    frames = []
    for path in csv_files:
        print(f"Wczytuje: {path.name}")
        df = pd.read_csv(path, low_memory=False, encoding="latin-1")
        df.columns = df.columns.str.strip()
        frames.append(df)

    data = pd.concat(frames, ignore_index=True)

    if config.LABEL_COLUMN in data.columns:
        data[config.LABEL_COLUMN] = normalize_labels(data[config.LABEL_COLUMN])

    print(f"Wczytano lacznie {len(data):,} przeplywow, {data.shape[1]} kolumn.")
    return data


def normalize_labels(labels: pd.Series) -> pd.Series:
    return (
        labels.astype(str).str.strip()
        .str.replace(r"(\x96|�|ï¿½)", "-", regex=True)
        .str.replace(r"\s*-\s*", " - ", regex=True)
    )


OWN_TO_CIC_COLUMNS = {
    "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets",
    "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length",
    "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count",
    "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size",
    "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk",
    "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate",
    "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}

OWN_CAPTURE_CSV = config.ROOT / "src" / "capture" / "docker" / "captures" / "run1_labeled.csv"


def load_own_capture(path=OWN_CAPTURE_CSV) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()
    df = df.rename(columns=OWN_TO_CIC_COLUMNS)
    if "Fwd Header Length.1" not in df.columns and "Fwd Header Length" in df.columns:
        df["Fwd Header Length.1"] = df["Fwd Header Length"]
    print(f"Wczytano wlasny zbior: {len(df):,} przeplywow z {path.name}")
    return df


if __name__ == "__main__":
    df = load_cicids_csvs()
    print(df[config.LABEL_COLUMN].value_counts())
