"""Etykietowanie przeplywow z CICFlowMeter na podstawie okien czasowych atakow.

Podczas nagrania skrypt ataku zapisuje kazdy atak jako okno czasowe w pliku JSONL:
  {"start": "...", "end": "...", "label": "...", "target": "...", "src": "..."}

Ten skrypt dopisuje przeplywom kolumne Label:
- przeplyw miesci sie w oknie czasowym ataku -> etykieta ataku,
- w przeciwnym razie                         -> BENIGN.

Tryb z IP atakujacego (od run2 ruch legalny idzie z osobnych hostow, takze w trakcie atakow):
- przeplyw z IP atakujacego w oknie ataku -> etykieta ataku,
- przeplyw z IP atakujacego poza oknami   -> UNLABELED (logowanie, sprawdzanie sesji),
- przeplyw z innego IP                    -> BENIGN.

Uzycie:
  python -m src.capture.label_flows <flows.csv> <attack_log.jsonl> <output.csv> [IP_ATAKUJACEGO[,IP2,...]]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd


def load_attack_windows(jsonl_path: Path) -> list[dict]:
    windows = []
    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                windows.append(json.loads(line))
    return windows


def label_flows(flows: pd.DataFrame, windows: list[dict],
                timestamp_col: str = "Timestamp", attacker_ip: str | None = None,
                attacker_ips: list[str] | None = None) -> pd.DataFrame:
    flows = flows.copy()
    flows.columns = flows.columns.str.strip()
    flows["Label"] = "BENIGN"

    raw = flows[timestamp_col].astype(str)
    iso = raw.str.match(r"\d{4}-").all()
    flow_times = pd.to_datetime(raw, dayfirst=not iso, errors="coerce")

    dst_col = next((c for c in ("Dst IP", "Destination IP") if c in flows.columns), None)

    def to_naive_utc(value):
        ts = pd.Timestamp(str(value).replace(",", "."))
        return ts.tz_convert("UTC").tz_localize(None) if ts.tz is not None else ts

    if attacker_ips:
        src_col = next(c for c in ("Src IP", "Source IP") if c in flows.columns)
        attacker_set = set(attacker_ips)
        flows.loc[flows[src_col].isin(attacker_set), "Label"] = "UNLABELED"
        for window in windows:
            src = window.get("src")
            if not src:
                raise ValueError("Tryb wielu atakujacych wymaga pola 'src' w kazdym oknie")
            start, end = to_naive_utc(window["start"]), to_naive_utc(window["end"])
            in_window = (flows[src_col] == src) & (flow_times >= start) & (flow_times <= end)
            flows.loc[in_window, "Label"] = window["label"]
        return flows

    if attacker_ip:
        src_col = next(c for c in ("Src IP", "Source IP") if c in flows.columns)
        from_attacker = flows[src_col] == attacker_ip
        flows.loc[from_attacker, "Label"] = "UNLABELED"
        for window in windows:
            start, end = to_naive_utc(window["start"]), to_naive_utc(window["end"])
            flows.loc[from_attacker & (flow_times >= start) & (flow_times <= end), "Label"] = window["label"]
        return flows

    for window in windows:
        start, end = to_naive_utc(window["start"]), to_naive_utc(window["end"])
        mask = (flow_times >= start) & (flow_times <= end)
        target = window.get("target")
        if dst_col and target and (flows[dst_col] == target).any():
            mask &= flows[dst_col] == target
        flows.loc[mask, "Label"] = window["label"]

    return flows


def main():
    if len(sys.argv) not in (4, 5):
        print(__doc__)
        sys.exit(1)

    flows_csv, log_jsonl, out_csv = map(Path, sys.argv[1:4])
    arg_ip = sys.argv[4] if len(sys.argv) == 5 else None
    attacker_ip = attacker_ips = None
    if arg_ip and "," in arg_ip:
        attacker_ips = [ip.strip() for ip in arg_ip.split(",") if ip.strip()]
    else:
        attacker_ip = arg_ip
    flows = pd.read_csv(flows_csv)
    windows = load_attack_windows(log_jsonl)

    labeled = label_flows(flows, windows, attacker_ip=attacker_ip, attacker_ips=attacker_ips)
    labeled.to_csv(out_csv, index=False)

    print(f"Zapisano: {out_csv}")
    print("Rozklad klas:")
    print(labeled["Label"].value_counts())


if __name__ == "__main__":
    main()
