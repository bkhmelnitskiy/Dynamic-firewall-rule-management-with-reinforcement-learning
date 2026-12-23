"""Cechy kontekstu: statystyki wcześniejszych przepływów z tego samego źródła.

Pojedynczy przepływ HTTP nie zdradza ataku (CICFlowMeter nie widzi treści żądania),
ale atak widać w zachowaniu źródła w czasie: ile połączeń otwiera, jak równo są
rozłożone, czy odpowiedzi serwera są do siebie podobne. Dla każdego przepływu liczymy
statystyki w oknach W = 1, 5 i 30 s po przepływach z tego samego Src IP, które
zaczęły się w przedziale [t - W, t] (t to start bieżącego przepływu, łącznie z nim).

Adres IP służy tylko do grupowania (zapora i tak decyduje o źródle), sam adres nie
trafia do cech. Okna patrzą wyłącznie wstecz. Uproszczenie: dla przepływów, które
zaczęły się przed t, ale jeszcze trwają, bierzemy ich końcowe statystyki - w realnym
wdrożeniu byłyby znane dopiero po zakończeniu (agent na żywo, src/live, liczy je
dopiero po zamknięciu połączenia).

Cechy dla każdego W:
  ctx{W}_n             - liczba przepływów źródła w oknie,
  ctx{W}_dt_mean/std   - średnia i odchylenie odstępów między startami przepływów,
  ctx{W}_bwd_mean/std  - średnia i odchylenie liczby bajtów odpowiedzi serwera,
  ctx{W}_fwd_mean/std  - średnia i odchylenie liczby bajtów żądań klienta,
  ctx{W}_dur_mean      - średni czas trwania przepływu.
Do tego ctx_dt_prev - czas od poprzedniego przepływu tego źródła (s). Razem 25 cech.

Nazwy kolumn jak w poprawionym CICFlowMeter (Distrinet, obraz cicflowmeter-engelen).
"""
from __future__ import annotations

import numpy as np
import pandas as pd

WINDOWS = (1, 5, 30)
SRC, TS = "Src IP", "Timestamp"
BWD, FWD, DUR = "Total Length of Bwd Packet", "Total Length of Fwd Packet", "Flow Duration"


def add_context_features(df: pd.DataFrame, windows=WINDOWS) -> pd.DataFrame:
    out = df.copy()
    start_time = pd.to_datetime(out[TS].astype(str), format="ISO8601")
    work = pd.DataFrame({
        "src": out[SRC].astype(str).to_numpy(), "t": start_time.to_numpy(),
        "bwd": out[BWD].to_numpy(np.float64), "fwd": out[FWD].to_numpy(np.float64),
        "dur": out[DUR].to_numpy(np.float64) / 1e6,
        "row": np.arange(len(out)),
    }).sort_values(["src", "t", "row"], kind="stable")
    gap = work.groupby("src")["t"].diff().dt.total_seconds()
    work["dt"] = gap
    feats = {"ctx_dt_prev": gap.fillna(3600.0).to_numpy()}

    work = work.set_index("t")
    by_src = work.groupby("src", sort=False)
    for w in windows:
        roll = by_src[["bwd", "fwd", "dur", "dt"]].rolling(f"{w}s", closed="both")
        mean, std = roll.mean(), roll.std()
        count = by_src["bwd"].rolling(f"{w}s", closed="both").count()
        feats[f"ctx{w}_n"] = count.to_numpy()
        feats[f"ctx{w}_dt_mean"] = mean["dt"].fillna(float(w)).to_numpy()
        feats[f"ctx{w}_dt_std"] = std["dt"].fillna(0).to_numpy()
        feats[f"ctx{w}_bwd_mean"] = mean["bwd"].to_numpy()
        feats[f"ctx{w}_bwd_std"] = std["bwd"].fillna(0).to_numpy()
        feats[f"ctx{w}_fwd_mean"] = mean["fwd"].to_numpy()
        feats[f"ctx{w}_fwd_std"] = std["fwd"].fillna(0).to_numpy()
        feats[f"ctx{w}_dur_mean"] = mean["dur"].to_numpy()

    order = work["row"].to_numpy()
    for name, vals in feats.items():
        col = np.empty(len(out))
        col[order] = vals
        out[name] = col.astype(np.float32)
    return out


def context_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c.startswith("ctx")]
