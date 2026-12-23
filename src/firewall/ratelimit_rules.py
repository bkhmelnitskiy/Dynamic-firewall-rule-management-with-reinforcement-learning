"""Statyczna zapora z gotowych wzorców nftables: limit nowych połączeń na adres źródłowy.

To punkt odniesienia "bez uczenia". Zamiast własnych progów na cechach CICFlowMeter
(pierwsza wersja: archiwum/etap_b_cic/static_rules.py) używamy standardowych reguł
z dokumentacji nftables (wiki: "Meters", "Simple ruleset for a server"):

  V1 "limit"      ct state new meter m { ip saddr limit rate over R/second burst B packets } drop
  V2 "limit+ban"  ip saddr @ban drop
                  ct state new meter m { ip saddr limit rate over R/second burst B packets } \
                      add @ban { ip saddr timeout T } drop

Symulacja działa na poziomie przepływów: jeden przepływ TCP to jedno nowe połączenie
(pakiet SYN w stanie ct new), a decyzja dla połączenia obowiązuje cały przepływ.
Limit nftables to kubełek tokenów o pojemności B, uzupełniany R tokenami na sekundę;
każde nowe połączenie zużywa jeden token, a brak tokenu oznacza odrzucenie.
Ruch inny niż TCP nie podlega regule (jest przepuszczany), jak w typowym rulesecie serwera.

Protokół jak dla RL: parametry (R, B, T) wybieramy na Distrinet (CIC-IDS2017),
a oceniamy na nagraniu z labu. Dla kontekstu liczymy też wartość "z poradników" (50/s)
i przegląd całej siatki na labie (górna granica - wybór po teście, nie wynik główny).

Uruchomienie: python -m src.firewall.ratelimit_rules [--lab run3|run4|run5|...]
Wyniki: results/ratelimit_grid[_<lab>].csv, results/ratelimit_results[_<lab>].csv,
        src/firewall/rulesets/ratelimit*.nft (gotowe pliki do `nft -f`, Etap E)
"""
from __future__ import annotations

import sys
import time
from itertools import product
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import numpy as np
import pandas as pd

from src import config

RATES = [1, 2, 5, 10, 20, 50, 100]
BURSTS = [5, 10, 20, 50, 100]
BANS = [0, 10, 60, 300]
GUIDE = (50, 50, 0)
RULESET_DIR = Path(__file__).resolve().parent / "rulesets"


def prepare(df: pd.DataFrame) -> dict:
    timestamps = pd.to_datetime(df["Timestamp"].astype(str), format="ISO8601")
    order = np.argsort(timestamps.to_numpy(), kind="stable")
    flows = df.iloc[order]
    return {
        "t": (timestamps.to_numpy()[order] - timestamps.min().to_datetime64()) / np.timedelta64(1, "s"),
        "src": pd.factorize(flows["Src IP"].astype(str))[0],
        "tcp": (flows["Protocol"].to_numpy() == 6),
        "y": flows["y"].to_numpy().astype(bool),
        "pace": flows["pace"].to_numpy() if "pace" in flows else None,
        "label": flows["Label"].to_numpy() if "Label" in flows else None,
        "slow_host": (flows["role"] == "slow").to_numpy() if "role" in flows else None,
    }


def simulate(data: dict, rate: float, burst: int, ban: float) -> np.ndarray:
    times, sources, is_tcp = data["t"].tolist(), data["src"].tolist(), data["tcp"].tolist()
    n = len(times)
    blocked = np.zeros(n, dtype=bool)
    tokens: dict[int, float] = {}
    last_seen: dict[int, float] = {}
    banned_until: dict[int, float] = {}
    for i in range(n):
        if not is_tcp[i]:
            continue
        source, now = sources[i], times[i]
        if ban and banned_until.get(source, -1.0) > now:
            blocked[i] = True
            continue
        bucket = tokens.get(source)
        if bucket is None:
            bucket = float(burst)
        else:
            bucket = min(float(burst), bucket + (now - last_seen[source]) * rate)
        last_seen[source] = now
        if bucket >= 1.0:
            tokens[source] = bucket - 1.0
        else:
            tokens[source] = bucket
            blocked[i] = True
            if ban:
                banned_until[source] = now + ban
    return blocked


def metrics(blocked: np.ndarray, data: dict) -> dict:
    y = data["y"]
    recall, fpr = blocked[y].mean(), blocked[~y].mean()
    result = {"recall": recall, "FPR": fpr, "bal_acc": (recall + 1 - fpr) / 2}
    if data["pace"] is not None:
        for pace in sorted(set(data["pace"][y])):
            result[f"rec_{pace:g}s"] = blocked[y & (data["pace"] == pace)].mean()
    if data.get("slow_host") is not None and data["slow_host"].any():
        result["rec_slow_hosts"] = blocked[y & data["slow_host"]].mean()
    return result


def nft_ruleset(rate: int, burst: int, ban: int) -> str:
    ban_set = (f"    set ban {{ type ipv4_addr; flags dynamic, timeout; timeout {ban}s; }}\n\n"
               if ban else "")
    ban_drop = "        ip saddr @ban drop\n" if ban else ""
    ban_add = f" add @ban {{ ip saddr timeout {ban}s }}" if ban else ""
    return f"""#!/usr/sbin/nft -f
# Wygenerowane przez src/firewall/ratelimit_rules.py
# Baza: wiki.nftables.org "Simple ruleset for a server"; limit: wiki "Meters".
flush ruleset

table inet firewall {{
{ban_set}    chain inbound {{
        type filter hook input priority 0; policy drop;
        ct state vmap {{ established : accept, related : accept, invalid : drop }}
        iifname lo accept
{ban_drop}        ct state new meter conn_rl {{ ip saddr limit rate over {rate}/second burst {burst} packets }}{ban_add} drop
        tcp dport {{ 22, 80, 443 }} accept
    }}

    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}
}}
"""


def main():
    import argparse

    from src.data.distrinet import LAB_LOADERS, load_distrinet_processed

    parser = argparse.ArgumentParser()
    parser.add_argument("--lab", default="run3", choices=list(LAB_LOADERS))
    run = parser.parse_args().lab
    suffix = "" if run == "run3" else f"_{run}"
    distrinet = prepare(load_distrinet_processed())
    lab = prepare(LAB_LOADERS[run]())
    print(f"[rl-limit] Distrinet {len(distrinet['t']):,} przeplywow, lab {len(lab['t']):,}")

    rows = []
    configs = list(product(RATES, BURSTS, BANS))
    t0 = time.time()
    for k, (rate, burst, ban) in enumerate(configs, 1):
        dn_metrics = metrics(simulate(distrinet, rate, burst, ban), distrinet)
        lab_metrics = metrics(simulate(lab, rate, burst, ban), lab)
        rows.append({"rate": rate, "burst": burst, "ban_s": ban,
                     **{f"dn_{name}": value for name, value in dn_metrics.items()},
                     **{f"lab_{name}": value for name, value in lab_metrics.items()}})
        if k % 20 == 0:
            print(f"  {k}/{len(configs)} konfiguracji ({time.time() - t0:.0f}s)", flush=True)
    grid = pd.DataFrame(rows)
    grid.to_csv(config.RESULTS_DIR / f"ratelimit_grid{suffix}.csv", index=False)

    def pick(name, row):
        return {"wariant": name, "rate": int(row["rate"]), "burst": int(row["burst"]),
                "ban_s": int(row["ban_s"]),
                **{c[4:]: row[c] for c in grid.columns if c.startswith("lab_")},
                "dn_bal_acc": row["dn_bal_acc"]}

    selected = []
    for ban_kind, subset in (("limit", grid[grid.ban_s == 0]), ("limit+ban", grid[grid.ban_s > 0])):
        selected.append(pick(f"{ban_kind} (wybór na Distrinet)", subset.loc[subset.dn_bal_acc.idxmax()]))
    guide_row = grid[(grid.rate == GUIDE[0]) & (grid.burst == GUIDE[1]) & (grid.ban_s == GUIDE[2])].iloc[0]
    selected.append(pick("limit (poradnik 50/s)", guide_row))
    selected.append(pick("najlepszy na labie (górna granica)", grid.loc[grid.lab_bal_acc.idxmax()]))
    res = pd.DataFrame(selected)
    res.to_csv(config.RESULTS_DIR / f"ratelimit_results{suffix}.csv", index=False)

    RULESET_DIR.mkdir(exist_ok=True)
    for choice in selected[:2]:
        name = "ratelimit_ban" if choice["ban_s"] else "ratelimit"
        (RULESET_DIR / f"{name}.nft").write_text(nft_ruleset(choice["rate"], choice["burst"], choice["ban_s"]),
                                                encoding="utf-8", newline="\n")

    pd.set_option("display.width", 200)
    print(f"\n=== Statyczny limit nftables: Distrinet -> lab {run} ===")
    print(res.round(3).to_string(index=False))
    print(f"\nZapisano: results/ratelimit_grid{suffix}.csv, results/ratelimit_results{suffix}.csv, {RULESET_DIR}")


if __name__ == "__main__":
    main()
