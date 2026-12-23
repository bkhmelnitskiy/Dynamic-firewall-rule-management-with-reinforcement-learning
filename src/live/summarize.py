"""Podsumowanie pokazu na żywo z logu agenta (captures/live_decisions.csv).

Dla każdego hosta: ile połączeń widział agent, ile z nich zatrzymała zapora
(połączenie bez odpowiedzi serwera = same SYN-y odrzucone przez nftables), ile operacji
nft wykonał agent i kiedy pierwszy raz zablokował to źródło. Do tego czas decyzji.

Uruchomienie: python -m src.live.summarize <live_decisions.csv> <live_hosts.json>
(run_live_demo.sh wywołuje to samo poleceniem `summary`).
"""
from __future__ import annotations

import json
import sys

import pandas as pd


def main(path, hosts_path):
    decisions = pd.read_csv(path)
    if decisions.empty:
        print("[live] brak decyzji w logu")
        return
    hosts = json.load(open(hosts_path))
    roles = ({name: "ATAKUJACY" for name in hosts.get("attackers", {})}
             | {name: "legalny" for name in hosts.get("clients", {})})
    decisions["op"] = decisions["op"].fillna("")
    decisions["zatrzymane"] = decisions["bwd"] == 0
    t0 = decisions["t"].min()
    rows = []
    for host, host_rows in decisions.groupby("host"):
        first_op = host_rows.loc[host_rows.op != "", "t"].min()
        rows.append({"host": host, "rola": roles.get(host, "?"), "polaczen": len(host_rows),
                     "zatrzymane_przez_zapore": int(host_rows.zatrzymane.sum()),
                     "operacje_nft": int((host_rows.op != "").sum()),
                     "pierwsza_blokada_s": round(first_op - t0, 1) if pd.notna(first_op) else None})
    print("\n[live] PODSUMOWANIE POKAZU")
    print(pd.DataFrame(rows).sort_values("rola").to_string(index=False))
    print(f"\nczas decyzji (cechy + agent + nft): mediana {decisions.lat_ms.median():.2f} ms, "
          f"p99 {decisions.lat_ms.quantile(.99):.2f} ms, decyzji: {len(decisions)}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
