"""Sortuje pakiety pliku pcap po czasie (poprawiony CICFlowMeter wymaga uporządkowanego pcap).

tcpdump w kontenerze potrafi zapisać pojedyncze pakiety ze znacznikiem czasu cofniętym
o kilka mikrosekund; CICFlowMeter wypisuje wtedy "Please order your pcap file".

Uruchomienie: python -m src.capture.sort_pcap <wejście.pcap> <wyjście.pcap>
"""
from __future__ import annotations

import struct
import sys


def sort_pcap(src: str, dst: str) -> int:
    with open(src, "rb") as f:
        header = f.read(24)
        records = []
        while True:
            record_header = f.read(16)
            if len(record_header) < 16:
                break
            sec, usec, incl_len, _ = struct.unpack("<IIII", record_header)
            records.append((sec, usec, record_header + f.read(incl_len)))
    records.sort(key=lambda record: (record[0], record[1]))
    with open(dst, "wb") as out:
        out.write(header)
        for record in records:
            out.write(record[2])
    return len(records)


if __name__ == "__main__":
    print(f"Posortowano {sort_pcap(sys.argv[1], sys.argv[2]):,} pakietow -> {sys.argv[2]}")
