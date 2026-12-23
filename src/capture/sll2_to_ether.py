"""Konwersja pcap LINUX_SLL2 (tcpdump -i any) -> Ethernet (dla CICFlowMeter).

CICFlowMeter (jNetPcap) zaklada ramki Ethernet. Nagranie `tcpdump -i any` ma naglowek
"Linux cooked v2" (linktype 276), przez co CICFlowMeter czyta smieci (protokol=0,
porty=0, dlugosci naglowkow=0).

Skrypt podmienia 20-bajtowy naglowek SLL2 na 14-bajtowy naglowek Ethernet, a pakiet IP
zostawia bez zmian. Domyslnie odrzuca ruch z interfejsu loopback (np. PHP->MySQL na
127.0.0.1 wewnatrz kontenera ofiary) - tego ruchu zapora sieciowa nie widzi, a okno
czasowe nadaloby mu etykiete ataku (szum w etykietach).

Obecnie nieuzywane: sensor nagrywa `tcpdump -i eth0`, ktory od razu daje ramki Ethernet.

Uzycie:
  python -m src.capture.sll2_to_ether <in.pcap> <out.pcap> [--keep-loopback]
"""
from __future__ import annotations

import struct
import sys
from collections import Counter
from pathlib import Path

LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL2 = 276
ARPHRD_LOOPBACK = 772
SLL2_HEADER_LEN = 20


def convert(src: Path, dst: Path, keep_loopback: bool = False) -> Counter:
    stats: Counter = Counter()
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        global_header = fin.read(24)
        magic = global_header[:4]
        endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                  b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
        if endian is None:
            raise ValueError("To nie jest plik pcap (moze pcapng?)")
        linktype = struct.unpack(endian + "I", global_header[20:24])[0]
        if linktype != LINKTYPE_LINUX_SLL2:
            raise ValueError(f"Oczekiwano linktype 276 (SLL2), jest {linktype}")
        fout.write(global_header[:20] + struct.pack(endian + "I", LINKTYPE_ETHERNET))

        while record_header := fin.read(16):
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", record_header)
            data = fin.read(incl_len)
            if len(data) < SLL2_HEADER_LEN:
                stats["za_krotkie"] += 1
                continue
            proto, _reserved, ifindex, hatype, _pkttype, addr_len = struct.unpack(
                ">HHIHBB", data[:12])
            if hatype == ARPHRD_LOOPBACK and not keep_loopback:
                stats[f"odrzucone_loopback(if{ifindex})"] += 1
                continue
            src_mac = data[12:12 + min(addr_len, 6)].ljust(6, b"\x00")
            eth = b"\x00" * 6 + src_mac + struct.pack(">H", proto)
            payload = eth + data[SLL2_HEADER_LEN:]
            fout.write(struct.pack(endian + "IIII", ts_sec, ts_frac, len(payload),
                                   orig_len - SLL2_HEADER_LEN + 14))
            fout.write(payload)
            stats[f"zapisane(if{ifindex}, ethertype=0x{proto:04x})"] += 1
    return stats


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    stats = convert(Path(sys.argv[1]), Path(sys.argv[2]),
                    keep_loopback="--keep-loopback" in sys.argv)
    for name, count in sorted(stats.items()):
        print(f"{name}: {count}")
