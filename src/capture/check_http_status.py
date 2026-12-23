"""Kontrola jakości nagrania: statusy HTTP, które ofiara odsyła każdemu hostowi.

Powód: w pierwszych run3/run4 wszystkie żądania dostawały 302 -> login.php, bo sesja
DVWA była niezalogowana (zob. attacker/init_dvwa.sh). Od tamtej pory każde nagranie
sprawdzamy na pliku pcap: dla każdego hosta z {run}_hosts.json liczymy udział
odpowiedzi 2xx i przekierowań na login.php. Atak, który nie dociera do podatnego kodu,
nie jest atakiem - takie nagranie trzeba odrzucić, zanim trafi do ewaluacji.

Parser pcap jest własny (bez scapy i dpkt): Ethernet/IPv4/TCP, odpowiedzi z portu 80
zaczynające się od "HTTP/1.". Liczymy tylko pierwszy segment każdej odpowiedzi.

Uruchomienie: python -m src.capture.check_http_status <pcap> <hosts.json> [--min-ok 0.9]
Kod wyjścia 1, gdy którykolwiek host ma udział 2xx mniejszy niż min-ok albo dostał
przekierowanie na login.php w więcej niż 1% odpowiedzi (run_lab*.sh wtedy przerywa).
"""
from __future__ import annotations

import argparse
import collections
import json
import struct
import sys


def host_map(hosts: dict) -> dict[str, str]:
    out = {}
    for role in ("attackers", "clients", "slow_attackers"):
        for name, ip in hosts.get(role, {}).items():
            out[ip] = name
    return out


def scan(pcap: str, ips: set[str]):
    status = collections.defaultdict(collections.Counter)
    with open(pcap, "rb") as f:
        global_header = f.read(24)
        endian = "<" if global_header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        while True:
            record_header = f.read(16)
            if len(record_header) < 16:
                break
            incl_len = struct.unpack(endian + "IIII", record_header)[2]
            packet = f.read(incl_len)
            if len(packet) < 54 or packet[12:14] != b"\x08\x00" or packet[23] != 6:
                continue
            tcp_start = 14 + (packet[14] & 15) * 4
            if struct.unpack(">H", packet[tcp_start:tcp_start + 2])[0] != 80:
                continue
            dst = ".".join(map(str, packet[30:34]))
            if dst not in ips:
                continue
            payload = packet[tcp_start + (packet[tcp_start + 12] >> 4) * 4:]
            if not payload.startswith(b"HTTP/1."):
                continue
            code = payload[9:12].decode(errors="replace")
            headers = payload.split(b"\r\n\r\n", 1)[0].lower()
            if code.startswith("3") and b"login.php" in headers:
                code = "302->login"
            status[dst][code] += 1
    return status


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("hosts")
    parser.add_argument("--min-ok", type=float, default=0.9)
    args = parser.parse_args()
    names = host_map(json.load(open(args.hosts)))
    statuses = scan(args.pcap, set(names))
    bad = []
    print(f"{'host':<10} {'IP':<14} {'odp.':>7} {'2xx':>6} {'->login':>8}  inne")
    for ip, name in sorted(names.items(), key=lambda item: item[1]):
        codes = statuses.get(ip, collections.Counter())
        total = sum(codes.values())
        ok_share = sum(v for k, v in codes.items() if k.startswith("2")) / total if total else 0.0
        login_share = codes["302->login"] / total if total else 0.0
        other = {k: v for k, v in codes.items() if not k.startswith("2") and k != "302->login"}
        print(f"{name:<10} {ip:<14} {total:>7} {ok_share:>6.1%} {login_share:>8.1%}  {other or ''}")
        if total == 0 or ok_share < args.min_ok or login_share > 0.01:
            bad.append(name)
    if bad:
        print(f"[check] BLAD: hosty z nieprawidlowymi odpowiedziami: {', '.join(bad)}")
        return 1
    print("[check] OK: wszystkie hosty dostaja poprawne odpowiedzi (sesje DVWA wazne)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
