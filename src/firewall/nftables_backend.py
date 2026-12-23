"""Etap E: warstwa wykonawcza - decyzje agenta RL zamienione na prawdziwe operacje nftables.

Działa tylko na Linuksie (WSL2 albo kontener). Najprościej uruchomić w prywatnej
przestrzeni sieciowej (`unshare -rn`) - wtedy nie trzeba roota i nic nie dotyka
reguł systemu:

    wsl --cd "<katalog projektu>" -e unshare -rn python3 src/firewall/nftables_backend.py replay \
        --decisions results/nft_decisions_a2c_balanced_s46.csv

Plik używa wyłącznie biblioteki standardowej Pythona (python3 w WSL nie ma pakietów
projektu). nftables wywołujemy przez libnftables (ctypes) - to samo API, którego używa
oficjalny moduł `nftables` (python3-nftables), bez uruchamiania nowego procesu na każdą
operację. Dla porównania mierzymy też wariant z poleceniem `nft` (subprocess).

Odwzorowanie akcji agenta (por. src/rl/firewall_env.py):
  ADD_RULE    -> add element    @rl_ban  { ip }            (trwała blokada źródła)
  REMOVE_RULE -> delete element @rl_ban  { ip }
  BLOCK       -> add element    @rl_once { ip timeout T }   (krótka blokada; kolejne
                 BLOCK odświeża timeout: destroy+add w jednej transakcji)
  ALLOW/NO_OP -> brak operacji
Zbiory (set) zamiast osobnej reguły dla każdego IP: wyszukiwanie w zbiorze to O(1)
(tablica haszująca), a łańcuch ma zawsze dwie reguły, niezależnie od liczby blokad.

Polecenia:
  replay  - odtworzenie operacji z pliku decyzji (export_decisions.py): pomiar
            opóźnień, kontrola zgodności zawartości zbiorów z symulacją, test
            funkcjonalny (prawdziwe połączenia TCP z zablokowanych i dozwolonych IP)
            i skuteczność przy rzeczywistej semantyce zapory,
  demo    - pokaz krok po kroku: decyzja agenta -> polecenie nft -> stan zapory.

Klasy Nft i FirewallBackend importuje też agent na żywo (src/live/live_agent.py).
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import json
import os
import socket
import statistics
import subprocess
import threading
import time
from collections import Counter

TABLE = "inet fw_rl"
BAN_SET, ONCE_SET = "rl_ban", "rl_once"
RULESET = f"""
table {TABLE} {{
    set {BAN_SET} {{
        type ipv4_addr
        flags timeout
    }}
    set {ONCE_SET} {{
        type ipv4_addr
        flags timeout
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        ip saddr @{BAN_SET} counter drop
        ip saddr @{ONCE_SET} counter drop
    }}
}}
"""


class Nft:
    OUTPUT_JSON = 1 << 4

    def __init__(self):
        lib = ctypes.CDLL("libnftables.so.1")
        lib.nft_ctx_new.restype = ctypes.c_void_p
        lib.nft_ctx_new.argtypes = [ctypes.c_uint32]
        for func_name in ("nft_ctx_buffer_output", "nft_ctx_buffer_error"):
            getattr(lib, func_name).argtypes = [ctypes.c_void_p]
        lib.nft_run_cmd_from_buffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.nft_run_cmd_from_buffer.restype = ctypes.c_int
        for func_name in ("nft_ctx_get_output_buffer", "nft_ctx_get_error_buffer"):
            getattr(lib, func_name).argtypes = [ctypes.c_void_p]
            getattr(lib, func_name).restype = ctypes.c_char_p
        lib.nft_ctx_output_set_flags.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        self.lib = lib
        self.ctx = lib.nft_ctx_new(0)
        lib.nft_ctx_buffer_output(self.ctx)
        lib.nft_ctx_buffer_error(self.ctx)
        self.echo = False

    def run(self, cmd: str, json_out: bool = False) -> tuple[float, str]:
        if self.echo and not cmd.startswith("list"):
            print("".join(f"      nft> {line}\n" for line in cmd.strip().splitlines()), end="")
        self.lib.nft_ctx_output_set_flags(self.ctx, self.OUTPUT_JSON if json_out else 0)
        t0 = time.perf_counter()
        return_code = self.lib.nft_run_cmd_from_buffer(self.ctx, cmd.encode())
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if return_code != 0:
            error = (self.lib.nft_ctx_get_error_buffer(self.ctx) or b"").decode()
            raise RuntimeError(f"nft: {cmd!r}: {error.strip()}")
        return elapsed_ms, (self.lib.nft_ctx_get_output_buffer(self.ctx) or b"").decode()


class FirewallBackend:
    def __init__(self, once_timeout_s: float = 10.0):
        self.nft = Nft()
        self.once_timeout_s = once_timeout_s

    def setup(self):
        self.nft.run(f"destroy table {TABLE}")
        return self.nft.run(RULESET)[0]

    def ban(self, ip: str, timeout_s: float | None = None) -> float:
        timeout_part = f" timeout {timeout_s:g}s" if timeout_s else ""
        return self.nft.run(f"add element {TABLE} {BAN_SET} {{ {ip}{timeout_part} }}")[0]

    def unban(self, ip: str) -> float:
        return self.nft.run(f"delete element {TABLE} {BAN_SET} {{ {ip} }}")[0]

    def clear(self, ip: str) -> float:
        return self.nft.run(f"destroy element {TABLE} {BAN_SET} {{ {ip} }}\n"
                            f"destroy element {TABLE} {ONCE_SET} {{ {ip} }}")[0]

    def block_once(self, ip: str) -> float:
        return self.nft.run(f"destroy element {TABLE} {ONCE_SET} {{ {ip} }}\n"
                            f"add element {TABLE} {ONCE_SET} {{ {ip} timeout {self.once_timeout_s:g}s }}")[0]

    def members(self, set_name: str) -> set[str]:
        listing = json.loads(self.nft.run(f"list set {TABLE} {set_name}", json_out=True)[1])
        for item in listing["nftables"]:
            if "set" in item:
                elements = item["set"].get("elem", [])
                return {e if isinstance(e, str) else e["elem"]["val"] for e in elements}
        return set()

    def counters(self) -> list[dict]:
        listing = json.loads(self.nft.run(f"list chain {TABLE} input", json_out=True)[1])
        result = []
        for item in listing["nftables"]:
            rule = item.get("rule")
            if rule:
                fields = {k: v for expr in rule["expr"] for k, v in expr.items()}
                result.append({"set": fields["match"]["right"].lstrip("@"),
                               "packets": fields["counter"]["packets"]})
        return result


def load_decisions(path):
    with open(path, newline="") as f:
        return [{**row, "t": float(row["t"]), "y": int(row["y"]), "blocked": int(row["blocked"]),
                 "infer_us": float(row["infer_us"])} for row in csv.DictReader(f)]


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def summarize(xs):
    return {"n": len(xs), "median": statistics.median(xs), "p95": pct(xs, .95),
            "p99": pct(xs, .99), "max": max(xs), "mean": statistics.fmean(xs)} if xs else {"n": 0}


def replay_ops(fw: FirewallBackend, rows, check_every: int = 250):
    latencies = {"add": [], "del": [], "once": []}
    expected, mismatches, checks, n_ops = set(), 0, 0, 0
    for row in rows:
        op, ip = row["op"], row["src"]
        if not op:
            continue
        if op == "add":
            latencies["add"].append(fw.ban(ip))
            expected.add(ip)
        elif op == "del":
            latencies["del"].append(fw.unban(ip))
            expected.discard(ip)
        elif op == "once":
            latencies["once"].append(fw.block_once(ip))
        n_ops += 1
        if n_ops % check_every == 0:
            checks += 1
            mismatches += fw.members(BAN_SET) != expected
    checks += 1
    final_ban = fw.members(BAN_SET)
    mismatches += final_ban != expected
    return latencies, {"checks": checks, "mismatches": mismatches, "final_ban": sorted(final_ban),
                       "expected_ban": sorted(expected)}


def subprocess_latency(n=100):
    times_ms = []
    for i in range(n):
        ip = f"192.0.2.{i % 250 + 1}"
        t0 = time.perf_counter()
        subprocess.run(["nft", "add", "element", *TABLE.split(), BAN_SET, f"{{ {ip} }}"], check=True)
        times_ms.append((time.perf_counter() - t0) * 1000.0)
        subprocess.run(["nft", "delete", "element", *TABLE.split(), BAN_SET, f"{{ {ip} }}"], check=True)
    return times_ms


def functional_test(fw: FirewallBackend, hosts, expect_blocked):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for ip in ["10.99.0.1", *hosts]:
        subprocess.run(["ip", "addr", "add", f"{ip}/32", "dev", "lo"], check=False)
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("10.99.0.1", 8080))
    server.listen(64)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
                conn.close()
            except OSError:
                return
    threading.Thread(target=serve, daemon=True).start()

    def can_connect(ip, timeout=0.5):
        sock = socket.socket()
        sock.settimeout(timeout)
        sock.bind((ip, 0))
        try:
            sock.connect(("10.99.0.1", 8080))
            return True
        except OSError:
            return False
        finally:
            sock.close()

    results = []
    for ip in hosts:
        connected = can_connect(ip)
        results.append({"ip": ip, "expected_blocked": ip in expect_blocked, "connected": connected,
                        "correct": connected != (ip in expect_blocked)})
    probe = next(ip for ip in hosts if ip not in expect_blocked)
    fw.block_once(probe)
    during = can_connect(probe)
    time.sleep(fw.once_timeout_s + 0.3)
    after = can_connect(probe)
    server.close()
    return {"hosts": results, "once_probe": probe, "once_blocked_during": not during,
            "once_allowed_after_timeout": after, "counters": fw.counters()}


def enforcement(rows, timeouts=(0.0, 1.0, 2.0, 5.0, 10.0, 30.0)):
    def score(blocked):
        attack_blocked = [b for b, row in zip(blocked, rows) if row["y"]]
        benign_blocked = [b for b, row in zip(blocked, rows) if not row["y"]]
        recall, fpr = sum(attack_blocked) / len(attack_blocked), sum(benign_blocked) / len(benign_blocked)
        return {"recall": recall, "FPR": fpr, "bal_acc": (recall + 1 - fpr) / 2}

    out = [{"wariant": "symulacja (decyzja blokuje biezacy przeplyw)",
            **score([row["blocked"] for row in rows])}]
    for timeout in timeouts:
        banned, last_once, blocked = set(), {}, []
        for row in rows:
            ip, now = row["src"], row["t"]
            blocked.append(ip in banned or (ip in last_once and now - last_once[ip] <= timeout))
            if row["op"] == "add":
                banned.add(ip)
            elif row["op"] == "del":
                banned.discard(ip)
            elif row["op"] == "once":
                last_once[ip] = now
        out.append({"wariant": f"nftables, BLOCK = @rl_once z timeoutem {timeout:g} s", **score(blocked)})
    return out


def cmd_replay(args):
    rows = load_decisions(args.decisions)
    name = os.path.splitext(os.path.basename(args.decisions))[0].replace("nft_decisions_", "")
    fw = FirewallBackend(once_timeout_s=args.once_timeout)
    setup_ms = fw.setup()
    print(f"[nft] {name}: {len(rows):,} decyzji, operacje: "
          f"{dict(Counter(row['op'] or 'brak' for row in rows))}", flush=True)

    t0 = time.perf_counter()
    latencies, consistency = replay_ops(fw, rows)
    wall_s = time.perf_counter() - t0
    hosts = sorted({row["src"] for row in rows})
    subprocess_ms = subprocess_latency()
    assert fw.members(BAN_SET) == set(consistency["final_ban"]), "pomiar subprocess zmienil @rl_ban"
    fw.nft.run(f"flush set {TABLE} {ONCE_SET}")
    functional = functional_test(fw, hosts, set(consistency["final_ban"]))
    enforcement_rows = enforcement(rows)

    inference_ms = [row["infer_us"] / 1000.0 for row in rows]
    all_ops = latencies["add"] + latencies["del"] + latencies["once"]
    summary = {
        "model": name, "n_decisions": len(rows), "setup_ms": setup_ms,
        "replay_wall_s": wall_s, "n_ops": len(all_ops),
        "latency_ms": {"agent_inference": summarize(inference_ms),
                       **{f"nft_{k}": summarize(v) for k, v in latencies.items()},
                       "nft_libnftables_all": summarize(all_ops),
                       "nft_subprocess_add": summarize(subprocess_ms)},
        "consistency": consistency, "functional": functional, "enforcement": enforcement_rows,
    }
    os.makedirs(args.out_dir, exist_ok=True)
    path = os.path.join(args.out_dir, f"nft_replay_{name}.json")
    with open(path, "w") as f:
        json.dump(summary, f, indent=2)
    with open(os.path.join(args.out_dir, f"nft_enforcement_{name}.csv"), "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(enforcement_rows[0]))
        writer.writeheader()
        writer.writerows(enforcement_rows)

    latency = summary["latency_ms"]
    print(f"  setup ruleset: {setup_ms:.2f} ms; odtworzenie {len(all_ops):,} operacji w {wall_s:.2f} s")
    for key in ("agent_inference", "nft_add", "nft_del", "nft_once", "nft_subprocess_add"):
        stats = latency[key]
        if stats["n"]:
            print(f"  {key:20s} n={stats['n']:5d}  mediana={stats['median']:.3f} ms  p99={stats['p99']:.3f} ms")
    print(f"  zgodnosc @{BAN_SET} z symulacja: {consistency['checks'] - consistency['mismatches']}/{consistency['checks']} "
          f"kontroli OK; koncowy ban: {consistency['final_ban']}")
    n_correct = sum(h["correct"] for h in functional["hosts"])
    print(f"  test funkcjonalny TCP: {n_correct}/{len(functional['hosts'])} hostow zgodnie z oczekiwaniem; "
          f"BLOCK jednorazowy: blokuje={functional['once_blocked_during']}, "
          f"wygasa po {args.once_timeout:g} s={functional['once_allowed_after_timeout']}; liczniki: {functional['counters']}")
    for variant in enforcement_rows:
        print(f"  {variant['wariant']:52s} recall={variant['recall']:.3f} FPR={variant['FPR']:.4f} bal={variant['bal_acc']:.3f}")
    print(f"  zapisano {path}")


def cmd_demo(args):
    rows = load_decisions(args.decisions)
    names = {}
    if os.path.exists(args.hosts):
        with open(args.hosts) as f:
            hosts_info = json.load(f)
        names = {ip: host for group in ("attackers", "clients") for host, ip in hosts_info.get(group, {}).items()}

    def who(ip):
        return f"{ip} ({names.get(ip, '?')})"

    def show(title):
        print(f"\n--- {title}: nft list table {TABLE} ---")
        print(fw.nft.run(f"list table {TABLE}")[1].rstrip())

    fw = FirewallBackend(once_timeout_s=args.once_timeout)
    fw.nft.echo = True
    print("=== 1. Start: zaladowanie rulesetu (pusta zapora agenta) ===")
    fw.setup()
    show("po starcie")

    print(f"\n=== 2. Pierwsze {args.steps} decyzji zmieniajacych zapore "
          f"(z {len(rows):,} decyzji agenta) ===")
    shown, seen_ip = 0, Counter()
    for i, row in enumerate(rows):
        if not row["op"]:
            continue
        seen_ip[row["src"]] += 1
        if seen_ip[row["src"]] > args.per_ip:
            continue
        kind = "ATAK" if row["y"] else "ruch legalny"
        print(f"\n[przeplyw #{i}, t={row['t']:.2f} s] zrodlo {who(row['src'])}, {kind} -> agent: {row['action']}")
        {"add": lambda: fw.ban(row["src"]), "del": lambda: fw.unban(row["src"]),
         "once": lambda: fw.block_once(row["src"])}[row["op"]]()
        shown += 1
        if shown in (1, args.steps) or shown == args.steps // 2:
            show(f"po {shown}. operacji")
        if shown >= args.steps:
            break
    skipped = Counter(row["action"] for row in rows if not row["op"])
    print(f"\n(decyzje bez zmiany zapory: {dict(skipped)})")

    if args.extra:
        print("\n=== 3. Przyklad REMOVE_RULE i trwalego bana z timeoutem (recznie, poza decyzjami) ===")
        banned = sorted(fw.members(BAN_SET))
        if banned:
            print(f"\nagent: REMOVE_RULE dla {who(banned[0])}")
            fw.unban(banned[0])
        print("\nwariant: ADD_RULE z wygasaniem po 1 h (np. zeby nie trzymac banow w nieskonczonosc)")
        fw.ban("192.0.2.10", timeout_s=3600)
        show("koncowy stan")


def main():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd", required=True)
    demo_parser = subparsers.add_parser("demo")
    demo_parser.add_argument("--decisions", required=True)
    demo_parser.add_argument("--hosts", default="src/capture/docker/captures/run5_hosts.json")
    demo_parser.add_argument("--steps", type=int, default=6)
    demo_parser.add_argument("--per-ip", type=int, default=2, help="ile operacji pokazac na jedno zrodlo")
    demo_parser.add_argument("--once-timeout", type=float, default=10.0)
    demo_parser.add_argument("--extra", action="store_true", help="dodatkowo przyklad REMOVE_RULE i bana z timeoutem")
    replay_parser = subparsers.add_parser("replay")
    replay_parser.add_argument("--decisions", required=True)
    replay_parser.add_argument("--once-timeout", type=float, default=10.0)
    replay_parser.add_argument("--out-dir", default="results")
    args = parser.parse_args()
    if args.cmd == "replay":
        cmd_replay(args)
    elif args.cmd == "demo":
        cmd_demo(args)


if __name__ == "__main__":
    main()
