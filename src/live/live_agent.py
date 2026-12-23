"""Pokaz na żywo: agent RL steruje nftables na ofierze w czasie rzeczywistym.

Agent działa w kontenerze `fw-agent`, który dzieli przestrzeń sieciową z DVWA
(network_mode: service:dvwa, uprawnienie NET_ADMIN), więc jego reguły nftables naprawdę
filtrują ruch przychodzący do ofiary. Przepływ danych:

  tcpdump (eth0, port 80) -> śledzenie połączeń TCP (SYN ... FIN/RST)
    -> po zakończeniu połączenia: cechy kontekstu źródła (te same definicje co
       src/data/context_features.py: okna 1/5/30 s, log1p) + 3 wartości stanu zapory
    -> polityka agenta (MLP z pliku .npz, zob. export_policy.py) -> akcja
    -> operacja nftables (FirewallBackend z nftables_backend.py: @rl_ban/@rl_once).

Tak jak w symulacji (FirewallEnv), decyzja zapada po zaobserwowaniu połączenia,
a reguła blokuje kolejne połączenia tego źródła. Połączenia zablokowane widać jako
same pakiety SYN (tcpdump widzi pakiety przed filtrem) - zamykamy je po --syn-timeout.

Informacja zwrotna administratora (fałszywy ban legalnego klienta):
  administrator dopisuje {"ip": ...} do pliku --feedback (run_live_demo.sh fp <host>).
  Agent wtedy:
    1) zdejmuje źródło z @rl_ban i @rl_once,
    2) przez --grace sekund nie zakłada mu nowych blokad (decyzje są dalej liczone
       i logowane jako "grace"),
    3) zapisuje obserwacje tego źródła z okna [ban - --fb-lookback, teraz] do
       --feedback-dir jako ruch legalny (cechy kontekstu, bez połączeń z samymi SYN-ami).
  Agent sam się nie uczy (wagi są stałe). Dotrenowanie z karą za fałszywy alarm robi
  offline src/rl/admin_finetune.py; nowa polityka trafia do pliku --policy-update,
  a agent przeładowuje ją bez restartu.

Uruchomienie (w kontenerze, zob. src/live/run_live_demo.sh):
  python3 /project/src/live/live_agent.py --policy /project/experiments/live/policy_a2c_avail_s43.npz \
      --hosts /captures/live_hosts.json
Wymaga tylko numpy i biblioteki standardowej (w kontenerze nie ma torch ani SB3).
"""
from __future__ import annotations

import argparse
import bisect
import csv
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict, deque

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "firewall"))
from nftables_backend import BAN_SET, ONCE_SET, TABLE, FirewallBackend

WINDOWS = (1, 5, 30)
ACTIONS = ["ALLOW", "BLOCK", "ADD_RULE", "REMOVE_RULE", "NO_OP"]
RULES_NORM, RECENT = 100.0, 50
HIST_MAX_S = 600.0
LINE = re.compile(r"^(\d+\.\d+) IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+): "
                  r"Flags \[([^\]]*)\].*?length (\d+)")


def sample_std(xs):
    if len(xs) < 2:
        return 0.0
    mean = sum(xs) / len(xs)
    return math.sqrt(sum((x - mean) ** 2 for x in xs) / (len(xs) - 1))


def flows_array(hist_rows, selected):
    selected_ids = {id(row) for row in selected}
    return np.array([[row[5], row[3], row[4], row[6], row[2], 1.0 if id(row) in selected_ids else 0.0]
                     for row in hist_rows], dtype=np.float64).reshape(-1, 6)


class ContextTracker:
    def __init__(self, max_age=60.0):
        self.flows = defaultdict(list)
        self.max_age = max_age

    def add(self, src, start, fwd, bwd, dur):
        flows = self.flows[src]
        bisect.insort(flows, (start, fwd, bwd, dur))
        while len(flows) > 1 and flows[1][0] < start - self.max_age:
            flows.pop(0)

    def features(self, src, start):
        flows = self.flows[src]
        n_past = bisect.bisect_right(flows, (start, math.inf, math.inf, math.inf))
        starts = [flow[0] for flow in flows[:n_past]]
        gaps = [None] + [starts[k] - starts[k - 1] for k in range(1, len(starts))]
        feats = [gaps[-1] if len(starts) > 1 else 3600.0]
        for window in WINDOWS:
            in_window = [k for k in range(n_past) if starts[k] >= start - window]
            window_flows = [flows[k] for k in in_window]
            window_gaps = [gaps[k] for k in in_window if gaps[k] is not None]
            fwd, bwd, dur = ([flow[1] for flow in window_flows], [flow[2] for flow in window_flows],
                             [flow[3] for flow in window_flows])
            feats += [len(window_flows), sum(window_gaps) / len(window_gaps) if window_gaps else float(window),
                      sample_std(window_gaps),
                      sum(bwd) / len(bwd), sample_std(bwd), sum(fwd) / len(fwd), sample_std(fwd),
                      sum(dur) / len(dur)]
        return feats


class Policy:
    def __init__(self, path):
        weights = np.load(path)
        self.layers = [(weights["W1"], weights["b1"]), (weights["W2"], weights["b2"])]
        self.output_layer = (weights["W3"], weights["b3"])
        self.name = str(weights["model"])

    def act(self, obs):
        hidden = obs
        for weight, bias in self.layers:
            hidden = np.tanh(hidden @ weight.T + bias)
        return int(np.argmax(hidden @ self.output_layer[0].T + self.output_layer[1]))


class FlowTracker:
    def __init__(self, victim, port=80, syn_timeout=3.0, idle_timeout=15.0):
        self.victim, self.port = victim, str(port)
        self.syn_timeout, self.idle_timeout = syn_timeout, idle_timeout
        self.open_flows = {}

    def _done(self, key):
        flow = self.open_flows.pop(key)
        return (key[0], flow[0], flow[2], flow[3], flow[1] - flow[0])

    def packet(self, line):
        match = LINE.match(line)
        if not match:
            return []
        ts, src_ip, src_port, dst_ip, dst_port, flags, length = match.groups()
        ts, length = float(ts), int(length)
        to_server = dst_port == self.port and dst_ip == self.victim
        key = (src_ip, src_port) if to_server else (dst_ip, dst_port)
        if key[0] == self.victim:
            return []
        flow = self.open_flows.get(key)
        if flow is None:
            if to_server and flags == "S":
                self.open_flows[key] = [ts, ts, 0, 0, False, False, True]
            return []
        if flow[4] and flow[5]:
            flow[1] = ts
            return [self._done(key)]
        flow[1] = ts
        if to_server:
            flow[2] += length
        else:
            flow[3] += length
            flow[6] = False
        if "F" in flags:
            flow[4 if to_server else 5] = True
        if "R" in flags:
            return [self._done(key)]
        return []

    def expire(self, now):
        finished = []
        for key, flow in list(self.open_flows.items()):
            idle = now - flow[1]
            if (flow[6] and idle > self.syn_timeout) or idle > self.idle_timeout:
                finished.append(self._done(key))
        return finished

    def flush(self):
        return [self._done(key) for key in list(self.open_flows)]


class LiveAgent:
    def __init__(self, args):
        self.args = args
        self.policy = Policy(args.policy)
        self.fw = FirewallBackend(once_timeout_s=args.once_timeout)
        self.fw.setup()
        self.context = ContextTracker()
        self.rules = set()
        self.recent = deque([0.0] * RECENT, maxlen=RECENT)
        self.flows = FlowTracker(args.victim, args.port, args.syn_timeout, args.idle_timeout)
        self.lock = threading.Lock()
        self.names = {}
        if args.hosts and os.path.exists(args.hosts):
            hosts_info = json.load(open(args.hosts))
            self.names = {ip: (name, "ATAKUJACY") for name, ip in hosts_info.get("attackers", {}).items()}
            self.names.update({ip: (name, "legalny") for name, ip in hosts_info.get("clients", {}).items()})
        self.stats = defaultdict(Counter)
        self.latencies_ms = []
        self.start_time = time.time()
        self.history = defaultdict(deque)
        self.ban_time = {}
        self.grace = {}
        self.feedback_pos = os.path.getsize(args.feedback) if os.path.exists(args.feedback) else 0
        self.policy_mtime = self.start_time
        self.log = open(args.log, "w", newline="") if args.log else None
        if self.log:
            self.csv_writer = csv.writer(self.log)
            self.csv_writer.writerow(["t", "src", "host", "rola", "fwd", "bwd", "dur", "action", "op", "lat_ms"])

    def who(self, ip):
        name, role = self.names.get(ip, ("?", "?"))
        return f"{ip:<12} {name:<10} {role:<9}"

    def decide(self, src, start, fwd, bwd, dur):
        t0 = time.perf_counter()
        self.context.add(src, start, fwd, bwd, dur)
        features = np.log1p(np.maximum(np.array(self.context.features(src, start), dtype=np.float32), 0))
        had_rule = src in self.rules
        fw_state = np.array([min(len(self.rules) / RULES_NORM, 1.0), 1.0 if had_rule else 0.0,
                             float(np.mean(self.recent))], dtype=np.float32)
        action = self.policy.act(np.concatenate([features, fw_state]))
        op = ""
        now = time.time()
        history = self.history[src]
        history.append((now, features, action, fwd, bwd, start, dur))
        while history and history[0][0] < now - HIST_MAX_S:
            history.popleft()
        if not had_rule and action in (1, 2) and self.grace.get(src, 0) > now:
            blocked, op = False, f"grace (admin) - pominieto {ACTIONS[action]}"
            self.stats[src]["grace_pominiete"] += 1
        elif had_rule:
            blocked = action != 3
            if action == 3:
                try:
                    self.fw.unban(src)
                except RuntimeError:
                    pass
                self.rules.discard(src)
                op = "delete element @rl_ban"
        elif action == 2:
            self.fw.ban(src)
            self.rules.add(src)
            blocked, op = True, "add element @rl_ban"
        elif action == 1:
            self.fw.block_once(src)
            blocked, op = True, f"add element @rl_once (timeout {self.args.once_timeout:g}s)"
        else:
            blocked = False
        if action in (1, 2) and blocked and not had_rule:
            self.ban_time[src] = now
        latency_ms = (time.perf_counter() - t0) * 1000.0
        self.recent.append(1.0 if blocked else 0.0)
        self.latencies_ms.append(latency_ms)
        host_stats = self.stats[src]
        host_stats["polaczenia"] += 1
        host_stats["decyzja_blokuj"] += blocked
        if op:
            print(f"[{time.time() - self.start_time:7.1f}s] {self.who(src)} -> {ACTIONS[action]:<11} "
                  f"nft: {op} {{ {src} }}   ({latency_ms:.2f} ms)", flush=True)
        if self.log:
            name, role = self.names.get(src, ("?", "?"))
            self.csv_writer.writerow([f"{start:.6f}", src, name, role, fwd, bwd, f"{dur:.6f}",
                                      ACTIONS[action], op, f"{latency_ms:.3f}"])

    def packet(self, line):
        with self.lock:
            for flow in self.flows.packet(line):
                self.decide(*flow)

    def reaper(self):
        while True:
            time.sleep(0.5)
            with self.lock:
                for flow in self.flows.expire(time.time()):
                    self.decide(*flow)
                self.sync_rules()
                self.poll_feedback()
                self.poll_policy_update()

    def sync_rules(self):
        try:
            actual = self.fw.members(BAN_SET)
        except RuntimeError:
            return
        if actual != self.rules:
            print(f"[{time.time() - self.start_time:7.1f}s] stan @{BAN_SET} zmieniony poza agentem: "
                  f"{sorted(self.rules)} -> {sorted(actual)}", flush=True)
            self.rules = actual

    def poll_feedback(self):
        if not os.path.exists(self.args.feedback):
            return
        size = os.path.getsize(self.args.feedback)
        if size < self.feedback_pos:
            self.feedback_pos = 0
        if size == self.feedback_pos:
            return
        with open(self.args.feedback) as f:
            f.seek(self.feedback_pos)
            lines = f.read().splitlines()
            self.feedback_pos = f.tell()
        for line in lines:
            try:
                ip = json.loads(line)["ip"]
            except (ValueError, KeyError, TypeError):
                print(f"[admin] pominieto niepoprawny wpis: {line!r}", flush=True)
                continue
            self.admin_false_positive(ip)

    def admin_false_positive(self, ip):
        now = time.time()
        self.fw.clear(ip)
        self.rules.discard(ip)
        self.grace[ip] = now + self.args.grace
        since = self.ban_time.get(ip, now) - self.args.fb_lookback
        reported = [row for row in self.history[ip] if row[0] >= since and (row[3] or row[4])]
        print(f"[{now - self.start_time:7.1f}s] ADMIN: {self.who(ip)} = FALSZYWY ALARM -> "
              f"nft: destroy element @rl_ban/@rl_once {{ {ip} }}; ochrona {self.args.grace:g}s; "
              f"zapisano {len(reported)} obserwacji", flush=True)
        self.stats[ip]["admin_fp"] += 1
        if self.log:
            name, role = self.names.get(ip, ("?", "?"))
            self.csv_writer.writerow([f"{now:.6f}", ip, name, role, "", "", "", "ADMIN_FP", "destroy @rl_ban/@rl_once", ""])
        if not reported:
            return
        os.makedirs(self.args.feedback_dir, exist_ok=True)
        path = os.path.join(self.args.feedback_dir,
                            f"fb_{time.strftime('%Y%m%d_%H%M%S')}_{ip.replace('.', '-')}.npz")
        np.savez(path, X=np.stack([row[1] for row in reported]).astype(np.float32),
                 t=np.array([row[0] for row in reported]), action=np.array([row[2] for row in reported]),
                 src=ip, host=self.names.get(ip, ("?",))[0], policy=self.policy.name,
                 ban_t=self.ban_time.get(ip, np.nan), admin_t=now,
                 flows=flows_array([row for row in self.history[ip] if row[0] >= since - max(WINDOWS)], reported))
        print(f"           -> {path}", flush=True)

    def poll_policy_update(self):
        path = self.args.policy_update
        if not path or not os.path.exists(path) or os.path.getmtime(path) <= self.policy_mtime:
            return
        mtime = os.path.getmtime(path)
        try:
            new_policy = Policy(path)
        except Exception as exc:
            print(f"[admin] nie wczytano {path}: {exc}", flush=True)
            return
        old_name, self.policy, self.policy_mtime = self.policy.name, new_policy, mtime
        print(f"[{time.time() - self.start_time:7.1f}s] POLITYKA PODMIENIONA: {old_name} -> {new_policy.name} ({path})", flush=True)

    def status(self):
        while True:
            time.sleep(self.args.status_every)
            with self.lock:
                banned = sorted(self.fw.members(BAN_SET))
                blocked_once = sorted(self.fw.members(ONCE_SET))
                dropped = {c["set"]: c["packets"] for c in self.fw.counters()}
                recent_latencies = sorted(self.latencies_ms[-2000:])
            print(f"\n===== [{time.time() - self.start_time:7.1f}s] stan zapory (nft list table {TABLE}) =====")
            print(f"  @{BAN_SET:<8} ({len(banned)}): " + ", ".join(f"{ip} {self.names.get(ip, ('?',))[0]}" for ip in banned))
            print(f"  @{ONCE_SET:<8} ({len(blocked_once)}): " + ", ".join(f"{ip} {self.names.get(ip, ('?',))[0]}" for ip in blocked_once))
            print(f"  odrzucone pakiety: rl_ban={dropped.get(BAN_SET, 0)}  rl_once={dropped.get(ONCE_SET, 0)}")
            if recent_latencies:
                print(f"  czas decyzji (cechy+agent+nft): mediana {recent_latencies[len(recent_latencies) // 2]:.2f} ms, "
                      f"p99 {recent_latencies[int(len(recent_latencies) * .99)]:.2f} ms")
            print(f"  {'zrodlo':<34} {'polaczen':>9} {'zablokowane decyzja':>20}")
            for ip, host_stats in sorted(self.stats.items(), key=lambda item: self.names.get(item[0], ("~",))[0]):
                print(f"  {self.who(ip)} {host_stats['polaczenia']:>9} {host_stats['decyzja_blokuj']:>20}")
            print(flush=True)
            if self.log:
                self.log.flush()

    def run(self):
        print(f"[fw-agent] polityka {self.policy.name}; ofiara {self.args.victim}:{self.args.port}; "
              f"ruleset {TABLE} zaladowany; nasluch tcpdump...", flush=True)
        threading.Thread(target=self.reaper, daemon=True).start()
        threading.Thread(target=self.status, daemon=True).start()
        proc = subprocess.Popen(["tcpdump", "-i", self.args.iface, "-n", "-tt", "-l", "-S",
                                 f"tcp port {self.args.port}"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        for line in proc.stdout:
            self.packet(line)


def victim_ip(iface):
    output = subprocess.run(["ip", "-4", "-o", "addr", "show", iface], capture_output=True, text=True).stdout
    return output.split()[3].split("/")[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", required=True)
    parser.add_argument("--hosts", default="/captures/live_hosts.json")
    parser.add_argument("--iface", default="eth0")
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--once-timeout", type=float, default=10.0)
    parser.add_argument("--syn-timeout", type=float, default=3.0)
    parser.add_argument("--idle-timeout", type=float, default=15.0)
    parser.add_argument("--status-every", type=float, default=15.0)
    parser.add_argument("--log", default="/captures/live_decisions.csv")
    parser.add_argument("--feedback", default="/captures/admin_feedback.jsonl",
                        help="plik zgloszen administratora (linie JSON {\"ip\": ...})")
    parser.add_argument("--feedback-dir", default="/captures/admin_feedback",
                        help="katalog na obserwacje z falszywych banow (dla admin_finetune.py)")
    parser.add_argument("--grace", type=float, default=60.0,
                        help="s bez nowych blokad zrodla po zgloszeniu administratora")
    parser.add_argument("--fb-lookback", type=float, default=60.0,
                        help="ile s przed blokada zapisac jako ruch legalny")
    parser.add_argument("--policy-update", default="/captures/policy_update.npz",
                        help="plik z dotrenowana polityka; nowszy niz start agenta -> przeladowanie")
    parser.add_argument("--pcap", help="tryb testowy: polaczenia z pliku pcap -> --flows-out (bez zapory)")
    parser.add_argument("--victim", help="IP ofiary (dla --pcap)")
    parser.add_argument("--flows-out", default="/captures/live_flows.csv")
    args = parser.parse_args()
    if args.pcap:
        offline_flows(args)
        return
    args.victim = victim_ip(args.iface)
    LiveAgent(args).run()


def offline_flows(args):
    tracker = FlowTracker(args.victim, args.port, args.syn_timeout, args.idle_timeout)
    proc = subprocess.Popen(["tcpdump", "-r", args.pcap, "-n", "-tt", "-S", f"tcp port {args.port}"],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    count = 0
    with open(args.flows_out, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["src", "sport_dummy", "start", "fwd", "bwd", "dur"])
        last = 0.0
        for line in proc.stdout:
            for flow in tracker.packet(line):
                writer.writerow([flow[0], "", f"{flow[1]:.6f}", flow[2], flow[3], f"{flow[4]:.6f}"])
                count += 1
            match = LINE.match(line)
            if match and float(match.group(1)) - last > 1.0:
                last = float(match.group(1))
                for flow in tracker.expire(last):
                    writer.writerow([flow[0], "", f"{flow[1]:.6f}", flow[2], flow[3], f"{flow[4]:.6f}"])
                    count += 1
        for flow in tracker.flush():
            writer.writerow([flow[0], "", f"{flow[1]:.6f}", flow[2], flow[3], f"{flow[4]:.6f}"])
            count += 1
    print(f"[offline] {count} polaczen -> {args.flows_out}")


if __name__ == "__main__":
    main()
