"""Środowisko Gymnasium: zarządzanie regułami zapory jako problem uczenia ze wzmocnieniem.

Etap C. Agent przegląda przepływy w kolejności czasowej i dla każdego decyduje, czy
ruch ze źródła przepuścić, zablokować jednorazowo, czy założyć trwałą regułę blokującą
to źródło (odpowiednik wpisu do zbioru w nftables). Reguły działają w czasie: dopóki
reguła na źródle jest aktywna, kolejne przepływy tego źródła są blokowane bez pytania
agenta. Opłaca się to przy prawdziwym atakującym (jedna decyzja zatrzymuje wiele
przepływów), a szkodzi przy legalnym kliencie (ciągłe fałszywe alarmy). Dlatego jest
to problem sekwencyjny, a nie zwykła klasyfikacja przepływ po przepływie.

Obserwacja celowo nie zawiera tożsamości źródła ani cech pojedynczego przepływu
(te nie przenoszą się z CIC-IDS2017 na ruch z labu):
    [cechy kontekstu źródła] + [3 wartości opisujące stan zapory]
Stan zapory: liczba aktywnych reguł (znormalizowana), czy bieżące źródło ma już regułę
(0/1) i średni udział blokad w ostatnich 50 decyzjach. Adres IP służy wyłącznie
wewnątrz środowiska do stosowania reguł, tak jak w prawdziwej zaporze.

Akcje (Discrete(5)): ALLOW, BLOCK (tylko ten przepływ), ADD_RULE (trwała blokada
źródła), REMOVE_RULE (zdjęcie reguły źródła), NO_OP (bez zmian, czyli przepuść).
"""
from __future__ import annotations

import numpy as np
import gymnasium as gym
from gymnasium import spaces

from src.rl.reward import RewardWeights, compute_reward


class Action:
    ALLOW = 0
    BLOCK = 1
    ADD_RULE = 2
    REMOVE_RULE = 3
    NO_OP = 4


N_FIREWALL_SCALARS = 3
_RULES_NORM = 100.0
_RECENT_WINDOW = 50


class FirewallEnv(gym.Env):
    metadata = {"render_modes": []}

    def __init__(self, X, y, groups, weights: RewardWeights | None = None,
                 episode_len: int | None = None, random_reset: bool = False):
        super().__init__()
        self.X = np.asarray(X, dtype=np.float32)
        self.y = np.asarray(y, dtype=np.int64)
        self.groups = np.asarray(groups)
        assert len(self.X) == len(self.y) == len(self.groups)
        self.weights = weights or RewardWeights()
        self.n = len(self.X)
        self.episode_len = min(episode_len, self.n) if episode_len else self.n
        self.random_reset = random_reset

        self.observation_space = spaces.Box(
            low=-np.inf, high=np.inf,
            shape=(self.X.shape[1] + N_FIREWALL_SCALARS,), dtype=np.float32,
        )
        self.action_space = spaces.Discrete(5)

        self._start = 0
        self._i = 0
        self._active_rules: set = set()
        self._recent = np.zeros(_RECENT_WINDOW, dtype=np.float32)
        self._rp = 0

    def _obs(self, idx: int) -> np.ndarray:
        src_has_rule = 1.0 if self.groups[idx] in self._active_rules else 0.0
        firewall_state = np.array([
            min(len(self._active_rules) / _RULES_NORM, 1.0),
            src_has_rule,
            float(self._recent.mean()),
        ], dtype=np.float32)
        return np.concatenate([self.X[idx], firewall_state])

    def reset(self, *, seed=None, options=None):
        super().reset(seed=seed)
        if self.random_reset and self.n > self.episode_len:
            self._start = int(self.np_random.integers(0, self.n - self.episode_len + 1))
        else:
            self._start = 0
        self._i = self._start
        self._active_rules = set()
        self._recent[:] = 0.0
        self._rp = 0
        return self._obs(self._i), {}

    def step(self, action: int):
        idx = self._i
        src = self.groups[idx]
        is_attack = bool(self.y[idx])
        had_rule = src in self._active_rules

        if had_rule:
            if action == Action.REMOVE_RULE:
                self._active_rules.discard(src)
                blocked = False
            else:
                blocked = True
        else:
            if action == Action.ADD_RULE:
                self._active_rules.add(src)
                blocked = True
            elif action == Action.BLOCK:
                blocked = True
            else:
                blocked = False

        reward = compute_reward(
            is_attack=is_attack,
            action_blocks=blocked,
            ruleset_size=len(self._active_rules),
            decision_latency_ms=0.0,
            w=self.weights,
        )

        self._recent[self._rp % _RECENT_WINDOW] = 1.0 if blocked else 0.0
        self._rp += 1

        self._i += 1
        truncated = self._i >= self._start + self.episode_len or self._i >= self.n
        terminated = False
        obs = self._obs(self._i) if not truncated else self._obs(idx)
        info = {"is_attack": is_attack, "blocked": blocked,
                "n_rules": len(self._active_rules)}
        return obs, float(reward), terminated, truncated, info
