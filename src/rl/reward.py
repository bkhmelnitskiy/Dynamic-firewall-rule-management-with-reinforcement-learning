"""Funkcja nagrody agenta zapory i presety wag (kompromis fałszywe alarmy - przepuszczone ataki).

Wagi są w osobnej klasie, żeby łatwo je zmieniać w eksperymentach i opisać w pracy.
Wartości wyjściowe (TP +15, TN +5, FP -15, FN -25) pochodzą z pracy Gustavssona
i Lundstedta (Lund University). Do tego dochodzi mała kara za liczbę aktywnych reguł
i za czas decyzji (w symulacji równy 0).

Presety:
  security_first     - gorszy jest przepuszczony atak (FN -25, FP -15),
  availability_first - gorsze jest zablokowanie legalnego ruchu (FN -15, FP -25),
  balanced           - FP i FN karane tak samo (-20).
Seria fnfp_<r> (eksperyment z run3/run4) ma stałą sumę kar FN + FP = -40 i zmienia
tylko proporcję, więc r = 1 to dokładnie balanced.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RewardWeights:
    true_block: float = 15.0
    true_allow: float = 5.0
    false_positive: float = -15.0
    false_negative: float = -25.0
    ruleset_size: float = -0.01
    decision_latency: float = -0.001


SECURITY_FIRST = RewardWeights(false_positive=-15.0, false_negative=-25.0)

AVAILABILITY_FIRST = RewardWeights(false_positive=-25.0, false_negative=-15.0)

BALANCED = RewardWeights(false_positive=-20.0, false_negative=-20.0)

REWARD_PRESETS = {
    "security_first": SECURITY_FIRST,
    "availability_first": AVAILABILITY_FIRST,
    "balanced": BALANCED,
}


FN_FP_RATIOS = [0.2, 0.5, 1.0, 2.0, 5.0]


def ratio_weights(r: float, total: float = 40.0) -> RewardWeights:
    return RewardWeights(false_negative=-total * r / (1 + r),
                         false_positive=-total / (1 + r))


RATIO_PRESETS = {f"fnfp_{r:g}": ratio_weights(r) for r in FN_FP_RATIOS if r != 1.0}
ALL_PRESETS = {**REWARD_PRESETS, **RATIO_PRESETS}


def compute_reward(
    is_attack: bool,
    action_blocks: bool,
    ruleset_size: int,
    decision_latency_ms: float,
    w: RewardWeights = RewardWeights(),
) -> float:
    reward = 0.0
    if is_attack and action_blocks:
        reward += w.true_block
    elif is_attack and not action_blocks:
        reward += w.false_negative
    elif not is_attack and action_blocks:
        reward += w.false_positive
    else:
        reward += w.true_allow

    reward += w.ruleset_size * ruleset_size
    reward += w.decision_latency * decision_latency_ms
    return reward
