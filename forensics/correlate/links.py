"""
forensics.correlate.links – Link generation, temporal decay, and noisy-OR combination.

PRD §7:
1. Link types and default weights (configurable):
   same_user:          0.6
   same_src_ip:        0.7
   same_host:          0.4
   same_process:       0.6
   same_file:          0.6
   ip_to_user_pivot:   0.8
   user_to_host_pivot: 0.7
   temporal_proximity: 0.2
2. Exponential time decay with half-life (default 600s).
3. Noisy-OR combination across multiple link reasons between the same pair:
   S_combined = 1 - prod(1 - S_i)
4. Pruning links below min_strength.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from forensics.correlate.entity_index import EntityIndex, IndexedEvent


@dataclass
class SingleLinkEvidence:
    link_type: str
    shared_value: str
    raw_weight: float
    strength: float
    reason: str


@dataclass
class CorrelationLink:
    event_a: int
    event_b: int
    link_type: str          # Primary / dominant link type
    shared_value: str       # Concrete shared value
    time_gap_s: float
    strength: float
    reason: str             # Full explanatory reason
    evidence_list: List[SingleLinkEvidence]


DEFAULT_LINK_WEIGHTS = {
    "same_user": 0.6,
    "same_src_ip": 0.7,
    "same_host": 0.4,
    "same_process": 0.6,
    "same_file": 0.6,
    "ip_to_user_pivot": 0.8,
    "user_to_host_pivot": 0.7,
    "temporal_proximity": 0.2,
}


class LinkEvaluator:
    """
    Evaluates correlation links between pairs of indexed events.
    """

    def __init__(
        self,
        weights: Optional[Dict[str, float]] = None,
        max_gap_s: float = 3600.0,
        half_life_s: float = 600.0,
        min_strength: float = 0.15,
    ) -> None:
        self.weights = dict(DEFAULT_LINK_WEIGHTS)
        if weights:
            self.weights.update(weights)

        self.max_gap_s = float(max_gap_s)
        self.half_life_s = max(1.0, float(half_life_s))
        self.min_strength = float(min_strength)

    def compute_decay(self, time_gap_s: float) -> float:
        """Calculate exponential half-life decay multiplier in (0.0, 1.0]."""
        if time_gap_s <= 0.0:
            return 1.0
        return math.exp(-math.log(2.0) * time_gap_s / self.half_life_s)

    def evaluate_pair(
        self,
        ev_a: IndexedEvent,
        ev_b: IndexedEvent,
        index: EntityIndex,
    ) -> Optional[CorrelationLink]:
        """
        Evaluate candidate links between ev_a and ev_b.
        Ensures ev_a is the earlier (or equal) event chronologically.
        """
        if ev_a.ts_epoch > ev_b.ts_epoch:
            ev_a, ev_b = ev_b, ev_a

        time_gap_s = round(ev_b.ts_epoch - ev_a.ts_epoch, 2)
        if time_gap_s > self.max_gap_s:
            return None

        decay = self.compute_decay(time_gap_s)
        evidence: List[SingleLinkEvidence] = []

        # 1. same_user
        if ev_a.user and ev_b.user and ev_a.user == ev_b.user:
            idf = index.get_idf_factor("user", ev_a.user)
            w = self.weights.get("same_user", 0.6)
            s = round(w * decay * idf, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="same_user",
                    shared_value=ev_a.user,
                    raw_weight=w,
                    strength=s,
                    reason=f"Shared user '{ev_a.user}'",
                )
            )

        # 2. same_src_ip
        if ev_a.src_ip and ev_b.src_ip and ev_a.src_ip == ev_b.src_ip:
            idf = index.get_idf_factor("src_ip", ev_a.src_ip)
            w = self.weights.get("same_src_ip", 0.7)
            s = round(w * decay * idf, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="same_src_ip",
                    shared_value=ev_a.src_ip,
                    raw_weight=w,
                    strength=s,
                    reason=f"Shared source IP {ev_a.src_ip}",
                )
            )

        # 3. same_host
        if ev_a.host and ev_b.host and ev_a.host == ev_b.host:
            idf = index.get_idf_factor("host", ev_a.host)
            w = self.weights.get("same_host", 0.4)
            s = round(w * decay * idf, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="same_host",
                    shared_value=ev_a.host,
                    raw_weight=w,
                    strength=s,
                    reason=f"Same host '{ev_a.host}'",
                )
            )

        # 4. same_process
        if ev_a.process and ev_b.process and ev_a.process == ev_b.process:
            idf = index.get_idf_factor("process", ev_a.process)
            w = self.weights.get("same_process", 0.6)
            s = round(w * decay * idf, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="same_process",
                    shared_value=ev_a.process,
                    raw_weight=w,
                    strength=s,
                    reason=f"Same process '{ev_a.process}'",
                )
            )

        # 5. same_file
        if ev_a.file_path and ev_b.file_path and ev_a.file_path == ev_b.file_path:
            idf = index.get_idf_factor("file", ev_a.file_path)
            w = self.weights.get("same_file", 0.6)
            s = round(w * decay * idf, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="same_file",
                    shared_value=ev_a.file_path,
                    raw_weight=w,
                    strength=s,
                    reason=f"Same file path '{ev_a.file_path}'",
                )
            )

        # 6. ip_to_user_pivot (same IP authenticating as different users)
        if (
            ev_a.src_ip
            and ev_b.src_ip
            and ev_a.src_ip == ev_b.src_ip
            and ev_a.user
            and ev_b.user
            and ev_a.user != ev_b.user
        ):
            w = self.weights.get("ip_to_user_pivot", 0.8)
            s = round(w * decay, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="ip_to_user_pivot",
                    shared_value=f"{ev_a.src_ip} -> ({ev_a.user}, {ev_b.user})",
                    raw_weight=w,
                    strength=s,
                    reason=f"IP pivot {ev_a.src_ip} seen across users '{ev_a.user}' and '{ev_b.user}'",
                )
            )

        # 7. user_to_host_pivot (same user operating across different hosts/systems)
        if (
            ev_a.user
            and ev_b.user
            and ev_a.user == ev_b.user
            and (
                (ev_a.host and ev_b.host and ev_a.host != ev_b.host)
                or (ev_a.system_name != ev_b.system_name)
            )
        ):
            w = self.weights.get("user_to_host_pivot", 0.7)
            s = round(w * decay, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="user_to_host_pivot",
                    shared_value=f"{ev_a.user} on ({ev_a.host or ev_a.system_name} -> {ev_b.host or ev_b.system_name})",
                    raw_weight=w,
                    strength=s,
                    reason=f"Cross-system pivot by user '{ev_a.user}' between {ev_a.host or ev_a.system_name} and {ev_b.host or ev_b.system_name}",
                )
            )

        # 8. temporal_proximity (close in time: <= 60s)
        if time_gap_s <= 60.0:
            w = self.weights.get("temporal_proximity", 0.2)
            s = round(w * decay, 4)
            evidence.append(
                SingleLinkEvidence(
                    link_type="temporal_proximity",
                    shared_value=f"{time_gap_s:.1f}s",
                    raw_weight=w,
                    strength=s,
                    reason=f"Temporal proximity ({time_gap_s:.1f}s gap)",
                )
            )

        if not evidence:
            return None

        # Combine via Noisy-OR: S = 1 - prod(1 - s_i)
        prod_not_s = 1.0
        for e in evidence:
            prod_not_s *= (1.0 - min(0.99, max(0.0, e.strength)))
        combined_strength = round(1.0 - prod_not_s, 4)

        if combined_strength < self.min_strength:
            return None

        # Pick primary link type (highest individual strength)
        primary = max(evidence, key=lambda x: x.strength)

        # Build comprehensive explanatory reason
        sub_reasons = [f"{e.reason} (strength: {e.strength:.2f})" for e in evidence]
        full_reason = f"{'; '.join(sub_reasons)}; time gap: {time_gap_s:.1f}s (combined strength: {combined_strength:.2f})"

        return CorrelationLink(
            event_a=ev_a.event_id,
            event_b=ev_b.event_b if hasattr(ev_b, "event_b") else ev_b.event_id,
            link_type=primary.link_type,
            shared_value=primary.shared_value,
            time_gap_s=time_gap_s,
            strength=combined_strength,
            reason=full_reason,
            evidence_list=evidence,
        )
