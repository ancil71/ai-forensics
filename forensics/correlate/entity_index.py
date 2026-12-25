"""
forensics.correlate.entity_index – In-memory indexing and frequency damping for correlation.

PRD §7:
1. Build in-memory indexes over events flagged suspicious or potentially_malicious
   by user, src_ip, dst_ip, host, process, file_path.
2. High-frequency shared values (e.g., 127.0.0.1, root, standard hosts) are
   damped via IDF-style weighting to avoid hairball clustering.
3. Candidate partner search is chronologically constrained within [ts, ts + max_gap_s]
   using binary search for O(log N) lookup.

CRITICAL FORENSIC REQUIREMENT (PRD §4.5):
Correlator produces candidate links with evidence, never asserted causality.
"""

from __future__ import annotations

import bisect
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclass
class IndexedEvent:
    event_id: int
    ts_epoch: float
    system_name: str
    host: Optional[str]
    user: Optional[str]
    src_ip: Optional[str]
    dst_ip: Optional[str]
    process: Optional[str]
    file_path: Optional[str]
    event_type: Optional[str]
    label: str
    attributed_score: float
    raw_log: str


class EntityIndex:
    """
    In-memory multi-attribute index over flagged forensic events with
    chronological bisect search and IDF frequency damping.
    """

    def __init__(self, high_freq_cap: int = 100) -> None:
        self.high_freq_cap = max(10, high_freq_cap)
        self.events: Dict[int, IndexedEvent] = {}

        # Attribute -> value -> sorted list of (ts_epoch, event_id)
        self.by_user: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.by_src_ip: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.by_dst_ip: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.by_host: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.by_process: Dict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.by_file: Dict[str, List[Tuple[float, int]]] = defaultdict(list)

        # Value occurrence counts for IDF weighting
        self.value_counts: Dict[str, int] = defaultdict(int)

    def add_event(self, event: IndexedEvent) -> None:
        """Add an event into all relevant attribute indexes."""
        eid = event.event_id
        ts = event.ts_epoch
        self.events[eid] = event

        entry = (ts, eid)

        if event.user:
            u = event.user.strip()
            if u:
                self.by_user[u].append(entry)
                self.value_counts[f"user:{u}"] += 1

        if event.src_ip:
            ip = event.src_ip.strip()
            if ip:
                self.by_src_ip[ip].append(entry)
                self.value_counts[f"src_ip:{ip}"] += 1

        if event.dst_ip:
            ip = event.dst_ip.strip()
            if ip:
                self.by_dst_ip[ip].append(entry)
                self.value_counts[f"dst_ip:{ip}"] += 1

        if event.host:
            h = event.host.strip()
            if h:
                self.by_host[h].append(entry)
                self.value_counts[f"host:{h}"] += 1

        if event.process:
            p = event.process.strip()
            if p:
                self.by_process[p].append(entry)
                self.value_counts[f"process:{p}"] += 1

        if event.file_path:
            f = event.file_path.strip()
            if f:
                self.by_file[f].append(entry)
                self.value_counts[f"file:{f}"] += 1

    def _get_window_ids(
        self,
        entry_list: List[Tuple[float, int]],
        start_ts: float,
        end_ts: float,
        max_take: int = 50,
    ) -> List[int]:
        """Binary search for events occurring in [start_ts, end_ts]."""
        if not entry_list:
            return []

        # Find first index where ts >= start_ts
        low = bisect.bisect_left(entry_list, (start_ts, -1))
        # Find last index where ts <= end_ts
        high = bisect.bisect_right(entry_list, (end_ts, float("inf")))

        window = entry_list[low:high]
        if len(window) > max_take:
            window = window[:max_take]

        return [eid for _, eid in window]

    def get_candidate_partner_ids(
        self,
        event: IndexedEvent,
        max_gap_s: float = 3600.0,
        max_per_key: int = 50,
    ) -> Set[int]:
        """
        Retrieve candidate partner event IDs occurring strictly within
        [event.ts_epoch, event.ts_epoch + max_gap_s].
        High-frequency entities are capped to prevent combinatorial hairballs.
        """
        partners: Set[int] = set()
        eid = event.event_id
        start_ts = event.ts_epoch
        end_ts = start_ts + max_gap_s

        # Strong entity keys: src_ip, user, file_path, process
        if event.src_ip and event.src_ip in self.by_src_ip:
            partners.update(
                self._get_window_ids(self.by_src_ip[event.src_ip], start_ts, end_ts, max_per_key)
            )

        if event.user and event.user in self.by_user:
            # If user count is very high (e.g. root > high_freq_cap), limit candidate pool
            u_cap = max_per_key if self.value_counts.get(f"user:{event.user}", 0) <= self.high_freq_cap else 15
            partners.update(
                self._get_window_ids(self.by_user[event.user], start_ts, end_ts, u_cap)
            )

        if event.file_path and event.file_path in self.by_file:
            partners.update(
                self._get_window_ids(self.by_file[event.file_path], start_ts, end_ts, max_per_key)
            )

        if event.process and event.process in self.by_process:
            p_cap = max_per_key if self.value_counts.get(f"process:{event.process}", 0) <= self.high_freq_cap else 15
            partners.update(
                self._get_window_ids(self.by_process[event.process], start_ts, end_ts, p_cap)
            )

        if event.dst_ip and event.dst_ip in self.by_dst_ip:
            partners.update(
                self._get_window_ids(self.by_dst_ip[event.dst_ip], start_ts, end_ts, 20)
            )

        # Host key: only check for immediate temporal proximity (e.g. within 60s)
        # to avoid linking tens of thousands of unrelated events on the same machine
        if event.host and event.host in self.by_host:
            tight_end = start_ts + min(60.0, max_gap_s)
            partners.update(
                self._get_window_ids(self.by_host[event.host], start_ts, tight_end, 10)
            )

        partners.discard(eid)
        return partners

    def get_idf_factor(self, key_type: str, value: str) -> float:
        """
        Calculate an IDF damping multiplier in (0.15, 1.0].
        If an entity appears > high_freq_cap times, its weight is smoothly reduced.
        """
        cnt = self.value_counts.get(f"{key_type}:{value}", 1)
        if cnt <= self.high_freq_cap:
            return 1.0
        # Smooth logarithmic damping
        factor = math.log(self.high_freq_cap + 1) / math.log(cnt + 1)
        return max(0.15, min(1.0, factor))
