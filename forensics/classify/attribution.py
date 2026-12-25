"""
forensics.classify.attribution – Sequence-to-event anomaly score attribution.

PRD §6:
1. Score attribution: each event's attributed_score = max (configurable: mean)
   of the anomaly scores of all sequences that contain it, normalised by
   the threshold (score / threshold). Record the contributing analysis_id.

CRITICAL ARCHITECTURAL BOUNDARY:
Labels and attributed scores are DERIVED, not direct model outputs (PRD §4.5).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from forensics.db.repository import DatabaseRepository

logger = logging.getLogger(__name__)


@dataclass
class EventAttribution:
    event_id: int
    analysis_id: Optional[int]
    attributed_score: float
    sequence_count: int


class ScoreAttributor:
    """
    Maps sequence-level anomaly scores from `anomaly_analysis` to individual
    `log_event` rows through the M:N `sequence_event` mapping table.
    """

    def __init__(self, db_repo: DatabaseRepository, method: str = "max") -> None:
        self.db_repo = db_repo
        self.method = method.lower()
        if self.method not in ("max", "mean"):
            raise ValueError(f"Unsupported attribution method: {method}. Must be 'max' or 'mean'.")

    def attribute_case_scores(
        self,
        case_id: str,
        run_id: str,
    ) -> Dict[int, EventAttribution]:
        """
        Query all sequence scores for the specified detection run_id and compute
        attributed scores for every associated event_id.

        Returns:
            Dict mapping event_id -> EventAttribution
        """
        query = """
            SELECT 
                se.event_id,
                aa.analysis_id,
                aa.anomaly_score,
                aa.threshold,
                (aa.anomaly_score / MAX(aa.threshold, 1e-9)) AS norm_score
            FROM sequence_event se
            JOIN anomaly_analysis aa ON se.sequence_id = aa.sequence_id
            WHERE aa.run_id = ?
            ORDER BY se.event_id, norm_score DESC;
        """

        attributions: Dict[int, EventAttribution] = {}
        # Temporary storage for mean calculation if required
        scores_by_event: Dict[int, List[float]] = {}
        best_analysis_by_event: Dict[int, int] = {}

        with self.db_repo.connection() as conn:
            cur = conn.execute(query, (run_id,))
            rows = cur.fetchall()

        if not rows:
            logger.warning("No scored sequences found in anomaly_analysis for run_id=%s", run_id)
            return {}

        for row in rows:
            eid = int(row["event_id"])
            aid = int(row["analysis_id"])
            norm = float(row["norm_score"])

            if eid not in scores_by_event:
                scores_by_event[eid] = [norm]
                best_analysis_by_event[eid] = aid
            else:
                scores_by_event[eid].append(norm)

        for eid, s_list in scores_by_event.items():
            if self.method == "max":
                final_score = max(s_list)
            else:
                final_score = sum(s_list) / len(s_list)

            attributions[eid] = EventAttribution(
                event_id=eid,
                analysis_id=best_analysis_by_event[eid],
                attributed_score=final_score,
                sequence_count=len(s_list),
            )

        logger.info(
            "Attributed scores across %d events for run_id=%s (method=%s)",
            len(attributions),
            run_id,
            self.method,
        )
        return attributions
