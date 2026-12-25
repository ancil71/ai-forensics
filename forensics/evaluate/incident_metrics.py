"""
forensics.evaluate.incident_metrics – Reconstruction evaluation against ground truth.

PRD §11 Task 3:
Reconstruction metrics per ground-truth incident, matched to the best-overlapping
reconstructed incident:
  - Completeness: fraction of true attack events captured.
  - Purity: fraction of reconstructed events that are truly part of the attack.
  - Stage-order accuracy: Kendall tau between reconstructed and true stage order.
  - Asset recall: fraction of expected affected assets identified.
  - Fragmentation: number of reconstructed incidents containing events from the true incident.

CRITICAL FORENSIC REQUIREMENT (PRD §4.4):
Evaluated strictly on synthetic data; not proof of real-world performance.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from forensics.db.repository import DatabaseRepository
from forensics.reconstruct.stages import get_stage_rank

logger = logging.getLogger(__name__)

DISCLAIMER = (
    "All metrics reported by this system are computed on synthetic data generated "
    "by this repository. They are not evidence of real-world performance and must "
    "not be compared directly with published benchmark results (PRD §4.4)."
)


def compute_kendall_tau(seq1: List[int], seq2: List[int]) -> float:
    """
    Compute Kendall rank correlation tau between two integer rank sequences.
    Returns float in [-1.0, 1.0]. If length < 2, returns 1.0.
    """
    n = len(seq1)
    if n < 2 or len(seq2) != n:
        return 1.0

    concordant = 0
    discordant = 0

    for i in range(n):
        for j in range(i + 1, n):
            sign1 = (seq1[i] > seq1[j]) - (seq1[i] < seq1[j])
            sign2 = (seq2[i] > seq2[j]) - (seq2[i] < seq2[j])
            prod = sign1 * sign2
            if prod > 0:
                concordant += 1
            elif prod < 0:
                discordant += 1

    total_pairs = n * (n - 1) / 2.0
    if total_pairs == 0:
        return 1.0
    return (concordant - discordant) / total_pairs


def evaluate_incident_reconstruction(
    case_id: str,
    run_id: str,
    db_repo: DatabaseRepository,
    ground_truth_path: Path | str = "data/synthetic/ground_truth.json",
) -> Dict[str, Any]:
    """
    Compute incident reconstruction completeness, purity, stage accuracy, asset recall,
    and fragmentation against synthetic ground truth.
    """
    gt_file = Path(ground_truth_path)
    if not gt_file.is_file():
        logger.warning("Ground truth file %s not found.", gt_file)
        return {
            "error": f"Ground truth file {gt_file} not found",
            "disclaimer": DISCLAIMER,
        }

    with gt_file.open("r", encoding="utf-8") as f:
        gt_data = json.load(f)

    gt_incidents = gt_data.get("incidents", {})
    if not gt_incidents:
        return {
            "error": "No ground truth incidents found in file",
            "disclaimer": DISCLAIMER,
        }

    # 1. Map ground truth attack events: {raw_sha256: (incident_id, stage)}
    gt_event_map: Dict[str, Dict[str, Any]] = {}
    gt_incident_events: Dict[str, Set[str]] = {inc_id: set() for inc_id in gt_incidents}

    all_events = (
        gt_data.get("events_system_a", [])
        + gt_data.get("events_system_b", [])
        + gt_data.get("events", [])
    )
    for ev in all_events:
        if ev.get("is_attack") and ev.get("incident_id"):
            h = ev.get("raw_sha256")
            iid = ev.get("incident_id")
            if h and iid in gt_incident_events:
                gt_event_map[h] = {
                    "incident_id": iid,
                    "stage": ev.get("stage", "unclassified"),
                }
                gt_incident_events[iid].add(h)

    # 2. Fetch reconstructed incidents and their events from database
    with db_repo.connection() as conn:
        # Reconstructed incidents
        rec_inc_cur = conn.execute(
            """
            SELECT incident_id, title, start_ts, end_ts, severity
            FROM incident
            WHERE run_id = ? AND case_id = ?;
            """,
            (run_id, case_id),
        )
        rec_incidents = [dict(r) for r in rec_inc_cur.fetchall()]

        # Map each reconstructed incident to its event SHA-256 hashes
        rec_events_by_inc: Dict[int, List[Dict[str, Any]]] = {}
        rec_assets_by_inc: Dict[int, Set[str]] = {}

        for rinc in rec_incidents:
            riid = rinc["incident_id"]
            ev_cur = conn.execute(
                """
                SELECT le.event_id, le.raw_sha256, le.ts_utc, ie.stage
                FROM incident_event ie
                JOIN log_event le ON ie.event_id = le.event_id
                WHERE ie.incident_id = ?
                ORDER BY le.ts_utc ASC, le.event_id ASC;
                """,
                (riid,),
            )
            rec_events_by_inc[riid] = [dict(r) for r in ev_cur.fetchall()]

            asset_cur = conn.execute(
                "SELECT asset_value FROM incident_asset WHERE incident_id = ?;",
                (riid,),
            )
            rec_assets_by_inc[riid] = {str(r["asset_value"]).lower() for r in asset_cur.fetchall()}

    # 3. Compute metrics per ground-truth incident
    per_incident_results = []
    total_true_events_sum = 0
    captured_events_sum = 0
    purity_sum = 0.0
    completeness_sum = 0.0
    asset_recall_sum = 0.0
    kendall_sum = 0.0
    eval_count = 0

    for gt_id, gt_info in gt_incidents.items():
        true_hashes = gt_incident_events.get(gt_id, set())
        n_true = len(true_hashes)
        total_true_events_sum += n_true

        if n_true == 0:
            continue

        eval_count += 1

        # Expected assets from ground truth
        expected_assets = set()
        for cat, items in gt_info.get("expected_assets", {}).items():
            for item in items:
                expected_assets.add(str(item).lower())

        # Match to the best-overlapping reconstructed incident R
        best_rec_id = None
        best_overlap = 0
        overlapping_rec_ids = set()

        for riid, revents in rec_events_by_inc.items():
            r_hashes = {e["raw_sha256"] for e in revents}
            intersection = true_hashes.intersection(r_hashes)
            if intersection:
                overlapping_rec_ids.add(riid)
            if len(intersection) > best_overlap:
                best_overlap = len(intersection)
                best_rec_id = riid

        # Fragmentation: count of reconstructed incidents containing >=1 true event
        fragmentation = len(overlapping_rec_ids)

        if best_rec_id is not None:
            best_events = rec_events_by_inc[best_rec_id]
            n_rec = len(best_events)
            completeness = best_overlap / float(n_true)
            purity = best_overlap / float(n_rec) if n_rec > 0 else 0.0

            # Asset Recall
            rec_assets = rec_assets_by_inc.get(best_rec_id, set())
            if expected_assets:
                asset_overlap = len(expected_assets.intersection(rec_assets))
                asset_recall = asset_overlap / float(len(expected_assets))
            else:
                asset_recall = 1.0

            # Stage-order accuracy (Kendall tau)
            # Find the true events present in the reconstructed incident in timestamp order
            ordered_overlap_events = [e for e in best_events if e["raw_sha256"] in true_hashes]
            if len(ordered_overlap_events) >= 2:
                rec_ranks = [get_stage_rank(e.get("stage", "unclassified")) for e in ordered_overlap_events]
                true_ranks = [get_stage_rank(gt_event_map[e["raw_sha256"]]["stage"]) for e in ordered_overlap_events]
                stage_tau = compute_kendall_tau(rec_ranks, true_ranks)
                # Map tau [-1, 1] to normalized score [0, 1]
                stage_order_accuracy = max(0.0, (stage_tau + 1.0) / 2.0)
            else:
                stage_order_accuracy = 1.0
        else:
            completeness = 0.0
            purity = 0.0
            asset_recall = 0.0
            stage_order_accuracy = 0.0

        completeness_sum += completeness
        purity_sum += purity
        asset_recall_sum += asset_recall
        kendall_sum += stage_order_accuracy
        captured_events_sum += best_overlap

        per_incident_results.append({
            "gt_incident_id": gt_id,
            "title": gt_info.get("title", ""),
            "campaign_type": gt_info.get("campaign_type", ""),
            "true_event_count": n_true,
            "matched_rec_id": best_rec_id,
            "captured_event_count": best_overlap,
            "completeness": round(completeness, 4),
            "purity": round(purity, 4),
            "asset_recall": round(asset_recall, 4),
            "stage_order_accuracy": round(stage_order_accuracy, 4),
            "fragmentation": fragmentation,
        })

    # Summary Macro & Micro Averages
    macro_completeness = completeness_sum / max(1, eval_count)
    macro_purity = purity_sum / max(1, eval_count)
    macro_asset_recall = asset_recall_sum / max(1, eval_count)
    macro_stage_order_accuracy = kendall_sum / max(1, eval_count)
    micro_completeness = captured_events_sum / max(1, total_true_events_sum)

    return {
        "case_id": case_id,
        "run_id": run_id,
        "total_gt_incidents": len(gt_incidents),
        "total_true_attack_events": total_true_events_sum,
        "macro_metrics": {
            "completeness": round(macro_completeness, 4),
            "purity": round(macro_purity, 4),
            "asset_recall": round(macro_asset_recall, 4),
            "stage_order_accuracy": round(macro_stage_order_accuracy, 4),
        },
        "micro_completeness": round(micro_completeness, 4),
        "per_incident": per_incident_results,
        "disclaimer": DISCLAIMER,
    }
