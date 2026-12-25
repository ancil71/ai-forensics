"""
tests/test_phase7_correlate.py
==============================
Unit and integration tests for Phase 7: Event Correlation Engine (PRD §7).

Covers:
 1. Link types and conditions (same_user, same_src_ip, same_host, same_process, same_file, pivots)
 2. Temporal decay formula (half-life decay)
 3. Noisy-OR combination of multiple link reasons
 4. IDF frequency damping for high-frequency common entities
 5. Fan-out cap and min_strength pruning
 6. Cross-system correlation (System A Linux -> System B Windows)
 7. SQLite persistence into correlation_link table
"""

from pathlib import Path
import pytest

from forensics.correlate.entity_index import EntityIndex, IndexedEvent
from forensics.correlate.links import CorrelationLink, LinkEvaluator
from forensics.correlate.engine import correlate_case_events
from forensics.db.repository import DatabaseRepository


def _make_event(
    event_id: int,
    ts_epoch: float,
    system_name: str = "System_A",
    host: str = "linux-core-01",
    user: str = "root",
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.1",
    process: str = "sshd",
    file_path: str = "/var/log/auth.log",
    label: str = "suspicious",
    attributed_score: float = 1.5,
) -> IndexedEvent:
    return IndexedEvent(
        event_id=event_id,
        ts_epoch=ts_epoch,
        system_name=system_name,
        host=host,
        user=user,
        src_ip=src_ip,
        dst_ip=dst_ip,
        process=process,
        file_path=file_path,
        event_type="AUTH_FAILURE",
        label=label,
        attributed_score=attributed_score,
        raw_log=f"raw log for {event_id}",
    )


class TestLinkEvaluator:
    """Verify link types, decay, and noisy-OR combination."""

    def test_same_user_link(self):
        index = EntityIndex()
        evaluator = LinkEvaluator(half_life_s=600.0)

        ev1 = _make_event(1, ts_epoch=1000.0, user="alice", src_ip="10.0.0.1", host="host1")
        ev2 = _make_event(2, ts_epoch=1000.0, user="alice", src_ip="10.0.0.2", host="host1")
        index.add_event(ev1)
        index.add_event(ev2)

        link = evaluator.evaluate_pair(ev1, ev2, index)
        assert link is not None
        assert link.link_type == "same_user"
        assert link.shared_value == "alice"
        assert link.strength >= 0.60
        assert "Shared user 'alice'" in link.reason

    def test_same_src_ip_link(self):
        index = EntityIndex()
        evaluator = LinkEvaluator()

        ev1 = _make_event(1, ts_epoch=1000.0, user="u1", src_ip="203.0.113.5", host="h1")
        ev2 = _make_event(2, ts_epoch=1000.0, user="u2", src_ip="203.0.113.5", host="h2")
        index.add_event(ev1)
        index.add_event(ev2)

        link = evaluator.evaluate_pair(ev1, ev2, index)
        assert link is not None
        # Should detect same_src_ip or ip_to_user_pivot
        assert link.strength >= 0.70
        assert "203.0.113.5" in link.shared_value

    def test_temporal_decay(self):
        index = EntityIndex()
        evaluator = LinkEvaluator(half_life_s=600.0)  # 10 minutes

        ev0 = _make_event(1, ts_epoch=1000.0, user="bob", src_ip=None, host=None, process=None, file_path=None)
        ev_half = _make_event(2, ts_epoch=1600.0, user="bob", src_ip=None, host=None, process=None, file_path=None)
        index.add_event(ev0)
        index.add_event(ev_half)

        link = evaluator.evaluate_pair(ev0, ev_half, index)
        assert link is not None
        # Base same_user is 0.60, decayed by 1 half-life (0.50) -> ~0.30
        assert pytest.approx(link.strength, abs=0.03) == 0.30

    def test_noisy_or_multi_link_combination(self):
        index = EntityIndex()
        evaluator = LinkEvaluator()

        # Shares user (0.6), src_ip (0.7), and host (0.4) at gap=0
        ev1 = _make_event(1, ts_epoch=1000.0, user="admin", src_ip="10.0.0.9", host="server1")
        ev2 = _make_event(2, ts_epoch=1000.0, user="admin", src_ip="10.0.0.9", host="server1")
        index.add_event(ev1)
        index.add_event(ev2)

        link = evaluator.evaluate_pair(ev1, ev2, index)
        assert link is not None
        # Noisy-OR: 1 - (1-0.6)*(1-0.7)*(1-0.4) = 1 - 0.4*0.3*0.6 = 1 - 0.072 = 0.928
        assert link.strength >= 0.90
        assert len(link.evidence_list) >= 3

    def test_cross_system_pivot(self):
        index = EntityIndex()
        evaluator = LinkEvaluator()

        # Same user moving from System_A (Linux) to System_B (Windows)
        ev1 = _make_event(1, ts_epoch=1000.0, system_name="System_A", host="linux-box", user="attacker", src_ip="203.0.113.10")
        ev2 = _make_event(2, ts_epoch=1100.0, system_name="System_B", host="win-server", user="attacker", src_ip="203.0.113.10")
        index.add_event(ev1)
        index.add_event(ev2)

        link = evaluator.evaluate_pair(ev1, ev2, index)
        assert link is not None
        assert any(e.link_type == "user_to_host_pivot" for e in link.evidence_list)
        assert "Cross-system pivot" in link.reason


class TestEntityIndexAndIDF:
    """Verify in-memory index queries and high-frequency damping."""

    def test_idf_damping_for_common_entity(self):
        index = EntityIndex(high_freq_cap=10)

        # Add 50 events with common user 'root'
        for i in range(50):
            ev = _make_event(i + 1, ts_epoch=1000.0 + i, user="root")
            index.add_event(ev)

        # Add 1 event with rare user 'mallory'
        rare_ev = _make_event(100, ts_epoch=2000.0, user="mallory")
        index.add_event(rare_ev)

        idf_common = index.get_idf_factor("user", "root")
        idf_rare = index.get_idf_factor("user", "mallory")

        assert idf_rare == 1.0
        assert idf_common < 0.70  # Substantially damped


class TestEndToEndCorrelation:
    """Verify full correlation pipeline and SQLite persistence."""

    def test_correlate_case_events_pipeline(self, tmp_path: Path):
        db_path = tmp_path / "forensics_corr.db"
        db_repo = DatabaseRepository(db_path)

        case_id = "case_corr_test"
        run_id = "run_test_777"

        # 1. Insert source
        src_id = db_repo.insert_log_source(
            case_id=case_id,
            source_type="syslog_linux",
            system_name="System_A",
            file_name="auth.log",
            file_sha256="hash_syslog",
        )

        # 2. Insert 3 events
        with db_repo.connection() as conn:
            conn.execute(
                """
                INSERT INTO log_event (
                    event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_utc, user, src_ip, host, event_type
                ) VALUES (1, ?, 1, 'log 1', 'sha1', '2026-10-22T10:00:00Z', 'attacker', '203.0.113.50', 'srv1', 'AUTH_FAILURE');
                """,
                (src_id,),
            )
            conn.execute(
                """
                INSERT INTO log_event (
                    event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_utc, user, src_ip, host, event_type
                ) VALUES (2, ?, 2, 'log 2', 'sha2', '2026-10-22T10:05:00Z', 'attacker', '203.0.113.50', 'srv1', 'USER_PRIV_CHANGE');
                """,
                (src_id,),
            )
            conn.execute(
                """
                INSERT INTO log_event (
                    event_id, source_id, raw_line_no, raw_log, raw_sha256, ts_utc, user, src_ip, host, event_type
                ) VALUES (3, ?, 3, 'log 3', 'sha3', '2026-10-22T10:08:00Z', 'unrelated', '10.0.0.99', 'srv2', 'FILE_ACCESS');
                """,
                (src_id,),
            )

            # 3. Insert event classifications
            conn.execute(
                """
                INSERT INTO event_classification (run_id, event_id, label, attributed_score, reason)
                VALUES (?, 1, 'suspicious', 1.8, 'Brute force lead');
                """,
                (run_id,),
            )
            conn.execute(
                """
                INSERT INTO event_classification (run_id, event_id, label, attributed_score, reason)
                VALUES (?, 2, 'potentially_malicious', 2.5, 'Privilege escalation lead');
                """,
                (run_id,),
            )
            conn.execute(
                """
                INSERT INTO event_classification (run_id, event_id, label, attributed_score, reason)
                VALUES (?, 3, 'suspicious', 1.2, 'Unrelated suspicious lead');
                """,
                (run_id,),
            )

        # Run correlation
        res = correlate_case_events(
            case_id=case_id,
            run_id=run_id,
            db_repo=db_repo,
        )

        assert res["total_flagged_events"] == 3
        assert res["total_links"] >= 1
        assert res["max_strength"] > 0.50

        # Verify SQLite rows in correlation_link
        with db_repo.connection() as conn:
            cur = conn.execute("SELECT * FROM correlation_link WHERE run_id = ?;", (run_id,))
            rows = cur.fetchall()
            assert len(rows) >= 1
            for r in rows:
                assert r["event_a"] in (1, 2, 3)
                assert r["event_b"] in (1, 2, 3)
                assert r["strength"] >= 0.15
                assert r["reason"] is not None and len(r["reason"]) > 10
                assert r["shared_value"] is not None
