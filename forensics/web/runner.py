"""
forensics.web.runner – Live pipeline runner and real-world preset loader for the Web UI.

Allows investigators to upload real logs (or load realistic multi-industry cases)
and run LogDLR + rule classification + correlation + incident reconstruction +
assessment directly from the dashboard without requiring ground_truth.json.
"""

from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from forensics.assess.pipeline import assess_case_incidents
from forensics.classify.classifier import classify_case_events
from forensics.config import resolve_path
from forensics.correlate.engine import correlate_case_events
from forensics.db.repository import DatabaseRepository
from forensics.detect.baseline_iforest import BaselineIForestModel
from forensics.detect.logdlr.infer import score_sequences_logdlr
from forensics.detect.logdlr.train import train_logdlr_model
from forensics.detect.threshold import choose_threshold
from forensics.features.embedder import HashEmbedder, format_event_text, get_embedder
from forensics.ingest.ingester import ingest_file
from forensics.reconstruct.pipeline import reconstruct_case_incidents

logger = logging.getLogger(__name__)

_JOBS_LOCK = threading.Lock()
_DB_WRITE_LOCK = threading.RLock()
_RUN_JOBS: Dict[str, Dict[str, Any]] = {}


def _update_job(job_id: str, **fields: Any) -> None:
    with _JOBS_LOCK:
        if job_id in _RUN_JOBS:
            _RUN_JOBS[job_id].update(fields)


def get_run_job(job_id: str) -> Optional[Dict[str, Any]]:
    with _JOBS_LOCK:
        job = _RUN_JOBS.get(job_id)
        return dict(job) if job else None


def clear_case_analysis(db_repo: DatabaseRepository, case_id: str) -> None:
    """Remove prior analysis results for a case while preserving ingested log_source & log_event."""
    with _DB_WRITE_LOCK:
        _clear_case_analysis_unlocked(db_repo, case_id)


def _clear_case_analysis_unlocked(db_repo: DatabaseRepository, case_id: str) -> None:
    with db_repo.connection() as conn:
        # Delete incidents & children for this case
        inc_ids = [
            r["incident_id"]
            for r in conn.execute("SELECT incident_id FROM incident WHERE case_id = ?;", (case_id,)).fetchall()
        ]
        if inc_ids:
            placeholders = ",".join("?" for _ in inc_ids)
            conn.execute(f"DELETE FROM incident_event WHERE incident_id IN ({placeholders});", inc_ids)
            conn.execute(f"DELETE FROM incident_asset WHERE incident_id IN ({placeholders});", inc_ids)
            conn.execute(f"DELETE FROM investigator_review WHERE incident_id IN ({placeholders});", inc_ids)
            conn.execute(f"DELETE FROM incident WHERE incident_id IN ({placeholders});", inc_ids)

        # Delete correlation links by run_id (uses ix_corr_link_a/b index; never scan 1M+ rows)
        ev_sub = (
            "SELECT le.event_id FROM log_event le "
            "JOIN log_source ls ON le.source_id = ls.source_id WHERE ls.case_id = ?"
        )
        run_ids = [
            r["run_id"]
            for r in conn.execute(
                f"SELECT DISTINCT run_id FROM event_classification WHERE event_id IN ({ev_sub});",
                (case_id,),
            ).fetchall()
        ]
        if run_ids:
            r_ph = ",".join("?" for _ in run_ids)
            conn.execute(f"DELETE FROM correlation_link WHERE run_id IN ({r_ph});", run_ids)
        conn.execute(f"DELETE FROM investigator_review WHERE event_id IN ({ev_sub});", (case_id,))
        conn.execute(f"DELETE FROM event_classification WHERE event_id IN ({ev_sub});", (case_id,))

        seq_sub = "SELECT sequence_id FROM log_sequence WHERE case_id = ?"
        conn.execute(f"DELETE FROM anomaly_analysis WHERE sequence_id IN ({seq_sub});", (case_id,))
        conn.execute(f"DELETE FROM sequence_event WHERE sequence_id IN ({seq_sub});", (case_id,))
        conn.execute("DELETE FROM log_sequence WHERE case_id = ?;", (case_id,))


def delete_case_completely(db_repo: DatabaseRepository, case_id: str) -> None:
    """Completely delete a case and all its raw/derived DB records."""
    with _DB_WRITE_LOCK:
        _clear_case_analysis_unlocked(db_repo, case_id)
        with db_repo.connection() as conn:
            src_ids = [
                r["source_id"]
                for r in conn.execute("SELECT source_id FROM log_source WHERE case_id = ?;", (case_id,)).fetchall()
            ]
            if src_ids:
                placeholders = ",".join("?" for _ in src_ids)
                conn.execute(f"DELETE FROM log_event WHERE source_id IN ({placeholders});", src_ids)
                conn.execute(f"DELETE FROM log_source WHERE source_id IN ({placeholders});", src_ids)


def _build_adaptive_sequences(
    case_id: str,
    db_repo: DatabaseRepository,
    preferred_window: int = 20,
    preferred_stride: int = 5,
) -> Dict[str, Any]:
    """
    Build sliding-window sequences cleanly even for smaller real-world uploads.
    Returns sequence IDs grouped by source so unsupervised LogDLR can train/score without ground_truth.
    """
    sources = db_repo.list_log_sources(case_id)
    if not sources:
        raise ValueError(f"No log sources found for case '{case_id}'. Upload at least one log file first.")

    events_by_source = {
        s["source_id"]: db_repo.get_events_for_source(s["source_id"]) for s in sources
    }
    min_len = min(len(evs) for evs in events_by_source.values())
    if min_len < 4:
        return {"window_size": 0, "sequences": [], "source_count": len(sources)}

    # Use tighter windows on smaller real-world uploads so 1 anomaly doesn't taint 20 normal lines
    if min_len < 200:
        w_size = min(6, max(4, min_len // 4))
        stride = 2
    else:
        w_size = min(preferred_window, max(4, min_len // 2))
        stride = max(1, min(preferred_stride, max(1, w_size // 4)))

    created_seqs: List[Dict[str, Any]] = []
    with db_repo.connection() as conn:
        for src in sources:
            sid = src["source_id"]
            events = events_by_source[sid]
            n = len(events)
            if n < w_size:
                continue
            n_train = max(w_size, int(n * 0.65))
            for start in range(0, n - w_size + 1, stride):
                window_ev = events[start : start + w_size]
                split = "train" if (start + w_size) <= n_train else "test"
                cur = conn.execute(
                    """
                    INSERT INTO log_sequence (
                        case_id, source_id, window_start, window_end, window_size, stride, split
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        case_id,
                        sid,
                        window_ev[0]["ts_utc"],
                        window_ev[-1]["ts_utc"],
                        w_size,
                        stride,
                        split,
                    ),
                )
                seq_id = int(cur.lastrowid)
                links = [(seq_id, int(ev["event_id"]), pos) for pos, ev in enumerate(window_ev)]
                conn.executemany(
                    "INSERT INTO sequence_event (sequence_id, event_id, position) VALUES (?, ?, ?);",
                    links,
                )
                created_seqs.append({
                    "sequence_id": seq_id,
                    "source_id": sid,
                    "split": split,
                    "texts": [
                        format_event_text(ev.get("event_type"), ev.get("clean_message"))
                        for ev in window_ev
                    ],
                })

    return {"window_size": w_size, "sequences": created_seqs, "source_count": len(sources)}


def execute_case_pipeline(
    case_id: str,
    db_repo: DatabaseRepository,
    cfg: Dict[str, Any],
    model_choice: str = "logdlr",
    embed_mode: str = "fast",
    replace_previous: bool = True,
    actor: str = "investigator",
    job_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Run the complete unsupervised pipeline on any uploaded or preset case.
    """
    run_id = f"run_{uuid.uuid4().hex[:12]}"
    outputs_dir = resolve_path(cfg, "outputs") if cfg and "paths" in cfg else Path("outputs")
    seed = int(cfg.get("seed", 42)) if cfg else 42

    try:
        with _DB_WRITE_LOCK:
            if replace_previous:
                if job_id:
                    _update_job(job_id, stage="Clearing previous run", progress=10)
                _clear_case_analysis_unlocked(db_repo, case_id)

            # 1. Build sequences adaptively
            if job_id:
                _update_job(job_id, stage="Building log sequences", progress=20)
            w_pref = int(cfg.get("window", {}).get("size", 20)) if cfg else 20
            s_pref = int(cfg.get("window", {}).get("stride", 5)) if cfg else 5
            seq_info = _build_adaptive_sequences(case_id, db_repo, w_pref, s_pref)
            sequences = seq_info["sequences"]
            w_actual = seq_info["window_size"]

            model_version = "rules_only"
            threshold = 1.0
            anomalies_flagged = 0

            if sequences and w_actual >= 4:
                # 2. Compute embeddings
                if job_id:
                    _update_job(job_id, stage="Computing embeddings", progress=35)
                if embed_mode == "sbert" and cfg:
                    embedder = get_embedder(cfg)
                else:
                    embedder = HashEmbedder(embedding_dim=384)

                all_texts = [t for seq in sequences for t in seq["texts"]]
                flat_vecs = embedder.encode(all_texts)
                X_all = flat_vecs.reshape(len(sequences), w_actual, 384).astype(np.float32)

                src_ids = sorted({s["source_id"] for s in sequences})
                src_a = src_ids[0]
                train_idx = [i for i, s in enumerate(sequences) if s["split"] == "train"]
                if len(train_idx) < 4:
                    train_idx = list(range(len(sequences)))

                X_train = X_all[train_idx]
                train_src = [sequences[i]["source_id"] for i in train_idx]

                # 3. Train & score unsupervised detector
                if model_choice == "baseline":
                    if job_id:
                        _update_job(job_id, stage="Fitting Isolation Forest baseline", progress=55)
                    iforest = BaselineIForestModel(seed=seed)
                    iforest.fit(X_train)
                    scores_train = iforest.score(X_train)
                    threshold, _ = choose_threshold(scores_train, None, method="percentile", percentile=92.0)
                    scores_all = iforest.score(X_all)
                    model_version = "baseline_iforest_live"
                else:
                    if job_id:
                        _update_job(job_id, stage="Training LogDLR Transformer Autoencoder", progress=55)
                    X_src = np.array([X_train[k] for k, sid in enumerate(train_src) if sid == src_a], dtype=np.float32)
                    X_tgt = np.array([X_train[k] for k, sid in enumerate(train_src) if sid != src_a], dtype=np.float32)
                    if len(X_src) == 0:
                        X_src = X_train
                    use_da = len(X_tgt) > 0
                    if not use_da and len(X_src) >= 4:
                        cut = max(2, int(len(X_src) * 0.8))
                        X_tgt = X_src[cut:]
                        X_src = X_src[:cut]

                    batch_sz = max(2, min(32, len(X_src)))
                    n_epochs = 10 if len(X_all) < 120 else 5
                    import torch

                    try:
                        model, _, _, _ = train_logdlr_model(
                            X_source=X_src,
                            X_target=X_tgt,
                            X_val=X_train,
                            y_val=None,
                            w=w_actual,
                            d_e=384,
                            d_z=128 if len(X_all) < 200 else 256,
                            n_layers=2,
                            n_heads=8,
                            use_discriminator=use_da,
                            epochs=n_epochs,
                            batch_size=batch_sz,
                            lr=5e-4 if len(X_all) < 120 else 1e-4,
                            seed=seed,
                            log_csv_path=None,
                        )
                        scores_train = score_sequences_logdlr(model, X_train, batch_size=64)
                        scores_all = score_sequences_logdlr(model, X_all, batch_size=64)
                    except torch.OutOfMemoryError:
                        logger.warning("CUDA OOM during live LogDLR run; falling back cleanly to CPU.")
                        torch.cuda.empty_cache()
                        model = model.to("cpu") if "model" in locals() else None
                        scores_train = score_sequences_logdlr(model, X_train, batch_size=64, device=torch.device("cpu")) if model else np.zeros(len(X_train))
                        scores_all = score_sequences_logdlr(model, X_all, batch_size=64, device=torch.device("cpu")) if model else np.zeros(len(X_all))
                    finally:
                        if torch.cuda.is_available():
                            torch.cuda.empty_cache()
                    # Robust unsupervised threshold calibrated on normal training baseline
                    med = float(np.median(scores_train))
                    mad = float(np.median(np.abs(scores_train - med)))
                    robust_z_th = med + 3.0 * 1.4826 * mad if mad > 1e-9 else med * 1.03
                    train_p99 = float(np.percentile(scores_train, 99.0))
                    threshold = max(train_p99, robust_z_th, 1e-6)
                    model_version = f"logdlr_live_w{w_actual}"

                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                with db_repo.connection() as conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO model_registry (
                            model_version, model_type, config_json, config_hash,
                            trained_at, train_data_desc, threshold, threshold_method, metrics_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            model_version,
                            "baseline" if model_choice == "baseline" else "logdlr",
                            "{}",
                            "live",
                            now_iso,
                            f"Unsupervised live run on case '{case_id}' ({len(X_all)} windows)",
                            float(threshold),
                            "percentile_unsupervised",
                            "{}",
                        ),
                    )
                    rows = []
                    for seq, sc in zip(sequences, scores_all):
                        is_anom = 1 if float(sc) >= float(threshold) else 0
                        anomalies_flagged += is_anom
                        rows.append((run_id, seq["sequence_id"], model_version, float(sc), float(threshold), is_anom))
                    conn.executemany(
                        """
                        INSERT INTO anomaly_analysis (
                            run_id, sequence_id, model_version, anomaly_score, threshold, is_anomaly
                        ) VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        rows,
                    )

            # 4. Classify events (use mean attribution + contextual off-hours on live 24/7 systems)
            if job_id:
                _update_job(job_id, stage="Applying forensic & operational rules", progress=70)
            live_cfg = dict(cfg or {})
            live_cfg["classify"] = {
                **live_cfg.get("classify", {}),
                "attribution_method": "mean",
                "contextual_off_hours": True,
            }
            cls_res = classify_case_events(case_id=case_id, run_id=run_id, db_repo=db_repo, config=live_cfg)

            # 5. Correlate flagged events
            if job_id:
                _update_job(job_id, stage="Correlating shared entities", progress=82)
            corr_res = correlate_case_events(case_id=case_id, run_id=run_id, db_repo=db_repo, config=cfg or {})

            # 6. Reconstruct incidents & attack graphs
            if job_id:
                _update_job(job_id, stage="Reconstructing timelines & graphs", progress=90)
            rec_res = reconstruct_case_incidents(
                case_id=case_id,
                run_id=run_id,
                db_repo=db_repo,
                config=cfg or {},
                outputs_dir=outputs_dir / "reconstruct",
            )

            # 7. Assess risk & confidence
            if job_id:
                _update_job(job_id, stage="Assessing risk & explainability", progress=96)
            assess_res = assess_case_incidents(
                case_id=case_id,
                run_id=run_id,
                db_repo=db_repo,
                config=cfg or {},
                outputs_dir=outputs_dir,
            )

            db_repo.insert_audit_log(
                actor=actor,
                action="RUN_LIVE_PIPELINE",
                detail=f"Case '{case_id}' analyzed (run_id={run_id}, model={model_version}, incidents={rec_res.get('incidents_created', 0)})",
            )

        result = {
            "status": "completed",
            "case_id": case_id,
            "run_id": run_id,
            "model_version": model_version,
            "sequences_scored": len(sequences),
            "anomalies_flagged": anomalies_flagged,
            "classification": cls_res["counts"],
            "links_created": corr_res.get("total_links", 0),
            "incidents_created": rec_res.get("incidents_created", 0),
            "incidents_assessed": assess_res.get("incidents_assessed", 0),
        }
        if job_id:
            _update_job(job_id, status="completed", stage="Complete", progress=100, result=result)
        return result

    except Exception as exc:
        logger.exception("Live pipeline failed for case '%s': %s", case_id, exc)
        if job_id:
            _update_job(job_id, status="failed", stage="Failed", error=str(exc))
        raise


def start_background_run(
    case_id: str,
    db_repo: DatabaseRepository,
    cfg: Dict[str, Any],
    model_choice: str = "logdlr",
    embed_mode: str = "fast",
    replace_previous: bool = True,
    actor: str = "investigator",
) -> str:
    """Launch execute_case_pipeline in a background thread and return job_id."""
    job_id = f"job_{uuid.uuid4().hex[:10]}"
    with _JOBS_LOCK:
        _RUN_JOBS[job_id] = {
            "job_id": job_id,
            "case_id": case_id,
            "status": "running",
            "stage": "Queued",
            "progress": 5,
            "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "result": None,
            "error": None,
        }

    thread = threading.Thread(
        target=execute_case_pipeline,
        kwargs={
            "case_id": case_id,
            "db_repo": db_repo,
            "cfg": cfg,
            "model_choice": model_choice,
            "embed_mode": embed_mode,
            "replace_previous": replace_previous,
            "actor": actor,
            "job_id": job_id,
        },
        daemon=True,
    )
    thread.start()
    return job_id


# ---------------------------------------------------------------------------
# Practical Multi-Industry Sample Case Generator (Real-Format Scenarios)
# ---------------------------------------------------------------------------

def load_real_world_preset(
    preset_id: str,
    db_repo: DatabaseRepository,
    cfg: Dict[str, Any],
    actor: str = "investigator",
) -> Dict[str, Any]:
    """
    Create and analyze a realistic, clean multi-source real-world case
    so users/evaluators can test practical industry scenarios immediately.
    """
    with _DB_WRITE_LOCK:
        return _load_real_world_preset_locked(preset_id, db_repo, cfg, actor)


def _load_real_world_preset_locked(
    preset_id: str,
    db_repo: DatabaseRepository,
    cfg: Dict[str, Any],
    actor: str = "investigator",
) -> Dict[str, Any]:
    raw_dir = resolve_path(cfg, "raw_data") if cfg and "paths" in cfg else Path("data/raw")
    base_dt = datetime(2026, 11, 18, 9, 0, 0, tzinfo=timezone.utc)

    if preset_id == "web_intrusion":
        case_id = "web_intrusion_prod"
        delete_case_completely(db_repo, case_id)
        case_dir = raw_dir / "_staging" / case_id
        case_dir.mkdir(parents=True, exist_ok=True)

        nginx_lines: List[str] = []
        auth_lines: List[str] = []
        for i in range(40):
            ts_n = (base_dt + timedelta(seconds=i * 25)).strftime("%d/%b/%Y:%H:%M:%S +0000")
            ts_s = (base_dt + timedelta(seconds=i * 25)).strftime("Nov 18 %H:%M:%S")
            nginx_lines.append(
                f'10.10.1.{10 + (i % 5)} - - [{ts_n}] "GET /api/v1/products?page={i % 4 + 1} HTTP/1.1" 200 {1420 + i * 7} "-" "Mozilla/5.0"'
            )
            auth_lines.append(
                f'{ts_s} web-prod-01 sshd[{4100 + i}]: Accepted publickey for deploy from 10.10.0.5 port {51000 + i} ssh2'
            )

        # Attack chain from external IP 185.220.101.45
        atk_t = base_dt + timedelta(minutes=22)
        nginx_lines.extend([
            f'185.220.101.45 - - [{(atk_t).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /.env HTTP/1.1" 404 162 "-" "curl/8.4.0"',
            f'185.220.101.45 - - [{(atk_t + timedelta(seconds=4)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /wp-login.php HTTP/1.1" 403 190 "-" "sqlmap/1.7"',
            f'185.220.101.45 - - [{(atk_t + timedelta(seconds=9)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET /api/v1/download?file=../../etc/shadow HTTP/1.1" 500 512 "-" "sqlmap/1.7"',
            f'185.220.101.45 - - [{(atk_t + timedelta(seconds=15)).strftime("%d/%b/%Y:%H:%M:%S +0000")}] "POST /api/v1/backup/export HTTP/1.1" 200 18500000 "-" "curl/8.4.0"',
        ])
        for k in range(4):
            auth_lines.append(
                f'{(atk_t + timedelta(seconds=20 + k * 2)).strftime("Nov 18 %H:%M:%S")} web-prod-01 sshd[910{k}]: Failed password for deploy from 185.220.101.45 port 4412{k} ssh2'
            )
        auth_lines.extend([
            f'{(atk_t + timedelta(seconds=32)).strftime("Nov 18 %H:%M:%S")} web-prod-01 sshd[9110]: Accepted password for deploy from 185.220.101.45 port 44130 ssh2',
            f'{(atk_t + timedelta(seconds=40)).strftime("Nov 18 %H:%M:%S")} web-prod-01 sudo[9122]: deploy : TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/bin/bash',
            f'{(atk_t + timedelta(seconds=48)).strftime("Nov 18 %H:%M:%S")} web-prod-01 bash[9125]: shred -u /var/log/auth.log',
        ])

        f_a = case_dir / "nginx_access.log"
        f_b = case_dir / "auth.log"
        f_a.write_text("\n".join(nginx_lines) + "\n", encoding="utf-8")
        f_b.write_text("\n".join(auth_lines) + "\n", encoding="utf-8")

        ingest_file(f_a, "nginx_access", "Nginx-Edge", case_id, db_repo, raw_dir)
        ingest_file(f_b, "syslog_linux", "Web-Prod-01", case_id, db_repo, raw_dir)

    elif preset_id == "devops_outage":
        case_id = "devops_outage_rca"
        delete_case_completely(db_repo, case_id)
        case_dir = raw_dir / "_staging" / case_id
        case_dir.mkdir(parents=True, exist_ok=True)

        import json as _json
        api_lines: List[str] = []
        db_lines: List[str] = []
        for i in range(40):
            ts_iso = (base_dt + timedelta(seconds=i * 20)).strftime("%Y-%m-%dT%H:%M:%SZ")
            api_lines.append(_json.dumps({
                "timestamp": ts_iso, "host": "checkout-api-01", "user": "svc-checkout",
                "src_ip": "10.20.1.15", "event_type": "NETWORK_CONNECTION",
                "message": f"POST /orders status=200 latency_ms={22 + (i % 8)}",
            }))
            db_lines.append(_json.dumps({
                "timestamp": ts_iso, "host": "postgres-primary", "user": "pg_worker",
                "src_ip": "10.20.2.40", "event_type": "FILE_ACCESS",
                "message": f"checkpoint completed buffers={120 + i}",
            }))

        out_t = base_dt + timedelta(minutes=18)
        db_lines.extend([
            _json.dumps({"timestamp": out_t.strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "postgres-primary", "user": "pg_worker", "src_ip": "10.20.2.40", "event_type": "SERVICE_ERROR", "message": "FATAL: deadlock detected on table orders_ledger status=500"}),
            _json.dumps({"timestamp": (out_t + timedelta(seconds=6)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "postgres-primary", "user": "pg_worker", "src_ip": "10.20.2.40", "event_type": "SERVICE_ERROR", "message": "connection refused pool exhausted max_connections=200"}),
            _json.dumps({"timestamp": (out_t + timedelta(seconds=12)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "postgres-primary", "user": "pg_worker", "src_ip": "10.20.2.40", "event_type": "SERVICE_ERROR", "message": "OOMKilled container postgres-primary CrashLoopBackOff"}),
        ])
        api_lines.extend([
            _json.dumps({"timestamp": (out_t + timedelta(seconds=15)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "checkout-api-01", "user": "svc-checkout", "src_ip": "10.20.1.15", "dst_ip": "10.20.2.40", "event_type": "SERVICE_ERROR", "message": "POST /orders status=503 connection refused to postgres-primary"}),
            _json.dumps({"timestamp": (out_t + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "checkout-api-01", "user": "svc-checkout", "src_ip": "10.20.1.15", "dst_ip": "10.20.2.40", "event_type": "SERVICE_ERROR", "message": "GET /payments status=500 Unhandled exception circuit breaker open"}),
            _json.dumps({"timestamp": (out_t + timedelta(seconds=25)).strftime("%Y-%m-%dT%H:%M:%SZ"), "host": "checkout-api-01", "user": "svc-checkout", "src_ip": "10.20.1.15", "dst_ip": "10.20.2.40", "event_type": "SERVICE_ERROR", "message": "POST /checkout status=504 OutOfMemoryError worker crashed"}),
        ])

        f_a = case_dir / "checkout_api.jsonl"
        f_b = case_dir / "postgres_db.jsonl"
        f_a.write_text("\n".join(api_lines) + "\n", encoding="utf-8")
        f_b.write_text("\n".join(db_lines) + "\n", encoding="utf-8")

        ingest_file(f_a, "app_jsonl", "Checkout-API", case_id, db_repo, raw_dir)
        ingest_file(f_b, "app_jsonl", "Postgres-Primary", case_id, db_repo, raw_dir)

    elif preset_id == "fintech_fraud":
        case_id = "fintech_fraud_audit"
        delete_case_completely(db_repo, case_id)
        case_dir = raw_dir / "_staging" / case_id
        case_dir.mkdir(parents=True, exist_ok=True)

        rows: List[str] = ["timestamp,host,user,src_ip,event_type,message"]
        for i in range(45):
            ts_iso = (base_dt + timedelta(seconds=i * 30)).strftime("%Y-%m-%dT%H:%M:%SZ")
            u = f"cust_{101 + (i % 6)}"
            rows.append(f"{ts_iso},pay-gateway-01,{u},10.50.1.{20 + (i % 6)},LOGIN_SUCCESS,Customer portal login from mobile app")

        f_t = base_dt + timedelta(minutes=25)
        rows.extend([
            f"{f_t.strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway-01,cust_104,198.51.100.77,AUTH_FAILURE,Failed password attempt for cust_104",
            f"{(f_t + timedelta(seconds=5)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway-01,cust_104,198.51.100.77,AUTH_FAILURE,Failed password attempt for cust_104",
            f"{(f_t + timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway-01,cust_104,198.51.100.77,AUTH_FAILURE,Failed password attempt for cust_104",
            f"{(f_t + timedelta(seconds=18)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway-01,cust_104,198.51.100.77,AUTH_SUCCESS,Login succeeded for cust_104 from external IP 198.51.100.77",
            f"{(f_t + timedelta(seconds=26)).strftime('%Y-%m-%dT%H:%M:%SZ')},pay-gateway-01,cust_104,198.51.100.77,USER_PRIV_CHANGE,mfa_disabled and api_key_created for cust_104",
            f"{(f_t + timedelta(seconds=34)).strftime('%Y-%m-%dT%H:%M:%SZ')},ledger-core-01,cust_104,198.51.100.77,DATA_TRANSFER,high_value_transfer wire_transfer bytes=25000000 to offshore beneficiary",
            f"{(f_t + timedelta(seconds=42)).strftime('%Y-%m-%dT%H:%M:%SZ')},ledger-core-01,cust_104,198.51.100.77,FILE_ACCESS,bulk_export of customer_records.db initiated",
        ])

        f_csv = case_dir / "payments_audit.csv"
        f_csv.write_text("\n".join(rows) + "\n", encoding="utf-8")
        ingest_file(f_csv, "generic_csv", "Payments-Gateway", case_id, db_repo, raw_dir)

    else:
        raise ValueError(f"Unknown preset '{preset_id}'")

    res = execute_case_pipeline(
        case_id=case_id,
        db_repo=db_repo,
        cfg=cfg,
        model_choice="logdlr",
        embed_mode="fast",
        replace_previous=True,
        actor=actor,
    )
    return res
