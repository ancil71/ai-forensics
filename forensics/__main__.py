"""
forensics/__main__.py
=====================
CLI entry point: ``python -m forensics <subcommand> [options]``

All subcommands required by PRD Phase 0 are registered here as stubs.
Each stub prints a 'Not yet implemented' message and exits cleanly,
so the acceptance criterion ``python -m forensics --help`` listing all
subcommands passes immediately.

Real implementations will be wired in during their respective phases
without changing the argument signatures defined here.

Subcommands (PRD §Phase 0 / Phase 11 run-all):
  gen-data        Generate synthetic multi-source dataset (Phase 1)
  ingest          Import evidence files, preserve with SHA-256 (Phase 2)
  verify          Recompute hashes and report mismatches (Phase 2)
  prepare         Preprocess logs + build sliding-window sequences (Phase 3)
  embed           Compute SBERT/hash embeddings (Phase 3)
  train-baseline  Fit Isolation Forest baseline (Phase 4)
  train-logdlr    Train LogDLR Transformer autoencoder (Phase 5)
  detect          Score sequences with a trained model (Phase 4/5)
  classify        Derive event labels from sequence scores + rules (Phase 6)
  correlate       Build entity-correlation graph (Phase 7)
  reconstruct     Group correlated events into probable incidents (Phase 8)
  assess          Compute risk/confidence heuristics (Phase 9)
  evaluate        Compute and write evaluation metrics report (Phase 11)
  serve           Launch the Flask investigation dashboard (Phase 10)
  run-all         Execute the full pipeline end-to-end (Phase 11)
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from forensics.config import ConfigError, config_hash, load_config

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _setup_logging(level: str = "INFO") -> None:
    """Configure root logger with a standard format."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s - %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
    )


def _load_cfg(args: argparse.Namespace) -> dict:
    """Load and validate config; print hash for traceability."""
    cfg = load_config(args.config)
    h = config_hash(cfg)
    logger.info("Config loaded from %s (hash: %s)", args.config, h)
    return cfg


def _not_implemented(subcommand: str) -> None:
    """Print a clear stub message and exit 0 (not an error in Phase 0)."""
    print(
        f"[forensics] Subcommand '{subcommand}' is not yet implemented.\n"
        "This stub will be replaced in the appropriate project phase.\n"
        "See PRD_AI_Digital_Forensics.md for the phase roadmap."
    )


# ---------------------------------------------------------------------------
# Subcommand handlers (stubs – replaced phase by phase)
# ---------------------------------------------------------------------------

def cmd_gen_data(args: argparse.Namespace) -> None:  # Phase 1
    """Generate synthetic multi-source dataset with ground truth."""
    cfg = _load_cfg(args)
    seed = args.seed if args.seed is not None else cfg.get("seed", 42)
    out_dir = args.out or cfg.get("paths", {}).get("synthetic_dir", "data/synthetic")
    normal_a = args.normal_a
    normal_b = args.normal_b

    from forensics.synth import generate_synthetic_dataset
    print(f"[gen-data] Generating synthetic dataset (seed={seed}, normal_a={normal_a}, normal_b={normal_b})...")
    summary = generate_synthetic_dataset(
        output_dir=out_dir,
        seed=seed,
        normal_a=normal_a,
        normal_b=normal_b,
    )
    print(
        f"[gen-data] Complete! Total events: {summary['total_events']} "
        f"({summary['system_a_events']} A, {summary['system_b_events']} B)\n"
        f"  Attacks: {summary['attack_events']} ({summary['attack_percentage']:.2f}%)\n"
        f"  Incidents: {summary['incident_count']}\n"
        f"  System A log: {summary['files']['system_a']}\n"
        f"  System B jsonl: {summary['files']['system_b']}\n"
        f"  Ground truth: {summary['files']['ground_truth']}\n"
        f"  Sample CSV: {summary['files']['sample_csv']}"
    )


def cmd_ingest(args: argparse.Namespace) -> None:  # Phase 2
    """Import and preserve evidence files with SHA-256 integrity hashes."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.ingest import ingest_file

    db_path = resolve_path(cfg, "db")
    raw_dir = resolve_path(cfg, "raw_data")
    db_repo = DatabaseRepository(db_path)

    print(f"[ingest] Importing {args.file} as {args.source_type} for case '{args.case}'...")
    res = ingest_file(
        file_path=args.file,
        source_type=args.source_type,
        system_name=args.system_name,
        case_id=args.case,
        db_repo=db_repo,
        raw_dir=raw_dir,
    )
    print(
        f"[ingest] Successfully ingested {res['line_count']} lines!\n"
        f"  Source ID: {res['source_id']}\n"
        f"  SHA-256: {res['file_sha256']}\n"
        f"  Preserved at: {res['preserved_path']}"
    )


def cmd_verify(args: argparse.Namespace) -> None:  # Phase 2
    """Recompute SHA-256 hashes for a case and report any mismatches."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.ingest import verify_case

    db_path = resolve_path(cfg, "db")
    raw_dir = resolve_path(cfg, "raw_data")
    db_repo = DatabaseRepository(db_path)

    print(f"[verify] Verifying integrity for case '{args.case}'...")
    res = verify_case(case_id=args.case, db_repo=db_repo, raw_dir=raw_dir)
    print(f"[verify] Result: {res['status']} (mismatches: {res['mismatch_count']})")
    for src in res.get("sources", []):
        status = src.get("file_integrity")
        fname = src.get("file_name")
        print(f"  Source {src.get('source_id')} [{fname}]: {status}")
        for mm in src.get("line_mismatches", []):
            print(f"    Line {mm['line_no']}: expected {mm['expected_sha256']} got {mm['actual_sha256']}")

    if res["status"] != "PASSED":
        sys.exit(1)


def cmd_prepare(args: argparse.Namespace) -> None:  # Phase 3
    """Preprocess log messages and build sliding-window sequences."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.features import build_sequences_for_case

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)

    w_size = cfg.get("window", {}).get("size", 20)
    stride = cfg.get("window", {}).get("stride", 5)
    ratios = cfg.get("split", {}).get("ratios", {"train": 0.6, "val": 0.2, "test": 0.2})

    print(f"[prepare] Building sequences for case '{args.case}' (w={w_size}, stride={stride})...")
    res = build_sequences_for_case(
        case_id=args.case,
        db_repo=db_repo,
        window_size=w_size,
        stride=stride,
        split_ratios=ratios,
    )
    print(
        f"[prepare] Complete! Total sequences created: {res['total_sequences']}\n"
        f"  Train: {res['splits']['train']}\n"
        f"  Val:   {res['splits']['val']}\n"
        f"  Test:  {res['splits']['test']}"
    )


def cmd_embed(args: argparse.Namespace) -> None:  # Phase 3
    """Compute SBERT or hash embeddings for all clean_message fields."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.features import embed_case_sequences, get_embedder

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    embedder = get_embedder(cfg)
    out_dir = resolve_path(cfg, "outputs") / "sequences"

    print(f"[embed] Computing embeddings for case '{args.case}' with {embedder.__class__.__name__}...")
    res = embed_case_sequences(
        case_id=args.case,
        db_repo=db_repo,
        embedder=embedder,
        output_dir=out_dir,
    )
    print(
        f"[embed] Complete! Saved tensors to {out_dir / args.case}:\n"
        f"  X_train: {res['shapes']['train']}\n"
        f"  X_val:   {res['shapes']['val']}\n"
        f"  X_test:  {res['shapes']['test']}"
    )


def cmd_train_baseline(args: argparse.Namespace) -> None:  # Phase 4
    """Fit Isolation Forest baseline on normal-only training sequences."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.detect import train_baseline_pipeline

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    seq_dir = resolve_path(cfg, "outputs") / "sequences"
    models_dir = resolve_path(cfg, "models")
    outputs_dir = resolve_path(cfg, "outputs")

    print(f"[train-baseline] Training Isolation Forest on normal sequences for case '{args.case}'...")
    res = train_baseline_pipeline(
        case_id=args.case,
        cfg=cfg,
        db_repo=db_repo,
        sequences_dir=seq_dir,
        models_dir=models_dir,
        outputs_dir=outputs_dir,
    )
    m = res["metrics"]
    print(
        f"[train-baseline] Training complete! Model registered: {res['model_version']}\n"
        f"  Threshold: {res['threshold']:.4f} (method: {res['threshold_method']})\n"
        f"  Test Metrics (PRD §4.4 disclaimer: {m['disclaimer']}):\n"
        f"    Precision: {m['precision']:.4f}\n"
        f"    Recall:    {m['recall']:.4f}\n"
        f"    F1:        {m['f1']:.4f}\n"
        f"    Accuracy:  {m['accuracy']:.4f}\n"
        f"  Reports saved: {res['reports']['json']} and {res['reports']['csv']}"
    )


def cmd_train_logdlr(args: argparse.Namespace) -> None:  # Phase 5
    """Train the LogDLR Transformer autoencoder with domain-adversarial loss."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.detect.logdlr import train_logdlr_pipeline

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    seq_dir = resolve_path(cfg, "outputs") / "sequences"
    models_dir = resolve_path(cfg, "models")
    outputs_dir = resolve_path(cfg, "outputs")

    print(f"[train-logdlr] Training LogDLR Transformer autoencoder on case '{args.case}'...")
    res = train_logdlr_pipeline(
        case_id=args.case,
        cfg=cfg,
        db_repo=db_repo,
        sequences_dir=seq_dir,
        models_dir=models_dir,
        outputs_dir=outputs_dir,
    )
    m = res["metrics"]
    print(
        f"[train-logdlr] Training complete! Model registered: {res['model_version']}\n"
        f"  Weights saved: {res['weights_path']}\n"
        f"  Model card: {res['model_card']}\n"
        f"  Threshold: {res['threshold']:.4f} (method: {res['threshold_method']})\n"
        f"  Test Metrics (PRD §4.4 disclaimer: {m['disclaimer']}):\n"
        f"    Precision: {m['precision']:.4f}\n"
        f"    Recall:    {m['recall']:.4f}\n"
        f"    F1:        {m['f1']:.4f}\n"
        f"    Accuracy:  {m['accuracy']:.4f}\n"
        f"  Reports saved: {res['reports']['json']} and {res['reports']['csv']}"
    )


def cmd_detect(args: argparse.Namespace) -> None:  # Phase 4/5
    """Score sequences and write anomaly_analysis rows to the DB."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    seq_dir = resolve_path(cfg, "outputs") / "sequences"
    models_dir = resolve_path(cfg, "models")

    model_type = getattr(args, "model", "logdlr")
    print(f"[detect] Scoring sequences for case '{args.case}' with model '{model_type}'...")

    if model_type == "baseline":
        from forensics.detect import detect_case_sequences
        res = detect_case_sequences(
            case_id=args.case,
            cfg=cfg,
            db_repo=db_repo,
            sequences_dir=seq_dir,
            models_dir=models_dir,
        )
    else:
        from forensics.detect.logdlr import detect_case_logdlr
        res = detect_case_logdlr(
            case_id=args.case,
            cfg=cfg,
            db_repo=db_repo,
            sequences_dir=seq_dir,
            models_dir=models_dir,
        )

    print(
        f"[detect] Detection complete! Run ID: {res['run_id']}\n"
        f"  Model Version: {res['model_version']}\n"
        f"  Threshold: {res['threshold']:.4f}\n"
        f"  Total sequences scored: {res['total_scored']}\n"
        f"  Anomalous sequences flagged: {res['anomalies_flagged']} "
        f"({res['anomalies_flagged']/res['total_scored']*100:.2f}% of scored)"
    )


def cmd_classify(args: argparse.Namespace) -> None:  # Phase 6
    """Derive event-level labels (normal/suspicious/potentially_malicious)."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.classify import classify_case_events
    from forensics.evaluate import evaluate_event_classification

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    outputs_dir = resolve_path(cfg, "outputs")
    gt_path = resolve_path(cfg, "synthetic") / "ground_truth.json"

    print(f"[classify] Deriving event labels for case '{args.case}' and run_id '{args.run_id}'...")
    res = classify_case_events(
        case_id=args.case,
        run_id=args.run_id,
        db_repo=db_repo,
        config=cfg,
    )

    c = res["counts"]
    print(
        f"[classify] Classification complete! Total events classified: {res['total_classified']}\n"
        f"  Normal:                {c['normal']}\n"
        f"  Suspicious:            {c['suspicious']}\n"
        f"  Potentially Malicious: {c['potentially_malicious']}"
    )

    if gt_path.is_file():
        eval_metrics = evaluate_event_classification(
            case_id=args.case,
            run_id=args.run_id,
            db_repo=db_repo,
            ground_truth_path=gt_path,
            outputs_dir=outputs_dir,
        )
        if "error" not in eval_metrics:
            print(
                f"[classify] Heuristic Ground-Truth Evaluation (PRD §4.4 disclaimer: {eval_metrics['disclaimer']}):\n"
                f"  Precision: {eval_metrics['precision']:.4f}\n"
                f"  Recall:    {eval_metrics['recall']:.4f}\n"
                f"  F1:        {eval_metrics['f1']:.4f}\n"
                f"  Accuracy:  {eval_metrics['accuracy']:.4f}\n"
                f"  Reports:   {outputs_dir / 'classification_metrics.json'} and .csv"
            )


def cmd_correlate(args: argparse.Namespace) -> None:  # Phase 7
    """Build entity-correlation graph and persist correlation_link rows."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.correlate import correlate_case_events

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)

    print(f"[correlate] Correlating flagged events for case '{args.case}' and run_id '{args.run_id}'...")
    res = correlate_case_events(
        case_id=args.case,
        run_id=args.run_id,
        db_repo=db_repo,
        config=cfg,
    )

    print(
        f"[correlate] Correlation complete! Created {res['total_links']} candidate links.\n"
        f"  Flagged events indexed: {res['total_flagged_events']}\n"
        f"  Max link strength:      {res['max_strength']:.4f}\n"
        f"  Avg link strength:      {res['avg_strength']:.4f}\n"
        f"  Link types:             {res['link_types']}"
    )


def cmd_reconstruct(args: argparse.Namespace) -> None:  # Phase 8
    """Group correlated events into probable incidents with timeline and graph."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.reconstruct import reconstruct_case_incidents

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    outputs_dir = resolve_path(cfg, "outputs") / "reconstruct"

    print(
        f"[reconstruct] Grouping correlated events into probable incidents "
        f"for case '{args.case}', run_id '{args.run_id}'..."
    )
    print(
        "[reconstruct] IMPORTANT: Incidents are probable interpretations only; "
        "human investigator validation required (PRD §1.3)."
    )

    res = reconstruct_case_incidents(
        case_id=args.case,
        run_id=args.run_id,
        db_repo=db_repo,
        config=cfg,
        outputs_dir=outputs_dir,
    )

    print(
        f"[reconstruct] Reconstruction complete!\n"
        f"  Incidents created:  {res['incidents_created']}\n"
        f"  Flagged events:     {res['total_flagged']}\n"
        f"  Events linked:      {res['events_linked']}\n"
        f"  Attack graphs built:{res['graphs_built']}"
    )
    if res.get("graph_outputs"):
        print("  Graphs:")
        for g in res["graph_outputs"]:
            print(
                f"    incident {g['incident_id']}: {g['nodes']} nodes, "
                f"{g['edges']} edges -> {g['json']}"
            )
    print(f"  {res.get('disclaimer', '')}")


def cmd_assess(args: argparse.Namespace) -> None:  # Phase 9
    """Compute heuristic risk and confidence scores for each incident."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.assess.pipeline import assess_case_incidents

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    outputs_dir = resolve_path(cfg, "outputs")

    print(
        f"[assess] Assessing risk and confidence for incidents in case '{args.case}', "
        f"run_id '{args.run_id}'..."
    )
    print(
        "[assess] IMPORTANT: Risk and confidence scores are heuristics, not probabilities; "
        "human investigator validation required (PRD §1.3)."
    )

    res = assess_case_incidents(
        case_id=args.case,
        run_id=args.run_id,
        db_repo=db_repo,
        config=cfg,
        outputs_dir=outputs_dir,
    )

    print(
        f"[assess] Assessment complete!\n"
        f"  Incidents assessed: {res['incidents_assessed']}\n"
        f"  Summary saved to:   {res.get('summary_file', '')}"
    )
    if res.get("assessments"):
        for a in res["assessments"][:5]:
            print(
                f"    incident {a['incident_id']} [{a['severity'].upper()}]: "
                f"risk={a['risk_score']:.1f}, conf={a['confidence_score']:.1f} - {a.get('title', '')}"
            )
    print(f"  {res.get('disclaimer', '')}")


def cmd_evaluate(args: argparse.Namespace) -> None:  # Phase 11
    """Compute evaluation metrics and write outputs/report.md."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.evaluate.pipeline import evaluate_case_pipeline

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)
    outputs_dir = resolve_path(cfg, "outputs")

    case_id = getattr(args, "case", "demo_case")
    run_all_suites = getattr(args, "all", False)

    print(f"[evaluate] Evaluating metrics for case '{case_id}'...")
    print(
        "[evaluate] IMPORTANT: All metrics are computed on synthetic benchmark data; "
        "not proof of real-world performance (PRD §4.4)."
    )

    res = evaluate_case_pipeline(
        case_id=case_id,
        db_repo=db_repo,
        config=cfg,
        outputs_dir=outputs_dir,
        run_all_suites=run_all_suites,
    )

    print(
        f"[evaluate] Evaluation complete!\n"
        f"  Report written to:  {res['report_file']}\n"
        f"  Summary saved to:   {res['summary_file']}\n"
    )
    if "macro_metrics" in res:
        m = res["macro_metrics"]
        print(
            f"  Macro Completeness:     {m.get('completeness', 0.0) * 100:.1f}%\n"
            f"  Macro Purity:           {m.get('purity', 0.0) * 100:.1f}%\n"
            f"  Asset Recall:           {m.get('asset_recall', 0.0) * 100:.1f}%\n"
            f"  Stage-Order Accuracy:   {m.get('stage_order_accuracy', 0.0) * 100:.1f}%"
        )
    print(f"  {res.get('disclaimer', '')}")


def cmd_serve(args: argparse.Namespace) -> None:  # Phase 10
    """Launch the Flask investigation dashboard."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    from forensics.db.repository import DatabaseRepository
    from forensics.web.app import create_app

    web_cfg = cfg.get("web", {})
    host = args.host or web_cfg.get("host", "127.0.0.1")
    port = args.port or web_cfg.get("port", 5000)
    debug = bool(web_cfg.get("debug", False))

    db_path = resolve_path(cfg, "db")
    db_repo = DatabaseRepository(db_path)

    app = create_app(config=cfg, db_repo=db_repo)

    print(f"[serve] Launching AI Forensics Dashboard on http://{host}:{port}")
    print(f"[serve] Security mode: debug={debug}, binding={host}")
    print("[serve] Default accounts: admin (role: admin), investigator (role: investigator)")
    print("[serve] Press Ctrl+C to stop.")

    app.run(host=host, port=port, debug=debug)


def cmd_run_all(args: argparse.Namespace) -> None:  # Phase 11
    """Execute the full pipeline: gen-data -> ... -> assess -> evaluate."""
    cfg = _load_cfg(args)
    from forensics.config import resolve_path
    case_id = getattr(args, "case", "demo_case")
    seed = getattr(args, "seed", 42)
    dry_run = getattr(args, "dry_run", False)

    print(f"[run-all] Executing full forensic pipeline for case '{case_id}' (seed: {seed})...")
    print(
        "[run-all] IMPORTANT: Anomalies are investigation leads, not proof of an attack (PRD Section 1.3)."
    )

    if dry_run:
        print("[run-all] Dry run mode enabled. Stages:")
        print("  1. gen-data      - Generate synthetic multi-source logs")
        print("  2. ingest        - Ingest raw evidence files with SHA-256")
        print("  3. prepare       - Build sliding-window sequences")
        print("  4. embed         - Compute vector embeddings")
        print("  5. train-baseline- Fit anomaly detection baseline")
        print("  6. detect        - Score sequences and flag anomalies")
        print("  7. classify      - Derive event-level alerts")
        print("  8. correlate     - Build entity correlation graph")
        print("  9. reconstruct   - Group correlated events into incidents")
        print("  10. assess       - Compute risk and confidence scores")
        print("  11. evaluate     - Compute evaluation metrics and write report.md")
        print("[run-all] Pipeline verification complete (dry-run).")
        return

    # 1. gen-data
    out_synth = resolve_path(cfg, "synthetic")
    if not (out_synth / "ground_truth.json").is_file():
        print("[run-all] Stage 1/11: Generating synthetic dataset...")
        from forensics.synth import generate_synthetic_dataset
        generate_synthetic_dataset(output_dir=out_synth, seed=seed)
    else:
        print("[run-all] Stage 1/11: Synthetic dataset already exists. Skipping gen-data.")

    # 2. ingest
    from forensics.db.repository import DatabaseRepository
    from forensics.ingest import ingest_file
    db_path = resolve_path(cfg, "db")
    raw_dir = resolve_path(cfg, "raw_data")
    db_repo = DatabaseRepository(db_path)

    with db_repo.connection() as conn:
        row = conn.execute("SELECT COUNT(*) as c FROM log_source WHERE case_id = ?", (case_id,)).fetchone()
        source_count = row["c"] if row else 0

    if source_count == 0:
        print(f"[run-all] Stage 2/11: Ingesting evidence files for case '{case_id}'...")
        sys_a_path = out_synth / "system_a" / "system_a.log"
        if not sys_a_path.is_file():
            sys_a_path = out_synth / "system_a" / "auth.log"
        sys_b_path = out_synth / "system_b" / "system_b.jsonl"
        if not sys_b_path.is_file():
            sys_b_path = out_synth / "system_b" / "security.jsonl"

        if sys_a_path.is_file():
            ingest_file(
                file_path=sys_a_path,
                source_type="syslog_linux",
                system_name="System-A",
                case_id=case_id,
                db_repo=db_repo,
                raw_dir=raw_dir,
            )
        if sys_b_path.is_file():
            ingest_file(
                file_path=sys_b_path,
                source_type="app_jsonl",
                system_name="System-B",
                case_id=case_id,
                db_repo=db_repo,
                raw_dir=raw_dir,
            )
    else:
        print(f"[run-all] Stage 2/11: Evidence already ingested ({source_count} sources). Skipping.")

    # 3. prepare
    with db_repo.connection() as conn:
        row = conn.execute("SELECT COUNT(*) as c FROM log_sequence WHERE case_id = ?", (case_id,)).fetchone()
        seq_count = row["c"] if row else 0

    if seq_count == 0:
        print(f"[run-all] Stage 3/11: Building sliding-window sequences for case '{case_id}'...")
        from forensics.features import build_sequences_for_case
        w_size = cfg.get("window", {}).get("size", 20)
        stride = cfg.get("window", {}).get("stride", 5)
        ratios = cfg.get("split", {}).get("ratios", {"train": 0.6, "val": 0.2, "test": 0.2})
        build_sequences_for_case(
            case_id=case_id,
            db_repo=db_repo,
            window_size=w_size,
            stride=stride,
            split_ratios=ratios,
        )
    else:
        print(f"[run-all] Stage 3/11: Found {seq_count} existing sequences. Skipping prepare.")

    # 4. embed
    seq_dir = resolve_path(cfg, "outputs") / "sequences"
    train_npy = seq_dir / case_id / "X_train.npy"
    if not train_npy.is_file():
        print(f"[run-all] Stage 4/11: Computing sequence embeddings for case '{case_id}'...")
        from forensics.features import embed_case_sequences, get_embedder
        embedder = get_embedder(cfg)
        embed_case_sequences(
            case_id=case_id,
            db_repo=db_repo,
            embedder=embedder,
            output_dir=seq_dir,
        )
    else:
        print(f"[run-all] Stage 4/11: Embeddings exist at {train_npy}. Skipping embed.")

    # 5. train-baseline
    models_dir = resolve_path(cfg, "models")
    outputs_dir = resolve_path(cfg, "outputs")
    print(f"[run-all] Stage 5/11: Training Isolation Forest baseline for case '{case_id}'...")
    from forensics.detect import train_baseline_pipeline
    res_base = train_baseline_pipeline(
        case_id=case_id,
        cfg=cfg,
        db_repo=db_repo,
        sequences_dir=seq_dir,
        models_dir=models_dir,
        outputs_dir=outputs_dir,
    )
    model_version = res_base["model_version"]

    # 6. detect
    print(f"[run-all] Stage 6/11: Running baseline sequence anomaly detection...")
    from forensics.detect import detect_case_sequences
    det_res = detect_case_sequences(
        case_id=case_id,
        cfg=cfg,
        db_repo=db_repo,
        model_version=model_version,
        sequences_dir=seq_dir,
        models_dir=models_dir,
    )
    run_id = det_res["run_id"]

    # 7. classify
    print(f"[run-all] Stage 7/11: Classifying event-level alerts (run_id: {run_id})...")
    from forensics.classify import classify_case_events
    classify_case_events(
        case_id=case_id,
        run_id=run_id,
        db_repo=db_repo,
        config=cfg,
    )

    # 8. correlate
    print("[run-all] Stage 8/11: Building event correlation graph...")
    from forensics.correlate import correlate_case_events
    correlate_case_events(
        case_id=case_id,
        run_id=run_id,
        db_repo=db_repo,
        config=cfg,
    )

    # 9. reconstruct
    print("[run-all] Stage 9/11: Reconstructing probable incidents & attack graphs...")
    from forensics.reconstruct import reconstruct_case_incidents
    reconstruct_out = outputs_dir / "reconstruct"
    reconstruct_case_incidents(
        case_id=case_id,
        run_id=run_id,
        db_repo=db_repo,
        config=cfg,
        outputs_dir=reconstruct_out,
    )

    # 10. assess
    print("[run-all] Stage 10/11: Computing heuristic risk and confidence scores...")
    from forensics.assess.pipeline import assess_case_incidents
    assess_case_incidents(
        case_id=case_id,
        run_id=run_id,
        db_repo=db_repo,
        config=cfg,
        outputs_dir=outputs_dir,
    )

    # 11. evaluate
    print("[run-all] Stage 11/11: Evaluating metrics and writing report.md...")
    from forensics.evaluate.pipeline import evaluate_case_pipeline
    eval_res = evaluate_case_pipeline(
        case_id=case_id,
        db_repo=db_repo,
        config=cfg,
        run_id=run_id,
        outputs_dir=outputs_dir,
        run_all_suites=True,
    )

    print(
        f"\n[run-all] Pipeline execution finished successfully!\n"
        f"  Case ID:            {case_id}\n"
        f"  Run ID:             {run_id}\n"
        f"  Evaluation Report:  {eval_res['report_file']}\n"
    )
    print(f"  {eval_res.get('disclaimer', '')}")


# ---------------------------------------------------------------------------
# Argument parser construction
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    """Build and return the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m forensics",
        description=(
            "AI-Based Digital Forensics & Cyber Incident Reconstruction\n"
            "CSE 415 Phase I/II · Project Group 13 · CEC\n\n"
            "IMPORTANT: Anomalies are investigation leads, not proof of an "
            "attack. Reconstructions are probable interpretations requiring "
            "human validation (PRD §1.3)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version="%(prog)s 0.1.0",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: INFO)",
    )

    subs = parser.add_subparsers(
        title="subcommands",
        dest="subcommand",
        metavar="<subcommand>",
    )
    subs.required = True  # print help if no subcommand given

    # Shared arguments reused across multiple subcommands
    def _add_config(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--config",
            default="configs/default.yaml",
            metavar="PATH",
            help="Path to YAML config file (default: configs/default.yaml)",
        )

    def _add_case(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--case",
            required=True,
            metavar="CASE_ID",
            help="Case identifier (used for DB partitioning and raw-file storage)",
        )

    def _add_model(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--model",
            choices=["baseline", "logdlr"],
            default="logdlr",
            help="Which trained model to use (default: logdlr)",
        )

    # ------------------------------------------------------------------ gen-data
    p_gen = subs.add_parser(
        "gen-data",
        help="Generate synthetic multi-source dataset (Phase 1)",
        description=(
            "Generate System A (Linux-style) and System B (Windows-style) synthetic logs "
            "with injected attack campaigns and a separate ground_truth.json. "
            "Ground truth is never read by detectors or correlators (PRD §4.4)."
        ),
    )
    _add_config(p_gen)
    p_gen.add_argument("--out", default="data/synthetic", metavar="DIR",
                        help="Output directory for synthetic data")
    p_gen.add_argument("--seed", type=int, default=42,
                        help="RNG seed (overrides config seed)")
    p_gen.add_argument("--normal-a", type=int, default=60000,
                        help="Normal event count for System A (default: 60000)")
    p_gen.add_argument("--normal-b", type=int, default=6000,
                        help="Normal event count for System B (default: 6000)")
    p_gen.set_defaults(func=cmd_gen_data)

    # ------------------------------------------------------------------ ingest
    p_ingest = subs.add_parser(
        "ingest",
        help="Import evidence files and preserve with SHA-256 (Phase 2)",
        description=(
            "Copy raw files to data/raw/<case_id>/, compute file and per-line SHA-256, "
            "insert log_source and log_event rows. Raw files are immutable after ingest "
            "(PRD §4.3)."
        ),
    )
    _add_config(p_ingest)
    _add_case(p_ingest)
    p_ingest.add_argument("--file", required=True, metavar="FILE",
                           help="Path to the evidence file to import")
    p_ingest.add_argument("--source-type", required=True,
                           choices=["syslog_linux", "app_jsonl", "generic_csv", "auth_log"],
                           help="Parser to use for this source")
    p_ingest.add_argument("--system-name", required=True, metavar="NAME",
                           help="Descriptive name of the originating system")
    p_ingest.set_defaults(func=cmd_ingest)

    # ------------------------------------------------------------------ verify
    p_verify = subs.add_parser(
        "verify",
        help="Recompute SHA-256 hashes and report mismatches (Phase 2)",
        description=(
            "Re-read every raw file under data/raw/<case_id>/, recompute SHA-256 per "
            "line and per file, and report any hash mismatches against the DB records. "
            "A mismatch means evidence has been tampered with or corrupted."
        ),
    )
    _add_config(p_verify)
    _add_case(p_verify)
    p_verify.set_defaults(func=cmd_verify)

    # ------------------------------------------------------------------ prepare
    p_prep = subs.add_parser(
        "prepare",
        help="Preprocess messages and build sliding-window sequences (Phase 3)",
        description=(
            "Apply LogDLR preprocessing (lowercase, strip non-alpha, collapse whitespace) "
            "to produce clean_message; then build sliding windows of size w=20 and stride s, "
            "assigned to train/val/test by chronological split."
        ),
    )
    _add_config(p_prep)
    _add_case(p_prep)
    p_prep.set_defaults(func=cmd_prepare)

    # ------------------------------------------------------------------ embed
    p_embed = subs.add_parser(
        "embed",
        help="Compute SBERT or hash embeddings for clean_message fields (Phase 3)",
        description=(
            "Embed 'event_type + clean_message' using the configured embedder "
            "(sbert: all-MiniLM-L6-v2; hash: offline deterministic fallback). "
            "Results cached on disk by text hash."
        ),
    )
    _add_config(p_embed)
    _add_case(p_embed)
    p_embed.set_defaults(func=cmd_embed)

    # ------------------------------------------------------------------ train-baseline
    p_tb = subs.add_parser(
        "train-baseline",
        help="Fit Isolation Forest baseline on normal training sequences (Phase 4)",
        description=(
            "Train an Isolation Forest on mean/max-pooled sequence embeddings "
            "using only normal windows from the training split. "
            "Saves model with joblib and registers in model_registry."
        ),
    )
    _add_config(p_tb)
    _add_case(p_tb)
    p_tb.set_defaults(func=cmd_train_baseline)

    # ------------------------------------------------------------------ train-logdlr
    p_tl = subs.add_parser(
        "train-logdlr",
        help="Train LogDLR Transformer autoencoder (Phase 5)",
        description=(
            "Train the LogDLR model: Transformer encoder + decoder with "
            "domain-adversarial GRL. Source = System A normal train windows; "
            "Target = System B normal train windows. CUDA used if available."
        ),
    )
    _add_config(p_tl)
    _add_case(p_tl)
    p_tl.add_argument("--model-config", default="configs/model_cpu_small.yaml",
                       metavar="PATH",
                       help="Model architecture config (default: model_cpu_small.yaml)")
    p_tl.add_argument("--resume", default=None, metavar="CHECKPOINT",
                       help="Resume training from a checkpoint file")
    p_tl.set_defaults(func=cmd_train_logdlr)

    # ------------------------------------------------------------------ detect
    p_det = subs.add_parser(
        "detect",
        help="Score sequences and write anomaly_analysis rows (Phase 4/5)",
        description=(
            "Run inference using a trained model (baseline or logdlr) on val/test "
            "sequences and persist anomaly scores to anomaly_analysis. "
            "Threshold is read from model_registry."
        ),
    )
    _add_config(p_det)
    _add_case(p_det)
    _add_model(p_det)
    p_det.add_argument("--split", choices=["val", "test", "all"], default="test",
                        help="Which split to score (default: test)")
    p_det.set_defaults(func=cmd_detect)

    # ------------------------------------------------------------------ classify
    p_cls = subs.add_parser(
        "classify",
        help="Derive event labels (normal/suspicious/potentially_malicious) (Phase 6)",
        description=(
            "Attribute sequence anomaly scores to individual events; apply rule layer; "
            "assign label with mandatory plain-language reason. "
            "Labels are DERIVED from sequence scores – never direct model output (PRD §4.5)."
        ),
    )
    _add_config(p_cls)
    _add_case(p_cls)
    p_cls.add_argument("--run-id", required=True, metavar="RUN_ID",
                        help="Run identifier linking to anomaly_analysis rows")
    p_cls.set_defaults(func=cmd_classify)

    # ------------------------------------------------------------------ correlate
    p_corr = subs.add_parser(
        "correlate",
        help="Build entity-correlation graph and persist links (Phase 7)",
        description=(
            "Index suspicious/potentially_malicious events by shared entities "
            "(user, IP, host, process, file). Compute link strength with time decay; "
            "prune low-strength and high-fan-out links; persist to correlation_link."
        ),
    )
    _add_config(p_corr)
    _add_case(p_corr)
    p_corr.add_argument("--run-id", required=True, metavar="RUN_ID",
                         help="Run identifier for this correlation pass")
    p_corr.set_defaults(func=cmd_correlate)

    # ------------------------------------------------------------------ reconstruct
    p_rec = subs.add_parser(
        "reconstruct",
        help="Group correlated events into probable incidents (Phase 8)",
        description=(
            "Form incident candidates from correlation graph components; assign "
            "attack stages; build timeline and NetworkX attack-path graph; "
            "detect evidence gaps. All outputs marked 'probable'."
        ),
    )
    _add_config(p_rec)
    _add_case(p_rec)
    p_rec.add_argument("--run-id", required=True, metavar="RUN_ID",
                        help="Run identifier for this reconstruction pass")
    p_rec.set_defaults(func=cmd_reconstruct)

    # ------------------------------------------------------------------ assess
    p_ass = subs.add_parser(
        "assess",
        help="Compute heuristic risk and confidence scores (Phase 9)",
        description=(
            "Calculate risk (0-100) from anomaly scores, stage coverage, asset "
            "criticality, and malicious ratio. Calculate confidence from link "
            "strength, source diversity, temporal consistency, and evidence gaps. "
            "These are HEURISTICS, not probabilities (PRD §4.5)."
        ),
    )
    _add_config(p_ass)
    _add_case(p_ass)
    p_ass.add_argument("--run-id", required=True, metavar="RUN_ID",
                        help="Run identifier for this assessment pass")
    p_ass.set_defaults(func=cmd_assess)

    # ------------------------------------------------------------------ evaluate
    p_eval = subs.add_parser(
        "evaluate",
        help="Compute evaluation metrics and write outputs/report.md (Phase 11)",
        description=(
            "Sequence-level precision/recall/F1 (per domain/variant), event-level "
            "metrics, incident reconstruction metrics. "
            "Report disclaimer: 'Results are from synthetic data; not evidence of "
            "real-world performance.' (PRD §4.4)."
        ),
    )
    _add_config(p_eval)
    _add_case(p_eval)
    p_eval.add_argument("--all", action="store_true",
                         help="Run all evaluation suites (detection, classification, reconstruction)")
    p_eval.set_defaults(func=cmd_evaluate)

    # ------------------------------------------------------------------ serve
    p_srv = subs.add_parser(
        "serve",
        help="Launch the Flask investigation dashboard (Phase 10)",
        description=(
            "Start the Flask web server. Binds to 127.0.0.1 by default. "
            "debug=False unless explicitly set in config. "
            "Every UI page labels findings as 'Probable, requires investigator validation'."
        ),
    )
    _add_config(p_srv)
    p_srv.add_argument("--host", default=None, metavar="HOST",
                        help="Override web.host from config")
    p_srv.add_argument("--port", type=int, default=None, metavar="PORT",
                        help="Override web.port from config")
    p_srv.set_defaults(func=cmd_serve)

    # ------------------------------------------------------------------ run-all
    p_all = subs.add_parser(
        "run-all",
        help="Execute the full pipeline end-to-end (Phase 11)",
        description=(
            "Runs: gen-data -> ingest -> prepare -> embed -> train-baseline -> "
            "detect -> classify -> correlate -> reconstruct -> "
            "assess -> evaluate. Each stage is idempotent (PRD Phase 12)."
        ),
    )
    _add_config(p_all)
    p_all.add_argument("--case", default="demo_case", metavar="CASE_ID",
                        help="Case identifier for the run (default: demo_case)")
    p_all.add_argument("--seed", type=int, default=42,
                        help="RNG seed (default: 42)")
    p_all.add_argument("--dry-run", action="store_true",
                        help="Print pipeline stages without executing them")
    p_all.set_defaults(func=cmd_run_all)

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> None:
    """Parse arguments, configure logging, and dispatch to the subcommand."""
    parser = build_parser()
    args = parser.parse_args(argv)

    _setup_logging(args.log_level)

    try:
        args.func(args)
    except FileNotFoundError as exc:
        logger.error("File not found: %s", exc)
        sys.exit(1)
    except ConfigError as exc:
        logger.error("Configuration error: %s", exc)
        sys.exit(2)
    except KeyboardInterrupt:
        logger.warning("Interrupted by user.")
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected error in subcommand '%s': %s", args.subcommand, exc)
        sys.exit(1)


if __name__ == "__main__":
    main()
