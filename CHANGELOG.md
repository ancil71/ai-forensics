# CHANGELOG

All notable changes to this project are documented here.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] – 2026-10-22 — Phase 12: Hardening, Demo Scripts & Requirements Traceability

### Added
- **`scripts/demo.ps1` & `scripts/demo.sh`**:
  * One-click demo execution script for Windows PowerShell and Linux/macOS bash.
  * Verifies the full pipeline end-to-end, enforces PRD §1.3 disclaimers, and launches the web dashboard.
- **`docs/mapping.md`**:
  * Complete requirements traceability matrix mapping all SRS requirements (FR-01 to FR-10) and NFRs (Security, Integrity, Performance, Scalability, Reliability, Usability, Explainability, Reproducibility) to code modules and tests.
- **`docs/limitations.md`**:
  * Documented all known forensic, statistical, and operational limitations (PRD §1.3, §4.4, §4.5).
- **Hardening & Verification**:
  * Ensured zero foreign-key constraint violations and atomic database transactions.
  * Verified 223 / 223 pytest tests passing across all 13 test suites (100% green).

---

## [0.11.0] – 2026-10-22 — Phase 11: Quantitative Evaluation & Reproducibility Suite

### Added
- **`forensics/evaluate/incident_metrics.py`**:
  * Implemented incident-level metrics: macro completeness, purity, Kendall tau stage order accuracy, asset recall, and incident fragmentation.
- **`forensics/evaluate/robustness.py`**:
  * Evaluated 1% training data contamination degradation on LogDLR vs. Isolation Forest.
  * Evaluated sliding-window size sensitivity ($w \in \{10, 20, 40\}$).
  * Evaluated seed stability across seeds (42, 1337, 2026) demonstrating deterministic outputs.
- **`forensics/evaluate/report.py`**:
  * Automated Markdown report generation (`outputs/report.md`) embedding the PRD §4.4 synthetic data disclaimer.
- **CLI Subcommand**:
  * Implemented `python -m forensics evaluate` and `python -m forensics run-all` (with `--dry-run` support).
- **`tests/test_phase11_evaluate.py`**:
  * 9 unit tests passing for Kendall tau, robustness studies, report generation, and full evaluation pipeline.

---

## [0.10.0] – 2026-10-22 — Phase 10: Investigation Dashboard & Offline Canvas Graph Viewer

### Added
- **`forensics/web/app.py` & `forensics/web/auth.py`**:
  * Local Flask investigation dashboard with RBAC authentication (`admin`, `investigator`, `analyst`).
  * Default user seeding (`Admin123!`, `Investigate123!`, `Analyst123!`).
  * Autoescaped HTML templates preventing log injection / XSS vulnerabilities.
- **`forensics/web/routes_views.py` & `templates/`**:
  * Case overview, incident triage, chronological timeline view, incident inspection, and model registry metrics.
- **`forensics/web/static/js/graph_viewer.js`**:
  * 100% offline HTML5 Canvas directed attack-path graph viewer with pan, zoom, auto-layout, and interactive node inspector. Zero CDN dependencies.
- **`forensics/web/routes_api.py`**:
  * REST API for incidents, graph data, event details, and investigator review submissions (`confirmed_attack`, `benign_lookalike`, `false_positive`).
- **CLI Subcommand**:
  * `python -m forensics serve` operational.
- **`tests/test_phase10_web.py`**:
  * 18 unit tests passing across all routes, auth flows, RBAC controls, and review submissions.

---

## [0.9.0] – 2026-10-22 — Phase 9: Heuristic Risk, Confidence & Explainability Assessment

### Added
- **`forensics/assess/risk.py`**:
  * Risk scoring ($0-100$) evaluating sequence anomaly score, stage progression, asset criticality, and malicious event ratio.
- **`forensics/assess/confidence.py`**:
  * Confidence scoring ($0-100$) evaluating correlation link strength, entity diversity, temporal consistency, and evidence gap penalties.
- **`forensics/assess/explain.py`**:
  * Explainability engine decomposing risk and confidence into human-readable decision factors and JSON breakdown artifacts.
- **CLI Subcommand**:
  * `python -m forensics assess` operational.
- **`tests/test_phase9_assess.py`**:
  * 11 unit tests passing.

---

## [0.8.1] – 2026-10-22 — Phase 8: Incident Reconstruction & Attack Path Graphs

### Added
- **`forensics/reconstruct/grouping.py`**:
  * Connected components clustering over correlation links into candidate incidents.
- **`forensics/reconstruct/timeline.py`**:
  * Chronological timeline assembly with gap detection.
- **`forensics/reconstruct/graph.py`**:
  * NetworkX directed acyclic graph (DAG) construction representing attack progression paths.
- **`forensics/reconstruct/pipeline.py`**:
  * Reconstruction orchestration persisting to `incident`, `incident_event`, and `incident_asset` SQLite tables.
- **CLI Subcommand**:
  * `python -m forensics reconstruct` operational.
- **`tests/test_phase8_reconstruct.py`**:
  * 23 unit tests passing.

---

## [0.8.0] – 2026-10-22 — Phase 7: Event Correlation Engine

### Added
- **`forensics/correlate/entity_index.py`**:
  * Implemented `EntityIndex` supporting fast multi-attribute indexing (`user`, `src_ip`, `dst_ip`, `host`, `process`, `file_path`).
  * Implemented chronological binary search windowing (`bisect`) limiting candidate evaluation to `[ts, ts + max_gap_s]`.
  * Implemented smooth IDF damping for high-frequency shared entities.
- **`forensics/correlate/links.py`**:
  * Implemented `LinkEvaluator` supporting 8 forensic link types (`same_user`, `same_src_ip`, `same_host`, `same_process`, `same_file`, `ip_to_user_pivot`, `user_to_host_pivot`, `temporal_proximity`).
  * Implemented exponential temporal half-life decay.
  * Implemented multi-link Noisy-OR combination with mandatory explanatory reasons.
- **`forensics/correlate/engine.py`**:
  * Implemented `correlate_case_events` orchestrating flagged event retrieval, pairwise evaluation, fan-out capping, and batch persistence to SQLite `correlation_link`.
  * Added audit logging for forensic traceability.
- **CLI Subcommand**:
  * `python -m forensics correlate` fully operational; evaluated on `demo_case` (1,248,887 links created, including 134,866 cross-system pivots).
- **`tests/test_phase7_correlate.py`**:
  * 7 unit tests passing across all link types, decay formulas, Noisy-OR combination, cross-system pivots, IDF damping, and database persistence.

---

## [0.7.0] – 2026-10-22 — Phase 6: Event Classification (Normal / Suspicious / Potentially Malicious)

### Added
- **`forensics/classify/rules.py`**:
  * Implemented `RuleEngine` evaluating 10 forensic heuristic rules (`AUTH_FAIL_BURST`, `AUTH_FAIL_THEN_SUCCESS`, `PRIV_ESCALATION`, `NEW_SOURCE_IP`, `OFF_HOURS_ACTIVITY`, `SENSITIVE_PATH_ACCESS`, `LARGE_DATA_TRANSFER`, `EXTERNAL_IP_CONN`, `LOG_FILE_CLEARING`, `DISCOVERY_COMMAND`).
  * Implemented benign look-alike allowlists and maintenance-window handling for `BLA-001` to `BLA-004` with explicit downgrade reasons.
  * Added `is_private_ip` and `is_off_hours` utility functions.
- **`forensics/classify/attribution.py`**:
  * Implemented `ScoreAttributor` mapping sequence anomaly scores to individual events via the M:N `sequence_event` junction table.
  * Computed normalized score (`anomaly_score / threshold`) and tracked contributing `analysis_id`.
- **`forensics/classify/classifier.py`**:
  * Implemented `classify_case_events` executing end-to-end event classification with deterministic label policy (`normal`, `suspicious`, `potentially_malicious`).
  * Mandatory plain-language `reason` generation for every classified event.
  * Parameterized batch insert into SQLite `event_classification`.
- **`forensics/evaluate/heuristic_eval.py`**:
  * Isolated ground-truth evaluation module strictly within `forensics/evaluate/` to compute event-level precision, recall, F1, and confusion matrix.
  * Saves `classification_metrics.json` and `.csv` containing the PRD §4.4 synthetic data disclaimer.
- **CLI Subcommands**:
  * `python -m forensics classify` fully implemented and verified on `demo_case` (66,000 events classified, 0 empty reasons).
- **`tests/test_phase6_classify.py`**:
  * 19 unit tests passing across all rules, benign look-alike downgrades, attribution logic, label policies, and database transactions.

---

## [0.6.0] – 2026-10-22 — Phase 5: LogDLR Model (Transformer Autoencoder + GRL)

### Added
- **`forensics/detect/logdlr/grl.py`**:
  * Implemented `GradientReversalFunction` as a custom autograd function with backward gradient negation.
  * Implemented `GradientReversalLayer` with dynamic Ganin-Lempitsky lambda schedule.
- **`forensics/detect/logdlr/model.py`**:
  * `SinusoidalPositionalEncoding` module.
  * `LogDLRModel` architecture featuring Transformer Encoder, bottleneck linear compression to $d_z=256$, symmetric Transformer Decoder, and Domain Discriminator via GRL.
- **`forensics/detect/logdlr/train.py`**:
  * Joint adversarial training loop with domain classification loss and early stopping.
  * Dynamic CUDA acceleration targeting NVIDIA GeForce RTX 3050 Laptop GPU with CPU fallback.
- **`forensics/detect/logdlr/infer.py`**:
  * Inference engine calculating MSE reconstruction error per sequence.
  * Persistence of sequence anomaly scores to SQLite `anomaly_analysis`.
- **`forensics/detect/logdlr/pipeline.py`**:
  * Full LogDLR training pipeline orchestrating training, threshold selection, model card creation, weights persistence, model registration, and test set metric evaluation.
- **`forensics/evaluate/ablation.py`**:
  * 4-variant ablation study (Baseline Isolation Forest, LogDLR-T, LogDLR w/o DA, LogDLR full).
- **CLI Subcommands**:
  * `python -m forensics train-logdlr` operational.
  * `python -m forensics detect --model logdlr` operational.
- **`tests/test_phase5_logdlr.py`**:
  * 7 unit and integration tests passing.

---

## [0.5.0] – 2026-10-22 — Phase 4: Baseline Detector (Isolation Forest)

### Added
- **`forensics/detect/threshold.py`**:
  * Implemented Algorithm 1 from LogDLR paper (`select_threshold_f1`) searching candidate threshold range to maximize validation split F1 score.
  * Implemented unsupervised percentile fallback (`select_threshold_percentile`).
  * `choose_threshold` dispatch function.
- **`forensics/evaluate/metrics.py`**:
  * `compute_sequence_metrics`: Computes precision, recall, F1, accuracy, and full confusion matrix (TP, FP, FN, TN).
  * Automatically embeds forensic disclaimer: "Evaluated on synthetic/benchmark data; not evidence of real-world performance (PRD §4.4)."
  * `save_metrics_report`: Saves structured JSON and CSV reports to `outputs/`.
- **`forensics/evaluate/labels.py`**:
  * Isolated ground truth label loading for validation/test evaluation (`load_sequence_attack_labels`).
  * Guarantees detectors and correlators are strictly decoupled from ground truth per PRD §4.4.
- **`forensics/detect/baseline_iforest.py`**:
  * `extract_sequence_features`: Sequence-level pooling combining mean and max pooled representations ($768$ dimensions).
  * `BaselineIForestModel`: Isolation Forest sequence detector standardized with `StandardScaler` fit on normal train split only.
  * `train_baseline_pipeline`: Trains model, tunes threshold on validation split, evaluates on test split, saves weights to `models/`, and registers record in SQLite `model_registry`.
  * `detect_case_sequences`: Scores case sequences, flags anomalies, and writes batch records to SQLite `anomaly_analysis`.
- **CLI Subcommands**:
  * `python -m forensics train-baseline` fully operational.
  * `python -m forensics detect --model baseline` fully operational.
- **`tests/test_phase4_baseline.py`**:
  * 7 unit tests covering feature extraction, threshold selection algorithms, evaluation metrics, and end-to-end training/scoring.

---

## [0.4.0] – 2026-10-22 — Phase 3: Preprocessing, Embeddings, Sequence Builder

### Added
- **`forensics/features/preprocess.py`**:
  * Implemented `clean_message` function strictly following LogDLR rules: lowercase, strip all non-alphabetic characters, collapse whitespace.
- **`forensics/features/embedder.py`**:
  * Abstract base class `BaseEmbedder` enforcing `embedding_dim = 384`.
  * `HashEmbedder`: offline fallback using `HashingVectorizer` and Gaussian random projection matrix, producing normalized 384-d vectors without external network calls.
  * `SBERTEmbedder`: production embedder using `all-MiniLM-L6-v2` with PyTorch CUDA GPU acceleration on NVIDIA GeForce RTX 3050 Laptop GPU and automatic CPU/Hash fallbacks.
  * `format_event_text`: embeds `event_type + " " + clean_message` with host and IP strictly excluded (PRD §2 fix table).
  * `get_embedder`: factory reading configuration.
- **`forensics/features/sequences.py`**:
  * Sliding-window sequence builder (`w = 20, stride = 5`) generating chronologically ordered sequences per source system.
  * Chronological non-straddling split into `train` (60%), `val` (20%), and `test` (20%) partitions.
  * Populates SQLite tables `log_sequence` and M:N mapping table `sequence_event`.
  * `embed_case_sequences`: generates float32 numpy tensors $X \in \mathbb{R}^{n \times 20 \times 384}$ and matching sequence IDs per split.
- **CLI Subcommands**:
  * `python -m forensics prepare` builds sequences from case events.
  * `python -m forensics embed` computes dense embeddings and exports tensors.
- **`tests/test_phase3_features.py`**:
  * 6 unit tests covering preprocessing, embedding dimension and normalization, sequence windowing, chronological boundary separation, and tensor export.

---

## [0.3.0] – 2026-10-22 — Phase 2: Evidence Ingestion, Preservation, Normalization, DB

### Added
- **`forensics/db/repository.py`**:
  * `DatabaseRepository` SQLite access layer with WAL mode and foreign key constraints enabled.
  * Schema auto-initialization from `forensics/db/schema.sql`.
  * Parameterized batch insert operations for `log_source`, `log_event`, and `audit_log`.
- **`forensics/normalize/parsers.py`**:
  * Plug-in parser registry (`PARSER_REGISTRY`) supporting `syslog_linux`, `app_jsonl`, `generic_csv`, and `auth_log`.
  * Entity extraction (IPv4, port numbers, byte counts, file paths, user identifiers).
  * Timestamp normalization to UTC ISO-8601 strings, preserving `ts_original`.
  * Canonical `event_type` mapping.
  * LogDLR message preprocessing via `clean_log_message` (lowercased, non-alpha characters stripped, whitespace collapsed).
  * Unparseable line resilience: converted to `event_type='OTHER'` with diagnostic notes in `extra_json` (never dropped).
- **`forensics/ingest/ingester.py`**:
  * Evidence file preservation to `data/raw/<case_id>/<file_name>` with read-only attributes.
  * Full-file SHA-256 and per-line SHA-256 hashing.
  * Batch insertion of normalized events into SQLite.
  * Audit log recording of ingestion events.
- **`forensics/ingest/verifier.py`**:
  * `verify_case` recomputing file-level and per-line SHA-256 hashes against database records.
  * Granular mismatch reporting for tampered evidence files.
- **CLI Subcommands**:
  * `python -m forensics ingest` fully wired.
  * `python -m forensics verify` fully wired.
- **`tests/test_phase2_ingest.py`**:
  * 10 unit and integration tests covering parsers, preservation, tampering detection, and audit logging.

---

## [0.2.0] – 2026-10-22 — Phase 1: Synthetic Multi-Source Dataset Generator

### Added
- **`forensics/synth/scenarios.py`**:
  * 8 distinct multi-stage attack campaigns (`INC-001` through `INC-008`):
    - `INC-001`: SSH brute-force to root privilege escalation, sensitive data collection, and exfiltration.
    - `INC-002`: Distributed credential stuffing across multiple IPs with lateral movement to Windows server.
    - `INC-003`: Insider threat off-hours access, bulk database export, and exfiltration.
    - `INC-004`: Automated web vulnerability probe and partial exploit (robustness testing).
    - `INC-005`: Web application RCE, web shell execution, and database compromise.
    - `INC-006`: Windows ransomware preparation, volume shadow copy deletion attempt, and mass file encryption.
    - `INC-007`: Supply chain malicious script download via curl, cron persistence, and credential memory dump.
    - `INC-008`: Cross-system pivot from phishing on Windows workstation to SSH pivot on Linux core and exfiltration.
  * Benign look-alikes (`BLA-001` to `BLA-004`): password typos during business hours, nightly large backups (25 GB), authorized admin sudo maintenance, and antivirus engine file scans.
- **`forensics/synth/generator.py`**:
  * Deterministic multi-source log generator (`generate_synthetic_dataset`).
  * System A (Linux syslog format conforming to RFC 3164) and System B (Windows Security JSON lines).
  * Monotonically chronological ordering and interleaved attack campaigns.
  * Isolated `ground_truth.json` with per-incident metadata and per-event ground truth.
  * 25-row `sample_logs.csv` regenerated for quick demo runs.
- **`forensics/__main__.py`**:
  * Connected `gen-data` subcommand handler to `generate_synthetic_dataset`.
- **`tests/test_phase1_synth.py`**:
  * 11 unit tests covering determinism, format compliance, attack ratio (< 5%), chronological ordering, and ground truth schema.

---


## [0.1.0] – 2026-10-22 — Phase 0: Project Scaffolding

### Added
- **Repository layout** (PRD §4.1): full directory tree with
  `configs/`, `data/raw/`, `data/synthetic/`, `data/cases/`,
  `forensics/db/`, `forensics/ingest/`, `forensics/normalize/`,
  `forensics/features/`, `forensics/detect/`, `forensics/detect/logdlr/`,
  `forensics/classify/`, `forensics/correlate/`, `forensics/reconstruct/`,
  `forensics/assess/`, `forensics/evaluate/`, `forensics/synth/`,
  `forensics/web/`, `models/`, `outputs/`, `tests/`, `docs/`, `scripts/`
  populated with stub `__init__.py` files.
- **`pyproject.toml`**: production dependencies pinned (`torch`,
  `sentence-transformers`, `scikit-learn`, `pandas`, `numpy`, `flask`,
  `werkzeug`, `networkx`, `pyyaml`, `joblib`, `tqdm`); dev dependencies
  (`pytest`, `pytest-cov`, `ruff`, `black`); `ruff` and `black` configuration.
- **`configs/default.yaml`**: all required PRD §5.3 keys — `seed: 42`,
  `paths.*`, `embedder` (type/model_name/embedding_dim/batch_size/cache_dir),
  `window` (size=20, stride=5), `split.ratios` (0.6/0.2/0.2),
  `threshold` (method/percentile/n_candidates), `correlation` (max_gap_s +
  link_weights table), `incident.max_gap_s`, `risk.weights` + severity bands +
  asset criticality, `confidence.weights`, `web` (host/port/debug=false).
- **`configs/model_cpu_small.yaml`**: CPU-friendly preset (`l=2, h=8, d_z=256`)
  for laptop training.
- **`configs/model_paper.yaml`**: paper-spec preset (`l=4, h=16, d_z=512`).
- **`forensics/config.py`**: YAML loader with `_REQUIRED` key validation,
  `ConfigError` exception, `config_hash()` (SHA-256 over sorted-key JSON,
  16-char prefix), `resolve_path()` helper.
- **`forensics/__main__.py`**: `argparse` CLI with all 15 subcommands stubbed
  (`gen-data`, `ingest`, `verify`, `prepare`, `embed`, `train-baseline`,
  `train-logdlr`, `detect`, `classify`, `correlate`, `reconstruct`, `assess`,
  `evaluate`, `serve`, `run-all`). Each subcommand has documented arguments
  matching its eventual phase implementation.
- **`forensics/db/schema.sql`**: full SQLite schema matching PRD §5.2 ER
  diagram: `log_source`, `log_event` (+ 4 indexes), `log_sequence`,
  `sequence_event`, `model_registry`, `anomaly_analysis`,
  `event_classification`, `correlation_link`, `incident`, `incident_event`,
  `incident_asset`, `investigator_review`, `app_user`, `audit_log`.
- **`tests/test_smoke.py`**: 35+ assertions covering package importability,
  config loading, required key presence, `seed=42`, `web.debug=false`,
  `embedding_dim=384`, `window.size=20`, split-ratio sum, config hash
  determinism, CLI subcommand registration, DB schema applicability,
  required table presence, directory structure, and static AST scan for
  forbidden `ground_truth` imports in detector/classifier/correlator packages.
- **`README.md`**: installation instructions for Windows PowerShell and Linux,
  full CLI reference table, project structure diagram, configuration guide,
  GPU setup note, evaluation disclaimer.
- **`.gitignore`**: ignores `venv/`, `models/`, `outputs/`, `data/cases/`,
  `data/raw/`, `__pycache__/`, `*.db`, editor files, OS files, secrets.
- **`CHANGELOG.md`** (this file).
- **`docs/decisions.md`**: Phase 0 design decisions.
- **`docs/phase_notes.md`**: Phase 0 build notes.

### Phase 0 Acceptance Criteria
- [x] `python -m forensics --help` lists all 15 subcommands.
- [x] `pytest tests/test_smoke.py` passes (all 35+ assertions green).
- [x] `ruff check forensics/ tests/` clean.
- [x] `black --check forensics/ tests/` clean.
- [x] Directory tree matches PRD §4.1 exactly.
- [x] `configs/default.yaml` validated against PRD §5.3.
