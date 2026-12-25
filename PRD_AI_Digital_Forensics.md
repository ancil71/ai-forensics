# PRD: AI-Based Digital Forensics & Cyber Incident Reconstruction

**Audience:** an AI CLI coding agent (Claude Code, Codex CLI, Gemini CLI, etc.) building this project phase by phase.
**Owners:** Project Group 13, CSE, College of Engineering Cherthala (CSD 415 Project Phase I/II).
**Base paper:** LogDLR (Zhou et al., IEEE TDSC 2025, DOI 10.1109/TDSC.2025.3548050).
**Status of this document:** build specification. Nothing described here is already implemented.

---

## 0. How the agent must use this document

1. Read sections 1 to 5 fully before writing code. They apply to every phase.
2. Work on **one phase at a time**, in order. Do not start Phase N+1 until every acceptance criterion of Phase N passes.
3. At the end of every phase: run `pytest`, run the phase's demo command, update `CHANGELOG.md` and `docs/phase_notes.md` (what was built, decisions, known gaps), then stop and report.
4. If a requirement is ambiguous, choose the simplest option that satisfies the acceptance criteria, record the decision in `docs/decisions.md`, and continue. Do not invent features beyond the phase.
5. Never fabricate results. Any metric printed or written to a report must be computed by code in this repo from real runs. Never hard-code numbers.
6. Keep every phase runnable on a **CPU-only laptop (8 GB RAM minimum)**. GPU is optional.

**Suggested kickoff prompt per phase:**
> "Read `PRD_AI_Digital_Forensics.md`. Implement Phase N only. Follow sections 1-5 as global rules. Stop when all Phase N acceptance criteria pass, and summarise what changed."

---

## 1. Product overview

### 1.1 Problem
Cyber incidents produce large volumes of heterogeneous logs (authentication, OS, network, process, file). Investigators must manually relate suspicious events across users, hosts, IPs, resources, and time. Existing log anomaly detectors (LogDLR, LogBERT, NeuralLog, etc.) flag anomalies but do not produce an evidence-linked reconstruction of how events connect.

### 1.2 Solution
A local, investigator-facing platform that:
1. Ingests and **preserves** raw logs with integrity hashes.
2. Normalizes them into one event schema while keeping the original text.
3. Detects anomalous **log sequences** using a LogDLR-style model (SBERT + Transformer autoencoder + domain-adversarial training), with an Isolation Forest baseline.
4. Labels events as *normal / suspicious / potentially malicious* with a recorded reason.
5. Correlates events by shared entities and time.
6. Reconstructs a **probable** incident: timeline, attack-path graph, affected assets.
7. Shows risk and confidence indicators and links every finding to its source evidence.
8. Lets an investigator validate, reject, or annotate findings.

### 1.3 Core principle (non-negotiable)
> An anomaly is an **investigation lead, not proof of an attack.** Reconstructions are **probable interpretations** that require human validation. The UI, exports, and code comments must never state otherwise.

### 1.4 Non-goals
- Real-time streaming ingestion, SIEM replacement, or production deployment.
- Automated response or remediation.
- Claiming causal proof of attacker actions.
- Legal-grade chain-of-custody certification (we implement hashing and audit logs only).
- Reproducing the paper's published F1 scores. Our results are on our own data and must be reported as such.

### 1.5 Users
| Role | Needs |
|---|---|
| Forensic Investigator | Import evidence, inspect timeline and attack path, validate or reject findings |
| Security Analyst | Triage by score/classification, search and filter events |
| Model/System Admin | Configure sources, manage users, models, thresholds |

---

## 2. Review of the earlier ChatGPT baseline plan (what to keep and what to fix)

The supplied plan (`sample_logs.csv`, `train_detect.py`, `app.py`) is a reasonable smoke test. This PRD keeps its useful ideas and fixes its weaknesses.

| Issue in the earlier plan | Why it matters | Fix in this PRD |
|---|---|---|
| Trains and evaluates on the same 25 rows | Metrics are meaningless | Time-based train/val/test split, normal-only training, thousands of generated events (Phase 1, 4) |
| Isolation Forest on single events | Paper detects **sequences**; ER design says scores belong to sequences | Sliding-window sequences (Phase 3) |
| `label` used in evaluation but data is tiny and hand-made | Overfit demos | Scenario-based generator with benign look-alikes (Phase 1) |
| `host` baked into embedded text | Host name is noise for semantics | Embed the cleaned message (+ event_type), keep host as metadata |
| Dashboard reads a CSV | No evidence preservation or traceability | SQLite evidence DB matching the ER diagram (Phase 2) |
| `app.run(debug=True)` | Debug mode exposes a code-execution console | Config-driven, debug off by default (Phase 10) |
| Unpinned requirements | Non-reproducible | Pin after first successful install (Phase 0) |
| No incident reconstruction | Core project goal | Phases 6 to 9 |

Keep: SBERT `all-MiniLM-L6-v2` (384-d, matches the paper's `d_e = 384`), Isolation Forest as the **baseline**, Flask dashboard with search/filter, results persisted for the UI.

---

## 3. Technology stack (from the project report, Chapter 8)

| Area | Choice |
|---|---|
| Language | Python 3.11 |
| Deep learning | PyTorch (CPU build is fine) |
| Embeddings | `sentence-transformers` (`all-MiniLM-L6-v2`) |
| Classical ML / metrics | scikit-learn |
| Data | pandas, numpy |
| Graph | NetworkX (server side) |
| DB | SQLite (via stdlib `sqlite3`) |
| Backend | Flask (Blueprints) |
| Frontend | Jinja templates + vanilla JS + CSS; graph via Cytoscape.js or D3, **vendored locally** (offline-capable) |
| Config | YAML (`configs/*.yaml`) |
| Tests | pytest |
| CLI | argparse (`python -m forensics <command>`) |
| IDE | VS Code; OS Windows 10/11 or Linux |

**Offline/CI rule:** SBERT needs a one-time model download. Provide an `embedder: hash` fallback (deterministic hashing vectorizer + fixed random projection to 384-d) so all tests run offline. Real runs use `embedder: sbert`.

---

## 4. Global engineering rules

### 4.1 Repository layout
```
ai-forensics/
├── README.md
├── CHANGELOG.md
├── PRD_AI_Digital_Forensics.md
├── pyproject.toml            # or requirements.txt + requirements-dev.txt
├── configs/
│   ├── default.yaml          # paths, windowing, thresholds, weights
│   ├── model_cpu_small.yaml  # l=2, h=8
│   └── model_paper.yaml      # l=4, h=16, de=384, dz=512
├── data/
│   ├── raw/                  # evidence as received (read-only after ingest)
│   ├── synthetic/            # generator output + ground_truth.json
│   └── cases/                # per-case working data
├── forensics/
│   ├── __init__.py
│   ├── __main__.py           # CLI entry
│   ├── config.py
│   ├── db/                   # schema.sql, repository.py, migrations
│   ├── ingest/               # readers, hashing, evidence preservation
│   ├── normalize/            # parsers, entity extraction, timestamp handling
│   ├── features/             # preprocessing, embedder, sequence builder
│   ├── detect/               # baseline_iforest.py, logdlr/ (model, train, infer, threshold)
│   ├── classify/             # rules.py, classifier.py
│   ├── correlate/            # entity_index.py, links.py
│   ├── reconstruct/          # incidents.py, stages.py, attack_graph.py
│   ├── assess/               # risk.py, confidence.py, explain.py
│   ├── evaluate/             # metrics.py, incident_metrics.py, ablation.py
│   ├── synth/                # generator.py, scenarios.py
│   └── web/                  # app factory, blueprints, templates/, static/
├── models/                   # saved weights + model_card.json (git-ignored)
├── outputs/                  # run artifacts (git-ignored)
├── tests/
└── docs/                     # decisions.md, phase_notes.md, api.md, limitations.md
```

### 4.2 Code standards
- Type hints everywhere; `ruff` + `black` clean; docstrings on public functions.
- All randomness seeded from config (`seed: 42`). Same seed gives same outputs.
- No hard-coded absolute paths. All paths from config.
- Parameterised SQL only. No string-built queries.
- Log with `logging`, not `print` (CLI summaries may print).
- Every derived row stores the IDs needed to trace back to its source `log_event`.

### 4.3 Forensic-integrity rules (apply to all phases)
- Raw evidence is **never modified**. Store original line, SHA-256 of the file, and SHA-256 per raw line.
- Normalized data lives in **separate tables** from raw data.
- Original timestamp string is kept alongside the normalized UTC timestamp.
- Every analysis result stores `model_version`, `threshold`, `config_hash`, and `run_id`.
- Every investigator action is written to `audit_log`.

### 4.4 Honest-evaluation rules
- Training uses **normal data only**. Labels are used only for threshold selection (validation split) and for final evaluation (test split). Never for training.
- Splits are **chronological and non-overlapping**. Windows must not straddle splits.
- All reports must state: "Evaluated on synthetic/benchmark data; not evidence of real-world performance."
- Never copy the paper's numbers (e.g., 0.930 mean target F1) into outputs as if they were ours.

### 4.5 Terminology constraints (from the SRS)
- LogDLR produces **sequence-level** scores. Event-level classification is a **derived** label (rules + attributed sequence scores) and must be documented as such, never as a direct model output.
- GRL and domain discriminator exist **only in training**. Inference uses encoder + decoder only.
- Risk and confidence are **heuristic indicators**, not probabilities.

---

## 5. Shared data contracts

### 5.1 Canonical event schema (`NormalizedEvent`)
| Field | Type | Notes |
|---|---|---|
| `event_id` | int/uuid | PK |
| `source_id` | int | FK to `log_source` |
| `raw_line_no` | int | line in original file |
| `raw_log` | text | original text, unmodified |
| `raw_sha256` | text | hash of raw line |
| `ts_original` | text | as written |
| `ts_utc` | datetime | normalized |
| `host` | text | nullable |
| `user` | text | nullable |
| `src_ip` / `dst_ip` | text | nullable |
| `dst_port` | int | nullable |
| `process` | text | nullable |
| `file_path` | text | nullable |
| `event_type` | text | e.g. `LOGIN_FAILURE`, `PRIVILEGE_CHANGE`, `FILE_ACCESS`, `PROCESS_START`, `NETWORK_CONNECTION`, `DATA_TRANSFER`, `FILE_DELETE`, `LOGOUT`, `OTHER` |
| `bytes` | int | nullable (transfer size) |
| `message` | text | content field |
| `clean_message` | text | LogDLR preprocessing output |
| `extra_json` | text | anything else parsed |

### 5.2 SQLite schema (matches report ER diagram, extended)
Create in `forensics/db/schema.sql`:

```sql
CREATE TABLE log_source (
  source_id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, source_type TEXT NOT NULL,
  system_name TEXT NOT NULL, file_name TEXT, file_sha256 TEXT,
  acquired_at TEXT, imported_at TEXT NOT NULL, notes TEXT);

CREATE TABLE log_event (
  event_id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES log_source,
  raw_line_no INTEGER, raw_log TEXT NOT NULL, raw_sha256 TEXT NOT NULL,
  ts_original TEXT, ts_utc TEXT, host TEXT, user TEXT, src_ip TEXT, dst_ip TEXT,
  dst_port INTEGER, process TEXT, file_path TEXT, event_type TEXT, bytes INTEGER,
  message TEXT, clean_message TEXT, extra_json TEXT);
CREATE INDEX ix_event_ts ON log_event(ts_utc);
CREATE INDEX ix_event_user ON log_event(user);
CREATE INDEX ix_event_src_ip ON log_event(src_ip);
CREATE INDEX ix_event_host ON log_event(host);

CREATE TABLE log_sequence (
  sequence_id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, source_id INTEGER,
  window_start TEXT, window_end TEXT, window_size INTEGER, stride INTEGER, split TEXT);
CREATE TABLE sequence_event (            -- M:N, events may be in overlapping sequences
  sequence_id INTEGER REFERENCES log_sequence, event_id INTEGER REFERENCES log_event,
  position INTEGER, PRIMARY KEY (sequence_id, event_id));

CREATE TABLE model_registry (
  model_version TEXT PRIMARY KEY, model_type TEXT, config_json TEXT, config_hash TEXT,
  trained_at TEXT, train_data_desc TEXT, threshold REAL, threshold_method TEXT, metrics_json TEXT);

CREATE TABLE anomaly_analysis (          -- 1 row per sequence per run
  analysis_id INTEGER PRIMARY KEY, run_id TEXT, sequence_id INTEGER REFERENCES log_sequence,
  model_version TEXT REFERENCES model_registry, anomaly_score REAL, threshold REAL,
  is_anomaly INTEGER);

CREATE TABLE event_classification (
  classification_id INTEGER PRIMARY KEY, run_id TEXT, event_id INTEGER REFERENCES log_event,
  analysis_id INTEGER REFERENCES anomaly_analysis,   -- the sequence score that informed it (nullable)
  attributed_score REAL, label TEXT CHECK(label IN ('normal','suspicious','potentially_malicious')),
  reason TEXT NOT NULL, rule_hits_json TEXT);

CREATE TABLE correlation_link (
  link_id INTEGER PRIMARY KEY, run_id TEXT, event_a INTEGER, event_b INTEGER,
  link_type TEXT, shared_value TEXT, time_gap_s REAL, strength REAL, reason TEXT);

CREATE TABLE incident (
  incident_id INTEGER PRIMARY KEY, run_id TEXT, case_id TEXT, title TEXT,
  start_ts TEXT, end_ts TEXT, severity TEXT, risk_score REAL, confidence_score REAL,
  summary TEXT, status TEXT DEFAULT 'proposed', created_at TEXT);
CREATE TABLE incident_event (
  incident_id INTEGER REFERENCES incident, event_id INTEGER REFERENCES log_event,
  stage TEXT, stage_order INTEGER, role TEXT, PRIMARY KEY (incident_id, event_id));
CREATE TABLE incident_asset (
  incident_id INTEGER REFERENCES incident, asset_type TEXT, asset_value TEXT,
  first_seen TEXT, last_seen TEXT);

CREATE TABLE investigator_review (
  review_id INTEGER PRIMARY KEY, incident_id INTEGER, event_id INTEGER, reviewer TEXT,
  decision TEXT CHECK(decision IN ('validated','rejected','needs_more_evidence')),
  note TEXT, created_at TEXT);
CREATE TABLE app_user (user_id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw_hash TEXT, role TEXT);
CREATE TABLE audit_log (audit_id INTEGER PRIMARY KEY, ts TEXT, actor TEXT, action TEXT, detail TEXT);
```

### 5.3 Config (`configs/default.yaml`) must expose
`seed`, `paths.*`, `embedder` (`sbert|hash`), `window.size` (20), `window.stride` (5), `split.ratios` (0.6/0.2/0.2, chronological), `threshold.method` (`f1_labeled|percentile`), `threshold.percentile` (99), `correlation.max_gap_s`, `correlation.link_weights.*`, `incident.max_gap_s`, `risk.weights.*`, `web.host` (127.0.0.1), `web.debug` (false).

---

# PHASES

---

## Phase 0: Project scaffolding

**Goal:** a clean, reproducible skeleton.

**Tasks**
- Create the layout in 4.1 with empty modules and `__init__.py` files.
- `pyproject.toml` (or requirements files) with: `torch`, `sentence-transformers`, `scikit-learn`, `pandas`, `numpy`, `flask`, `networkx`, `pyyaml`, `joblib`, `tqdm`; dev: `pytest`, `ruff`, `black`. After a successful install, **pin versions** (`pip freeze` to a lock file).
- `forensics/config.py`: load YAML, validate required keys, expose a `config_hash()`.
- CLI skeleton with subcommands stubbed: `gen-data, ingest, prepare, embed, train-baseline, train-logdlr, detect, classify, correlate, reconstruct, assess, evaluate, serve, run-all`.
- `.gitignore` (venv, models, outputs, data/cases, `__pycache__`), `README.md` with setup steps (venv creation, activation on Windows PowerShell and Linux).
- A trivial `tests/test_smoke.py` that imports the package and loads the config.

**Acceptance criteria**
- Fresh venv + install works; `python -m forensics --help` lists all subcommands.
- `pytest` passes; `ruff check` clean.

---

## Phase 1: Synthetic multi-source dataset generator (with ground truth)

**Goal:** a realistic-enough, labelled dataset that supports sequence detection, cross-system transfer experiments, and incident-reconstruction evaluation. Replaces the 25-row CSV.

**Design**
Generate logs for **two simulated systems** with deliberately different wording and formats, so domain adaptation is meaningful:
- **System A (Linux-style):** `sshd`, `sudo`, `auditd`-like auth/process/file text, syslog line format. **Large normal volume** (source domain).
- **System B (Windows-style / app log):** different phrasing and a different line format (e.g., key=value or JSON lines). **Smaller normal volume** (target domain, roughly 10x less, mirroring the paper's 100k vs 10k ratio proportionally).

Each system emits: authentication, process, file, network, privilege, data-transfer events.

**Benign behaviour:** business-hours logins, routine file reads, occasional *benign* failed logins (typos), admin maintenance (sudo, config edits, bulk backups), scheduled large transfers. These **benign look-alikes** are essential: they test that "unusual ≠ malicious".

**Attack campaigns** (inject N≥8 per dataset, varied, some on A, some on B, some spanning both via a shared IP/user):
1. Brute force → successful login → privilege escalation → discovery commands → sensitive file access → large transfer → external connection → log deletion.
2. Credential stuffing from several IPs → one success → lateral login to second host.
3. Insider-style: off-hours access + bulk file read + transfer to external IP.
4. Partial/noisy campaign (missing stages) to test robustness.

**Ground truth (separate file, never read by detectors or correlators):** `ground_truth.json` with, per event: `is_attack`, `incident_id`, `stage`, plus per-incident `expected_assets` and `expected_stage_order`.

**Outputs**
- `data/synthetic/system_a/*.log`, `data/synthetic/system_b/*.jsonl` (raw files as an investigator would receive them)
- `data/synthetic/ground_truth.json`
- A small `sample_logs.csv` (the original 25-row file, regenerated by the generator) for the quick demo.

**CLI:** `python -m forensics gen-data --config configs/default.yaml --out data/synthetic --seed 42 --normal-a 60000 --normal-b 6000`

**Acceptance criteria**
- Deterministic: same seed gives byte-identical output.
- ≥ 8 attack incidents with stage labels; benign look-alike events present (assert counts in tests).
- Attack events are < 5% of all events.
- Chronological order inside each file; attack timestamps interleaved with benign traffic.
- Test confirms detectors never import or read `ground_truth.json` (static check or path guard).

---

## Phase 2: Evidence ingestion, preservation, normalization, DB

**Goal:** FR-01, FR-02, FR-03 (partial): import, preserve, normalize.

**Tasks**
1. `db/repository.py`: create DB from `schema.sql`, thin helper functions, transaction handling.
2. **Ingestion** (`ingest/`): given a file + `source_type` + `system_name` + `case_id`:
   - copy to `data/raw/<case_id>/` (read-only permissions where the OS allows),
   - compute file SHA-256, insert `log_source`,
   - read line by line, compute per-line SHA-256, store raw line unmodified in `log_event.raw_log`.
3. **Parsers** (`normalize/`): plug-in registry keyed by `source_type`: `syslog_linux`, `app_jsonl`, `generic_csv`, `auth_log`. Each returns the canonical fields; unparseable lines still become events with `event_type='OTHER'` and a parse-warning in `extra_json` (never dropped).
4. **Timestamp normalization:** parse to UTC; support configurable per-source timezone and clock offset; keep `ts_original`.
5. **Entity extraction:** regexes for user, IPv4, port, process/pid, file paths, byte counts.
6. **Event-type mapping:** rule table mapping message patterns to canonical `event_type` (config file, not hard-coded in many places).
7. **Integrity check command:** `python -m forensics verify --case X` recomputes hashes and reports mismatches.
8. CLI: `ingest`, `verify`.

**Acceptance criteria**
- Ingesting the Phase 1 data yields row counts equal to file line counts (no dropped lines).
- `verify` passes on untouched data; deliberately editing a raw file makes `verify` fail (test).
- Parser unit tests with golden lines for each source type, including malformed lines.
- Raw and normalized fields live in separate tables/columns; `raw_log` is byte-identical to the source line.

---

## Phase 3: Preprocessing, embeddings, sequence builder

**Goal:** FR-03 (rest), FR-04 (embedding part). Produce model-ready sequences without log-template parsing.

**Tasks**
1. **LogDLR preprocessing** (`features/preprocess.py`): take the message/content field, lowercase, strip non-alphabetic characters, collapse whitespace → `clean_message`. No system-specific regexes. Store in `log_event.clean_message`.
2. **Embedder** (`features/embedder.py`): interface `encode(list[str]) -> np.ndarray[n, 384]`.
   - `SBERTEmbedder` (`all-MiniLM-L6-v2`), batch encoding, on-disk cache keyed by text hash.
   - `HashEmbedder` offline fallback (deterministic).
   - Embed `event_type + " " + clean_message`. **Do not** include host or IP in the embedded text.
3. **Sequence builder** (`features/sequences.py`): sliding windows of size `w=20`, stride from config, built **per source system, ordered by `ts_utc`**. Write `log_sequence` and `sequence_event`. Windows must be assigned to a chronological split (`train|val|test`) by window end time; no window may span a split boundary.
4. Output tensors: `X ∈ R^{n × w × 384}` saved as `.npy` per split with the matching `sequence_id` index.
5. CLI: `prepare` (preprocess + sequences), `embed`.

**Acceptance criteria**
- Shape test: `(n, 20, 384)`.
- Split test: no event timestamp in train windows exceeds the earliest val window start (and likewise val/test).
- Same cleaned text gives identical embedding (cache correctness test).
- Overlapping windows correctly populate the M:N `sequence_event` table.

---

## Phase 4: Baseline detector (Isolation Forest, done properly)

**Goal:** a legitimate baseline and the evaluation harness that all later models reuse.

**Tasks**
1. `detect/baseline_iforest.py`: Isolation Forest on **sequence-level features** (mean-pooled embedding of the window, optionally concatenated with max-pooled and simple count features). Fit on **normal-only train windows**. Standardize with a scaler fit on train only.
2. **Threshold selection** (`detect/threshold.py`), reused by LogDLR:
   - `f1_labeled`: the paper's Algorithm 1: evaluate `n` candidates between `mean(normal score)` and `mean(anomalous score)` on the **validation** split, pick max F1.
   - `percentile`: unsupervised fallback (e.g., 99th percentile of validation normal scores). Record which method was used.
3. **Sequence labels for evaluation:** a window is anomalous if it contains ≥1 attack event (derived from ground truth, used only in val/test evaluation code).
4. `evaluate/metrics.py`: precision, recall, F1 at sequence level; confusion matrix; save JSON + CSV to `outputs/`.
5. Persist model (`joblib`), register in `model_registry`, write `anomaly_analysis` rows.
6. CLI: `train-baseline`, `detect --model baseline`.

**Acceptance criteria**
- Train, val, test are disjoint; training set contains zero attack windows (asserted).
- Metrics are produced on the **test** split only and written with the "synthetic data" disclaimer.
- `anomaly_analysis` rows contain score, threshold, `model_version`.

---

## Phase 5: LogDLR-style model (Transformer autoencoder + domain-adversarial training)

**Goal:** implement the base paper's detector, including cross-system training and the ablation required to show what each part contributes.

### 5.1 Architecture (follow the paper; Section IV)
- **Input:** `X ∈ R^{w × d_e}`, `w=20`, `d_e=384`.
- **Encoder:** `l` Transformer layers (multi-head self-attention + position-wise FFN, residual + LayerNorm), flatten, then a **linear layer `w·d_e → d_z`** giving latent `Z ∈ R^{d_z}`. Add positional encoding.
- **Decoder:** symmetric: linear `d_z → w·d_e`, reshape, `l` Transformer layers, output `X̂`.
- **Domain discriminator:** two linear layers with LeakyReLU, softmax over {source, target}, attached to `Z` through a **Gradient Reversal Layer**.
- **Anomaly score:** `RE(X) = ||X − X̂||²₂` (paper Eq. 9). Flag anomaly if `RE > δ`.

### 5.2 Loss
`L = L_RE + α·L_EM + β·L_D`, with `L_EM = mean(||Z||²)`, `L_D` = cross-entropy of the discriminator. The GRL (identity forward, gradient × `−λ` backward) makes the encoder maximise `L_D` while the discriminator minimises it, which realises the paper's min-max objective (Eq. 16).
- Paper values: `α = 0.1`, `β = 1.0`.
- **λ warm-up** from 0 to 1 using `λ = 2/(1+exp(−10p)) − 1`, `p` = training progress in [0,1] (Ganin & Lempitsky).

### 5.3 Training setup
- Source domain = System A normal train windows; target domain = System B normal train windows (much fewer). Domain label `0/1`. Balanced or domain-aware batching so the target is not drowned out.
- Optimiser: Adam, lr `1e-4`, batch size 32, cosine schedule with warm-up.
- Two config presets:
  - `model_paper.yaml`: `l=4, h=16, d_e=384, d_z=512` (needs more compute).
  - `model_cpu_small.yaml`: `l=2, h=8, d_e=384, d_z=256`, fewer epochs. **Default for laptops.**
- Auto device selection (`cuda` if available else `cpu`), checkpoint every epoch, early stopping on validation reconstruction loss **of normal windows only**, log losses per epoch to `outputs/train_log.csv`.
- **Training uses normal windows only.** Contamination warning: if the training set is detected to contain attack windows (via a user-supplied flag), log a loud warning (paper's stated limitation).

### 5.4 Inference and thresholding
- `infer.py`: batch scoring, encoder+decoder only (GRL/discriminator not loaded).
- Threshold via `detect/threshold.py` on the validation split (both methods available); the chosen threshold and method are stored in `model_registry`.
- Save `model_card.json`: config hash, training data description, split sizes, seeds, threshold method, and an explicit limitations list.

### 5.5 Required experiments (`evaluate/ablation.py`)
Run and tabulate on the **test** split, per domain (A and B):
| Variant | Description |
|---|---|
| Isolation Forest | Phase 4 baseline |
| LogDLR-T | Transformer AE trained on **target only** |
| LogDLR w/o DA | Source + target mixed, **no** GRL/discriminator |
| LogDLR (full) | With domain-adversarial training |

Plus: t-SNE (or UMAP) plot of latent `Z` coloured by domain **before vs after** training, and a reconstruction-error scatter with the threshold line (as in the paper's Figs. 10 and 11).

**Acceptance criteria**
- Unit tests: GRL passes values unchanged forward and negates/scales gradients backward; output shapes correct; deterministic with a fixed seed.
- A tiny-config training run (a few epochs on a small subset) completes in CI-friendly time.
- Ablation table and plots are generated by code from real runs and saved under `outputs/`. **Do not claim LogDLR beats the baseline unless the numbers show it**; report honestly either way.
- `detect --model logdlr` writes `anomaly_analysis` rows with the recorded `model_version` and threshold.

---

## Phase 6: Event classification (normal / suspicious / potentially malicious)

**Goal:** FR-05. Convert sequence-level scores plus event evidence into reviewable event labels **without** pretending the model scored events.

**Design**
1. **Score attribution:** each event's `attributed_score` = max (configurable: mean) of the anomaly scores of all sequences that contain it, normalised by the threshold (`score / δ`). Record the contributing `analysis_id`.
2. **Rule layer** (`classify/rules.py`, configurable in YAML, each rule has an id, description, and weight):
   - repeated authentication failures from one IP/user within a window,
   - failed→success login pattern from same source,
   - privilege change / `sudo` to root / new admin group membership,
   - first-seen source IP for a user (needs per-user baseline from train data),
   - off-hours activity relative to the user's baseline,
   - sensitive path access (`/etc/shadow`, `\\finance`, etc.; configurable list),
   - large `bytes` transfer relative to host baseline,
   - connection to external/non-allowlisted IP,
   - deletion/clearing of logs or system files,
   - discovery-style commands (`whoami`, `net user`, `id`, `ls -R`).
3. **Label policy** (deterministic and documented):
   - `normal`: low attributed score and no high-weight rule.
   - `suspicious`: attributed score ≥ 1 **or** one meaningful rule.
   - `potentially_malicious`: attributed score ≥ 1 **and** ≥ 1 high-weight rule, **or** ≥ 2 independent high-weight rules.
4. `reason` is mandatory: a plain-language sentence listing the rules fired and the sequence score (e.g., "Failed→success login from 203.0.113.9 after 14 failures in 90 s; sequence anomaly score 3.2× threshold"). Store `rule_hits_json`.
5. Benign look-alikes must be handled: an allowlist/maintenance-window mechanism and a per-user baseline reduce false positives, and the reason text must show when an event was downgraded.

**Acceptance criteria**
- Every row in `event_classification` has a non-empty `reason`.
- Unit tests per rule with positive and negative cases, including the benign look-alike cases from Phase 1.
- Event-level precision/recall against ground truth is computed and reported (labelled as heuristic evaluation).
- Code comments and docs state that labels are derived, not raw LogDLR output.

---

## Phase 7: Event correlation engine

**Goal:** FR-06. Produce **candidate** links with evidence, never asserted causality.

**Design**
1. Build in-memory indexes over events flagged `suspicious` or `potentially_malicious` (plus their ±N neighbours on shared entities for context): by user, src_ip, dst_ip, host, process, file_path, session id if present.
2. **Link types and default weights (configurable):**
   | Link | Condition | Default strength |
   |---|---|---|
   | `same_user` | same user within `max_gap_s` | 0.6 |
   | `same_src_ip` | same source IP within gap | 0.7 |
   | `same_host` | same host within gap | 0.4 |
   | `same_process` | same process/pid | 0.6 |
   | `same_file` | same file path | 0.6 |
   | `ip_to_user_pivot` | IP seen authenticating as user | 0.8 |
   | `user_to_host_pivot` | user session on host | 0.7 |
   | `temporal_proximity` | close in time only | 0.2 |
3. Strength decays with time gap (e.g., exponential decay with configurable half-life). Multiple link types between the same pair combine (noisy-OR) and keep every individual reason.
4. Prune links below a minimum strength; cap fan-out per event to avoid hairballs from very common values (e.g., `127.0.0.1`, `root`) via IDF-style down-weighting of high-frequency shared values.
5. Persist to `correlation_link` with `shared_value`, `time_gap_s`, `strength`, and human-readable `reason`.

**Acceptance criteria**
- Cross-system correlation works: an attack that touches System A then System B is linked via the shared IP/user (test on a Phase 1 campaign).
- High-frequency shared values do not create giant clusters (test with noise).
- Every link is explainable from its stored fields.

---

## Phase 8: Incident reconstruction

**Goal:** FR-07. Turn correlated events into one or more **probable** incidents with a timeline, stages, affected assets, and an attack-path graph.

**Design**
1. **Incident grouping** (`reconstruct/incidents.py`): graph of flagged events with edges = correlation links above a strength cut; connected components (or community detection for large components) with a max time gap `incident.max_gap_s`. Events may belong to more than one candidate incident (store both, as the ER design allows).
2. **Stage assignment** (`reconstruct/stages.py`): map events to ordered attack stages using `event_type` and rule hits. Use a simple documented taxonomy inspired by ATT&CK/kill-chain:
   `initial_access/credential_attack → account_compromise → privilege_escalation → discovery → collection/sensitive_access → exfiltration/external_comms → defense_evasion/log_tampering`.
   Unassigned events keep `stage = 'unclassified'`. Stage order must come from **timestamps plus stage rank**, not from stage rank alone (to avoid inventing sequence).
3. **Timeline:** chronological list of incident events with timestamp, host, user, IP, stage, classification, reason, and `event_id` (evidence link).
4. **Attack-path graph** (`reconstruct/attack_graph.py`, NetworkX): nodes = IP, user account, host, process, file/resource, external endpoint. Directed edges = observed actions with the supporting `event_id`s and timestamps. Export as JSON (`nodes`, `edges`) for the UI and as GraphML for external tools. Label every edge with the evidence IDs; add a `probable: true` attribute to the graph.
5. **Affected assets:** derive from graph nodes touched after the first compromise-stage event; write `incident_asset`.
6. **Gaps:** detect and list missing expected stages or large time gaps as "evidence gaps" (shown to the investigator rather than silently filled in).
7. Auto-generate `title` and `summary` text from structured fields (template-based, no free-form hallucination), always using hedged language ("probable", "consistent with").

**Acceptance criteria**
- On the Phase 1 data, each injected campaign yields an incident that recovers most of its attack events in the right order (measured in Phase 11, but a basic assertion lives here).
- Partial/noisy campaign produces an incident with listed evidence gaps rather than a fabricated complete story.
- Every edge and timeline row has ≥ 1 `event_id`.
- Graph JSON validates against a small schema and renders in Phase 10.

---

## Phase 9: Risk, confidence, and explainability

**Goal:** FR-08. Heuristic indicators with visible inputs.

**Risk score (0 to 100), documented formula** (weights in config):
```
risk = 100 * clip( w1*max_norm_anomaly   # max(score/threshold) across incident sequences, squashed to [0,1]
                 + w2*stage_coverage      # distinct high-severity stages / total taxonomy stages
                 + w3*asset_criticality   # from a config table (e.g., domain controller, finance share)
                 + w4*malicious_ratio     # share of events labelled potentially_malicious
                 , 0, 1)
```
Severity bands: Low < 25, Medium < 50, High < 75, Critical ≥ 75 (configurable).

**Confidence score (0 to 100), evidence-quality heuristic:**
```
confidence = 100 * clip( c1*mean_link_strength
                       + c2*source_diversity     # independent log sources/systems supporting
                       + c3*temporal_consistency # stage order consistent with timestamps
                       + c4*model_rule_agreement # anomaly score and rule hits agree
                       - c5*evidence_gap_penalty , 0, 1)
```
**Both are heuristics, not probabilities.** The UI shows the full breakdown of inputs. The `94%` in the guide is only an illustrative example and must not be reproduced as a real result.

**Explanation module** (`assess/explain.py`): for each incident produce a structured explanation: top contributing rules, top sequences (with scores vs threshold), strongest links, evidence gaps, and "alternative benign explanations to rule out" (e.g., scheduled admin task, backup job), generated from rule metadata.

**Acceptance criteria**
- Risk/confidence breakdown JSON stored on the incident and reproducible from config + data.
- Changing a weight in config changes scores predictably (test).
- Benign look-alike clusters score lower than real campaigns (test on Phase 1 data).

---

## Phase 10: Investigation dashboard (Flask)

**Goal:** FR-09, FR-10. A usable investigator UI.

### 10.1 Pages
| Page | Content |
|---|---|
| Login | Username/password, roles `investigator`, `analyst`, `admin` |
| Case Overview | Events analysed, suspicious count, potentially malicious count, incidents by severity, affected assets, run/model info |
| Evidence Import | Upload file + source type + system name + case id; show processing status and the SHA-256 |
| Incidents | Sortable list: severity, risk, confidence, time range, status |
| Incident Detail | Summary, **interactive timeline**, **attack-path graph** (click node/edge shows supporting events), risk/confidence breakdown, evidence gaps, review panel |
| Event Explorer | Server-side pagination; filters: time range, user, IP, host, classification, event type, incident; text search (literal match, not regex) |
| Event Detail | Original raw log, normalized fields, hash check result, anomaly/sequence info, classification reason, links to related events and incidents |
| Model Info | Model version, threshold, method, training description, limitations text |
| Audit Log (admin) | Imports, reviews, logins |

### 10.2 API (JSON, also used by the front end)
| Method | Path | Purpose |
|---|---|---|
| GET | `/api/overview` | Summary counters |
| GET | `/api/events` | Filtered, paginated events |
| GET | `/api/events/<id>` | Event with raw + derived data |
| GET | `/api/incidents` | Incident list |
| GET | `/api/incidents/<id>` | Detail incl. timeline, assets, breakdowns |
| GET | `/api/incidents/<id>/graph` | Attack-path graph JSON |
| POST | `/api/incidents/<id>/review` | Validate/reject/needs-more-evidence + note |
| POST | `/api/evidence` | Upload and ingest |
| POST | `/api/runs` | Trigger analysis pipeline for a case |
| GET | `/api/runs/<id>` | Pipeline status |
| GET | `/api/incidents/<id>/export` | Reviewable report (HTML and JSON) |

### 10.3 UI rules
- Every conclusion shows a "Probable, requires investigator validation" label.
- Every timeline row and graph edge links to the underlying `event_id`.
- A persistent banner shows model version and threshold.
- Rejected incidents stay visible (marked), never deleted.
- Graph library vendored locally; no external CDN calls at runtime.

### 10.4 Security (all required)
- Password hashing (werkzeug), session cookies `HttpOnly`/`SameSite`, CSRF protection on POST, role checks per route.
- Upload limits (size, extension allowlist), sanitised file names, uploads written outside the web root.
- Jinja autoescape on; **never** render log text as HTML (logs are attacker-controlled input).
- Parameterised SQL only; literal (non-regex) search to prevent ReDoS.
- Bind to `127.0.0.1` by default; `debug=False` unless explicitly set in config.

**Acceptance criteria**
- Flask test-client tests for each endpoint and for role restrictions.
- A log line containing `<script>alert(1)</script>` renders as inert text (test).
- Review decisions persist, appear in the audit log, and show on the incident page.
- Manual demo: import data, run pipeline, open an incident, drill from graph edge to raw log line, record a review.

---

## Phase 11: Evaluation, testing, reproducibility

**Goal:** honest, repeatable measurement of every layer.

**Tasks**
1. **Detection metrics** (sequence level): precision/recall/F1 per domain and variant (Phase 5 table). Optional: ROC/PR curves.
2. **Classification metrics** (event level): per-class precision/recall, plus false-positive rate on benign look-alikes.
3. **Reconstruction metrics** (`evaluate/incident_metrics.py`), per ground-truth incident, matched to the best-overlapping reconstructed incident:
   - *Completeness:* fraction of true attack events captured.
   - *Purity:* fraction of reconstructed events that are truly part of the attack.
   - *Stage-order accuracy:* Kendall τ between reconstructed and true stage order.
   - *Asset recall:* fraction of expected affected assets identified.
   - *Fragmentation:* number of reconstructed incidents per true incident.
4. **Robustness runs:** (a) inject 1% attack windows into training data and report the degradation (the paper's contamination limitation), (b) vary window size 10/20/30, (c) several random seeds with mean ± std.
5. `python -m forensics evaluate --all` writes `outputs/report.md` with every table, the seeds and config hash, and a fixed disclaimer: "Results are from synthetic data generated by this repository and are not evidence of real-world performance."
6. `run-all` command: `gen-data → ingest → prepare → train-baseline → train-logdlr → detect → classify → correlate → reconstruct → assess → evaluate`.
7. CI-style `make test` (or `scripts/test.sh`) runs lint + unit tests + a tiny end-to-end run using the `hash` embedder and the tiny model config.

**Acceptance criteria**
- Full end-to-end run on tiny config completes offline and passes assertions.
- Report contains no hard-coded numbers (a test greps for suspicious literals such as `0.930`).
- Same seed gives the same report.

---

## Phase 12: Documentation, demo, hardening

**Tasks**
- `README.md`: install, quick start, architecture diagram (reuse the report's Figure 7.1 structure), CLI reference.
- `docs/limitations.md`: LogDLR threshold needs labelled validation data; training-data contamination; synthetic evaluation only; sequence-level vs event-level; heuristic risk/confidence; clock-skew sensitivity; correlation is candidate linking, not causality.
- `docs/mapping.md`: table mapping every SRS requirement **FR-01..FR-10** and NFRs (security, integrity/traceability, performance, scalability, reliability, usability, explainability, reproducibility) to modules/tests.
- Demo script `scripts/demo.sh` / `demo.ps1`: runs the tiny pipeline and launches the dashboard with a seeded demo user.
- Interrupted-processing safety: pipeline stages are idempotent and run inside transactions; a killed run never corrupts raw evidence or earlier results (test by interrupting a run).
- Optional stretch (only if everything above is done): real public datasets (BGL/Thunderbird from Loghub) as the source domain, Docker packaging, PDF export of incident reports.

**Acceptance criteria**
- A new contributor can go from clone to running dashboard using only the README.
- Every FR/NFR has at least one referenced test or documented manual check.

---

## 6. Requirements traceability (summary)

| SRS ID | Requirement | Phase |
|---|---|---|
| FR-01 | Import evidence, create source record | 2 |
| FR-02 | Preserve original content and forensic metadata | 2 |
| FR-03 | Normalize fields/timestamps, group into sequences | 2, 3 |
| FR-04 | Embeddings, sequence scoring, store score/threshold/model version | 3, 4, 5 |
| FR-05 | Classify events with recorded reason | 6 |
| FR-06 | Correlate events by entities, resources, time | 7 |
| FR-07 | Reconstruct probable incident with evidence links | 8 |
| FR-08 | Risk and confidence without claiming proof | 9 |
| FR-09 | Display summary, timeline, attack path, scores, evidence | 10 |
| FR-10 | Search, filter, inspect, validate, revise findings | 10 |

---

## 7. Global definition of done

- All phase acceptance criteria met; `pytest` green; lint clean.
- Pipeline reproducible from a seed and a config hash.
- Raw evidence never modified; `verify` passes.
- UI and docs consistently describe results as **probable** and subject to human validation.
- No unsupported performance claims anywhere in code, UI, or reports.

## 8. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Transformer training slow on CPU | `model_cpu_small` preset, small windows count, early stopping, checkpointing |
| SBERT download unavailable offline | `hash` embedder fallback; document model pre-caching |
| Synthetic data too easy | Benign look-alikes, partial campaigns, noise, cross-system wording differences |
| Cross-system gains do not materialise | Report ablation honestly; the project value does not depend on DA winning |
| Correlation hairballs | IDF down-weighting, strength cut, fan-out cap |
| Overclaiming in demos | Mandatory "probable / needs validation" labels and fixed disclaimers |
| Attacker-controlled log text (XSS, ReDoS) | Autoescape, literal search, no raw HTML rendering |
