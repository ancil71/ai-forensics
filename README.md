# AI-Based Digital Forensics & Cyber Incident Reconstruction

**CSE 415 Major Project Phase I/II · Project Group 13**  
College of Engineering Cherthala  
Guidance: Mrs. Shefna Naushad  
Base paper: LogDLR (Zhou et al., IEEE TDSC 2025, DOI 10.1109/TDSC.2025.3548050)

---

> **⚠️ IMPORTANT — Forensic Integrity Notice**  
> Anomalies produced by this system are **investigation leads, not proof of an attack.**  
> All incident reconstructions are **probable interpretations** and require human validation
> before any investigative or legal action is taken (PRD §1.3).

---

## Overview

A local, investigator-facing platform that:

1. **Ingests and preserves** raw logs with SHA-256 integrity hashes.
2. **Normalizes** them into one canonical event schema.
3. **Detects** anomalous log sequences using a LogDLR-style model (SBERT + Transformer autoencoder + domain-adversarial training) with an Isolation Forest baseline.
4. **Labels** events as *normal / suspicious / potentially malicious* with a recorded reason.
5. **Correlates** events by shared entities and time.
6. **Reconstructs** a probable incident: timeline, attack-path graph, affected assets.
7. **Assesses** heuristic risk and confidence indicators.
8. **Lets an investigator** validate, reject, or annotate findings via a Flask dashboard.

```mermaid
graph TD
    subgraph S1["Phase 1 & 2: Ingestion & Integrity"]
        L1["Multi-Source Logs"] --> ING["Ingestion & SHA-256 Hashing"]
        ING --> RAW["Read-Only Raw Preservation"]
        ING --> NORM["Field Normalization (UTC)"]
        NORM --> DB[(SQLite Database)]
    end

    subgraph S2["Phase 3, 4, 5: Feature Extraction & Detection"]
        DB --> WIN["Sliding Windows (w=20, s=5)"]
        WIN --> EMB["SBERT / Hash Embeddings (d=384)"]
        EMB --> DLR["LogDLR Transformer Autoencoder + GRL"]
        EMB --> IF["Isolation Forest Baseline"]
        DLR --> SCORES["Sequence Reconstruction Error"]
    end

    subgraph S3["Phase 6, 7, 8: Reasoning & Reconstruction"]
        SCORES --> ATTR["Score Attribution (Max)"]
        ATTR --> RULES["Rule Engine & User Baselines"]
        RULES --> CORR["Multi-Entity Correlation (User, IP, Host)"]
        CORR --> REC["Incident Clustering & Attack DAGs"]
    end

    subgraph S4["Phase 9, 10, 11: Assessment & Dashboard"]
        REC --> ASSESS["Risk & Confidence Assessment"]
        ASSESS --> WEB["Flask Investigation Dashboard"]
        WEB --> GRAPH["Interactive Attack Graph Viewer"]
        WEB --> REV["Investigator Validation Feedback Loop"]
        ASSESS --> REP["Automated Report (outputs/report.md)"]
    end
```

---

## System Requirements

| Component | Requirement |
|---|---|
| Python | 3.11 or later |
| RAM | 8 GB minimum; 16 GB recommended |
| GPU | Optional – CUDA-capable GPU (RTX 3050+) accelerates training/inference |
| OS | Windows 10/11 or Linux (Ubuntu 22.04+) |
| Disk | ~5 GB (model weights + synthetic data) |

---

## Installation

### Step 1 — Clone the repository

```bash
git clone <repo-url>
cd ai-forensics
```

### Step 2 — Create a virtual environment

#### Windows PowerShell

```powershell
# Create virtual environment
python -m venv venv

# Activate the virtual environment
.\venv\Scripts\Activate.ps1

# If you get an execution-policy error, run once as Administrator:
# Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

#### Linux / macOS (bash/zsh)

```bash
# Create virtual environment
python3.11 -m venv venv

# Activate the virtual environment
source venv/bin/activate
```

### Step 3 — Install dependencies

```bash
# Install the package in editable mode with all production dependencies
pip install -e .

# Install dev dependencies (pytest, ruff, black)
pip install -e ".[dev]"
```

> **GPU note (optional):** The default `torch` install uses the CPU build.  
> For CUDA 12.x on your RTX 3050, replace the torch install:
> ```bash
> pip install torch --index-url https://download.pytorch.org/whl/cu121
> ```

### Step 4 — Pre-cache the SBERT model (optional, but recommended for offline use)

```bash
python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"
```

> For fully offline operation, set `embedder.type: hash` in `configs/default.yaml`.

### Step 5 — Freeze dependencies (after successful install)

```bash
pip freeze > requirements.lock
```

---

## Quick Start

```bash
# Verify installation
python -m forensics --version
python -m forensics --help

# Run smoke tests
pytest tests/test_smoke.py -v

# Run linter
ruff check forensics/ tests/
black --check forensics/ tests/
```

---

## CLI Reference

```
python -m forensics <subcommand> [options]
```

| Subcommand | Phase | Description |
|---|---|---|
| `gen-data` | 1 | Generate synthetic multi-source dataset with ground truth |
| `ingest` | 2 | Import evidence file; preserve with SHA-256 |
| `verify` | 2 | Recompute hashes; report mismatches |
| `prepare` | 3 | Preprocess messages; build sliding-window sequences |
| `embed` | 3 | Compute SBERT/hash embeddings |
| `train-baseline` | 4 | Fit Isolation Forest on normal training sequences |
| `train-logdlr` | 5 | Train LogDLR Transformer autoencoder |
| `detect` | 4/5 | Score sequences; write anomaly_analysis rows |
| `classify` | 6 | Derive event labels (normal/suspicious/potentially_malicious) |
| `correlate` | 7 | Build entity-correlation graph |
| `reconstruct` | 8 | Group correlated events into probable incidents |
| `assess` | 9 | Compute heuristic risk and confidence scores |
| `evaluate` | 11 | Compute metrics; write `outputs/report.md` |
| `serve` | 10 | Launch Flask investigation dashboard |
| `run-all` | 11 | Execute full pipeline end-to-end |

Use `python -m forensics <subcommand> --help` for per-command options.

### Quick Demo (One-Click)

#### Windows (PowerShell)
```powershell
.\scripts\demo.ps1
```

#### Linux / macOS (Bash)
```bash
chmod +x ./scripts/demo.sh
./scripts/demo.sh
```

This verifies the end-to-end pipeline and launches the web dashboard at `http://127.0.0.1:5000`.

#### Default Credentials
| Username | Password | Role | Permissions |
|---|---|---|---|
| `admin` | `Admin123!` | `admin` | Full system access, review overrides, user management |
| `investigator` | `Investigate123!` | `investigator` | Case triage, incident validation, review submission |
| `analyst` | `Analyst123!` | `analyst` | Read-only inspection, graph inspection, export |

### Manual Step-by-Step Execution

```bash
# 1. Generate synthetic data (Phase 1)
python -m forensics gen-data --config configs/default.yaml --out data/synthetic --seed 42

# 2. Ingest System A & System B data (Phase 2)
python -m forensics ingest --config configs/default.yaml \
    --case demo_case --file data/synthetic/system_a/system_a.log \
    --source-type syslog_linux --system-name "System-A"

python -m forensics ingest --config configs/default.yaml \
    --case demo_case --file data/synthetic/system_b/system_b.jsonl \
    --source-type app_jsonl --system-name "System-B"

# 3. Verify forensic file integrity (Phase 2)
python -m forensics verify --config configs/default.yaml --case demo_case

# 4. Run full pipeline (Phases 3 through 11)
python -m forensics run-all --config configs/default.yaml --case demo_case --seed 42

# 5. Launch dashboard (Phase 10)
python -m forensics serve --config configs/default.yaml --port 5000
```

---

## Project Structure

```
ai-forensics/
├── configs/              YAML configuration files
├── data/
│   ├── raw/              Evidence files (read-only after ingest)
│   ├── synthetic/        Generator output + ground_truth.json
│   └── cases/            Per-case working data
├── forensics/            Python package
│   ├── config.py         Configuration loader + config_hash()
│   ├── __main__.py       CLI entry point
│   ├── db/               SQLite schema + repository
│   ├── ingest/           Evidence import + hashing
│   ├── normalize/        Parsers + entity extraction
│   ├── features/         Embedder + sequence builder
│   ├── detect/           Isolation Forest + LogDLR model
│   ├── classify/         Rule-based event labelling
│   ├── correlate/        Entity correlation graph
│   ├── reconstruct/      Incident timeline + attack graph
│   ├── assess/           Risk + confidence + explainability
│   ├── evaluate/         Metrics + ablation
│   ├── synth/            Synthetic dataset generator
│   └── web/              Flask app + blueprints + templates
├── models/               Saved weights (git-ignored)
├── outputs/              Run artefacts (git-ignored)
├── tests/                pytest test suite
└── docs/                 Decisions, phase notes, limitations
```

---

## Configuration

All runtime settings live in `configs/default.yaml`. Key parameters:

| Key | Default | Description |
|---|---|---|
| `seed` | `42` | Global RNG seed (non-negotiable) |
| `embedder.type` | `sbert` | `sbert` for production; `hash` for offline/CI |
| `window.size` | `20` | Sliding window size (paper default) |
| `window.stride` | `5` | Window stride |
| `split.ratios` | `0.6/0.2/0.2` | Chronological train/val/test split |
| `threshold.method` | `f1_labeled` | Anomaly threshold selection method |
| `web.debug` | `false` | Must remain false by default |

---

## Development

```bash
# Run all tests
pytest -v

# Lint
ruff check forensics/ tests/

# Format check
black --check forensics/ tests/

# Format in place
black forensics/ tests/
```

---

## Evaluation Disclaimer

> All metrics reported by this system are computed on **synthetic data generated
> by this repository**. They are not evidence of real-world performance and must
> not be compared directly with published benchmark results (PRD §4.4).

---

## Phase Roadmap

| Phase | Description | Status |
|---|---|---|
| 0 | Project scaffolding & CLI skeleton | ✅ Complete |
| 1 | Synthetic multi-source dataset generator | ✅ Complete |
| 2 | Evidence ingestion + SHA-256 integrity + normalization | ✅ Complete |
| 3 | SBERT/Hash embeddings + sliding-window sequence builder | ✅ Complete |
| 4 | Isolation Forest anomaly detection baseline | ✅ Complete |
| 5 | LogDLR Transformer autoencoder + GRL domain adaptation | ✅ Complete |
| 6 | Event classification & MITRE rule engine | ✅ Complete |
| 7 | Multi-entity temporal correlation engine | ✅ Complete |
| 8 | Incident reconstruction & NetworkX attack graphs | ✅ Complete |
| 9 | Heuristic risk, confidence & explainability assessment | ✅ Complete |
| 10 | Flask investigation dashboard & offline Canvas graph viewer | ✅ Complete |
| 11 | Quantitative evaluation suite & automated report (`outputs/report.md`) | ✅ Complete |
| 12 | Hardening, demo scripts (`demo.ps1`/`demo.sh`), and traceability | ✅ Complete |

> **Verification Status:** **223 / 223 tests passing (100% green)** across all 13 test suites. Run `pytest -v` to verify.

---

## License

MIT — see `LICENSE` (to be added). For academic use only.
