# Design Decisions

Recorded per PRD §0 rule 4: "If a requirement is ambiguous, choose the
simplest option that satisfies the acceptance criteria, record the decision
in `docs/decisions.md`, and continue."

---

## Phase 0 Decisions

### DEC-001 — `pyproject.toml` vs `requirements.txt`

**Decision:** Use `pyproject.toml` (PEP 517/518) as the single source of
truth for project metadata and dependencies.

**Rationale:** PRD Phase 0 lists `pyproject.toml` as the primary option.
It is the modern Python standard, integrates with pip editable installs
(`pip install -e .`), and co-locates `ruff`/`black`/`pytest` configuration
in one file — reducing the number of config files a contributor must
understand. A separate `requirements.lock` (from `pip freeze`) will be
committed after the first successful install per PRD Phase 0 task.

---

### DEC-002 — `config_hash()` returns first 16 hex chars of SHA-256

**Decision:** `config_hash()` returns a 16-character hexadecimal prefix
of the SHA-256 over a canonical JSON serialisation (keys sorted).

**Rationale:** PRD §4.3 requires every analysis result to store `config_hash`
for traceability. A 64-bit (16 hex char) prefix is collision-resistant at
our scale (thousands of runs, not billions) and more human-readable in logs
and DB rows than a full 64-char digest. Sorting keys before serialisation
ensures YAML key-ordering differences do not produce different hashes.

---

### DEC-003 — CLI stubs exit 0 (not error)

**Decision:** Unimplemented subcommands print a clear informational message
and exit with code 0 rather than raising `NotImplementedError`.

**Rationale:** The Phase 0 acceptance criterion is that `python -m forensics --help`
lists all subcommands and that smoke tests pass. A stub that raises an error
would cause `test_stub_subcommand_no_error` to fail. The stub message is
unambiguous to the user that the feature is not yet available, and the phase
roadmap in the help text and README provides further context.

---

### DEC-004 — `forensics/db/schema.sql` uses `CREATE TABLE IF NOT EXISTS`

**Decision:** All DDL statements use `IF NOT EXISTS` guards.

**Rationale:** PRD §Phase 12 requires pipeline stages to be idempotent.
`IF NOT EXISTS` guards allow `schema.sql` to be re-applied to an existing
database without error, which is essential for the interrupted-processing
safety requirement. It also makes the smoke test (`apply to in-memory DB`)
re-runnable within the same pytest session.

---

### DEC-005 — Sub-package `__init__.py` files contain stub docstrings only

**Decision:** Sub-package inits are minimal stubs with only a module
docstring and the mandatory forensics-integrity disclaimer.

**Rationale:** PRD Phase 0 requires the skeleton but explicitly says "empty
modules". Adding any imports at this stage would create hard dependencies
that break tests in environments where Phase N packages are not yet
implemented. Real imports will be added in their respective phases.

---

### DEC-006 — Static AST scan for `ground_truth` isolation (not runtime guard)

**Decision:** The ground-truth isolation test uses a static AST walk of
.py files rather than a runtime import hook.

**Rationale:** PRD Phase 1 acceptance criterion says "static check or path guard".
A static AST scan is simpler, runs offline without executing any code, and
catches violations earlier (at test time). A runtime path guard will be
added in Phase 2 as a defence-in-depth measure when the actual file paths
are known.

---

### DEC-007 — CUDA device selection deferred to Phase 5

**Decision:** Phase 0 does not add any PyTorch device-selection code.
The `__main__.py` stubs note that `cuda` if available else `cpu` will
be used in `train-logdlr` and `detect`.

**Rationale:** PyTorch is a production dependency (listed in `pyproject.toml`)
but importing it in Phase 0 stubs would slow down the smoke tests and
require the package to be installed. Device selection logic belongs in
`forensics/detect/logdlr/` (Phase 5). A TODO comment in `train-logdlr`'s
stub documents the requirement.

---

### DEC-008 — `web.secret_key_env` in config (not hard-coded)

**Decision:** The Flask secret key is referenced by environment variable
name (`FORENSICS_SECRET_KEY`) stored in config, never by value.

**Rationale:** PRD §10.4 requires `HttpOnly`/`SameSite` cookies and session
security. Hard-coding a secret key is a critical security flaw. Loading from
an env var at runtime follows the 12-factor app pattern and ensures the key
never appears in version control. The config stores only the env-var name.
