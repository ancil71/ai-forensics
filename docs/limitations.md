# Known Limitations

**Project Group 13 · CSE 415 · College of Engineering Cherthala**

> All findings from this system are **probable interpretations** requiring
> human validation (PRD §1.3). This document records known limitations
> that any investigator or reviewer must understand before acting on outputs.

---

## Detection Limitations

### 1. Threshold requires labelled validation data
The `f1_labeled` threshold method (PRD §4.4, Phase 4) requires labelled
validation windows to find the optimal decision boundary. In a fully
unsupervised deployment, only the `percentile` fallback is available,
which may produce higher false-positive or false-negative rates.

### 2. Training-data contamination
LogDLR trains on normal-only data. If the training set contains attack
windows (e.g., due to unknown incidents in historical data), the model
will partially learn to reconstruct attack patterns, raising its anomaly
threshold and reducing sensitivity. A contamination warning is logged when
this is detected, but the model cannot self-correct.

### 3. Synthetic evaluation only
All metrics reported by this system are computed on synthetic data generated
by this repository's own generator. They are **not** evidence of real-world
performance on production logs. Real-world performance may differ
significantly due to distribution shift, log format variations, and
incomplete ground truth.

### 4. Sequence-level vs. event-level scoring
LogDLR produces **sequence-level** reconstruction error scores. Event-level
labels (`suspicious`, `potentially_malicious`) are **derived** heuristics
based on score attribution (max/mean over containing sequences) plus rule
hits. They are not direct model outputs and should be interpreted accordingly.

### 5. Window size sensitivity
Detection performance is sensitive to window size (`w=20` by default).
Attacks with very short or very long event chains may be partially missed
or diluted. The ablation study (Phase 11) includes window-size sensitivity
experiments.

## Correlation Limitations

### 6. Correlation is candidate linking, not causality
Correlation links indicate shared entities (user, IP, host, process, file)
within a time window. They are **candidate relationships**, not causal
proof of attacker actions. A shared username in two events does not prove
they were performed by the same person.

### 7. Clock-skew sensitivity
Correlation relies on `ts_utc` timestamps. If log sources have misconfigured
clocks or significant clock skew, events from the same campaign may fall
outside the `max_gap_s` window and fail to correlate. Timestamp normalization
attempts to mitigate this but cannot correct unknown skew.

### 8. High-frequency entity hairballs
Very common shared values (e.g., `root`, `127.0.0.1`) can create dense
correlation graphs. IDF-style down-weighting and fan-out caps (PRD §7.4)
reduce this, but large shared values may still produce clusters that are
difficult to interpret.

## Risk and Confidence Limitations

### 9. Heuristic risk and confidence scores
Risk and confidence scores are **heuristics**, not probabilities. The
formula weights (`w1`–`w4`, `c1`–`c5`) are not learned from data;
they are manually calibrated estimates. Changing weights changes scores
predictably (testable) but the absolute values have no probabilistic
interpretation.

### 10. Asset criticality table is static
The `risk.asset_criticality` table in config assigns fixed weights to
asset types. It does not adapt to the specific organisation's environment.
Investigators should review and customise criticality weights before use.

## General Limitations

### 11. Legal-grade chain-of-custody not implemented
This system implements SHA-256 hashing and audit logs for basic integrity
checking. It does not provide legal-grade chain-of-custody certification
as defined by forensic standards (e.g., ISO/IEC 27037). Human sign-off
procedures are required before evidence is used in legal proceedings.

### 12. Not for real-time or production deployment
This is a research and teaching prototype. It is not designed for real-time
streaming ingestion, SIEM replacement, or production deployment.

### 13. Automated response not provided
The system produces investigation leads only. No automated remediation or
blocking actions are taken. All response decisions require human validation.
