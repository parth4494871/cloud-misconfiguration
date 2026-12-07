"""
risk_weights.py: every tunable number used by risk_engine.py lives here.

Change scoring behaviour by editing this file only.
"""

# Points one finding of each severity costs (same as the Phase 1 flat values,
# so a single finding still scores exactly as before).
SEVERITY_WEIGHTS = {
    "CRITICAL": 15,
    "HIGH": 8,
    "MEDIUM": 3,
    "LOW": 1,
}

# Diminishing returns: the k-th repeat of the same rule (k = 0, 1, 2 ...)
# costs weight * DECAY ** k.
DECAY = 0.5

# Cap: all findings of one rule together cost at most weight * RULE_CAP,
# so one noisy rule (e.g. 40 buckets without logging) cannot zero the score.
RULE_CAP = 2.0

# Optional per-rule overrides of the severity weight, e.g. {"SG-002": 0.5}.
RULE_WEIGHT_OVERRIDES = {}

# Lowest score (inclusive) for each grade, checked top-down.
GRADE_THRESHOLDS = [
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
    (0, "F"),
]
