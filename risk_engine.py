"""
risk_engine.py: risk score and letter grade (v2).

HOW SCORING WORKS
  - Start at 100.
  - Findings are grouped by rule ID. For a rule with weight w (from
    risk_weights.SEVERITY_WEIGHTS, or RULE_WEIGHT_OVERRIDES) and n findings,
    the penalty is  w * (1 + DECAY + DECAY**2 + ... DECAY**(n-1)),
    capped at w * RULE_CAP. Repeats matter less; one rule cannot zero the score.
  - Score = max(0, round(100 - total penalty)). Grade from GRADE_THRESHOLDS.
  - The same formula over one service's findings gives that service's score.

calculate_risk(findings) keeps its Phase 1 signature: returns (score, grade).
"""
from collections import defaultdict

from risk_weights import (SEVERITY_WEIGHTS, DECAY, RULE_CAP,
                          RULE_WEIGHT_OVERRIDES, GRADE_THRESHOLDS)

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def _severity(finding):
    sev = str(finding.get("severity", "LOW")).upper()
    return sev if sev in SEVERITY_WEIGHTS else "LOW"


def _rule_id(finding):
    return finding.get("id") or finding.get("issue") or "UNKNOWN"


def _rule_weight(rule_id, severity):
    return RULE_WEIGHT_OVERRIDES.get(rule_id, SEVERITY_WEIGHTS[severity])


def _rule_penalties(findings):
    """Return {rule_id: penalty} with diminishing returns and the cap applied."""
    groups = defaultdict(list)
    for f in findings:
        groups[_rule_id(f)].append(_severity(f))
    penalties = {}
    for rule_id, sevs in groups.items():
        # Highest severity first so it takes the full weight.
        sevs.sort(key=SEVERITY_ORDER.index)
        weight = _rule_weight(rule_id, sevs[0])
        raw = sum(_rule_weight(rule_id, s) * DECAY ** k for k, s in enumerate(sevs))
        penalties[rule_id] = min(raw, weight * RULE_CAP)
    return penalties


def grade_for(score):
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return GRADE_THRESHOLDS[-1][1]


def _score(findings):
    penalty = sum(_rule_penalties(findings).values())
    return max(0, round(100 - penalty))


def calculate_risk(findings):
    """(score, grade) for a list of findings, e.g. (72, 'C')."""
    score = _score(findings)
    return score, grade_for(score)


def get_severity_counts(findings):
    """{'CRITICAL': n, 'HIGH': n, 'MEDIUM': n, 'LOW': n}"""
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[_severity(f)] += 1
    return counts


def get_service_breakdown(findings):
    """
    Per-service score, grade, counts and penalty, worst score first:
    [{'service': 'S3', 'score': 70, 'grade': 'C', 'findings': 4,
      'severity_counts': {...}, 'penalty': 30.0}, ...]
    """
    by_service = defaultdict(list)
    for f in findings:
        by_service[f.get("service", "Unknown")].append(f)
    rows = []
    for service, items in by_service.items():
        score = _score(items)
        rows.append({
            "service": service,
            "score": score,
            "grade": grade_for(score),
            "findings": len(items),
            "severity_counts": get_severity_counts(items),
            "penalty": round(sum(_rule_penalties(items).values()), 2),
        })
    rows.sort(key=lambda r: (r["score"], r["service"]))
    return rows


def get_top_risks(findings, n=5):
    """
    The n rules costing the most points, one row per rule:
    [{'id', 'severity', 'service', 'issue', 'cis_control', 'count',
      'penalty', 'resources'}, ...]
    """
    penalties = _rule_penalties(findings)
    grouped = {}
    for f in findings:
        rule_id = _rule_id(f)
        row = grouped.setdefault(rule_id, {
            "id": rule_id,
            "severity": _severity(f),
            "service": f.get("service", "Unknown"),
            "issue": f.get("issue", ""),
            "cis_control": f.get("cis_control", ""),
            "count": 0,
            "penalty": round(penalties[rule_id], 2),
            "resources": [],
        })
        row["count"] += 1
        if SEVERITY_ORDER.index(_severity(f)) < SEVERITY_ORDER.index(row["severity"]):
            row["severity"] = _severity(f)
        if f.get("resource") and f["resource"] not in row["resources"]:
            row["resources"].append(f["resource"])
    ranked = sorted(grouped.values(),
                    key=lambda r: (-r["penalty"], SEVERITY_ORDER.index(r["severity"]), r["id"]))
    return ranked[:max(0, n)]
