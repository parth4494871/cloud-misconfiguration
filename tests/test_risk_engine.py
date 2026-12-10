import risk_weights
from risk_engine import (calculate_risk, get_service_breakdown, get_top_risks,
                         get_severity_counts)


def f(rule, sev, service="S3", resource="r"):
    return {"id": rule, "severity": sev, "service": service, "issue": rule,
            "resource": resource, "cis_control": ""}


def test_empty_is_perfect():
    assert calculate_risk([]) == (100, "A")


def test_single_findings_match_phase1_weights():
    assert calculate_risk([f("A", "CRITICAL")]) == (85, "B")
    assert calculate_risk([f("A", "HIGH")]) == (92, "A")
    assert calculate_risk([f("A", "LOW")]) == (99, "A")


def test_diminishing_returns_and_cap():
    # 2 x CRITICAL same rule: 15 + 7.5 = 22.5 -> 78 (round half to even)
    assert calculate_risk([f("A", "CRITICAL", resource=str(i)) for i in range(2)])[0] == 78
    # 50 x CRITICAL same rule capped at 15 * RULE_CAP = 30 -> 70
    noisy = [f("A", "CRITICAL", resource=str(i)) for i in range(50)]
    assert calculate_risk(noisy) == (70, "C")


def test_distinct_rules_add_up_and_floor_at_zero():
    many = [f(f"R{i}", "CRITICAL") for i in range(10)]
    assert calculate_risk(many) == (0, "F")


def test_weights_are_configurable(monkeypatch):
    monkeypatch.setitem(risk_weights.RULE_WEIGHT_OVERRIDES, "A", 40)
    import risk_engine
    monkeypatch.setattr(risk_engine, "RULE_WEIGHT_OVERRIDES", risk_weights.RULE_WEIGHT_OVERRIDES)
    assert calculate_risk([f("A", "LOW")])[0] == 60


def test_service_breakdown():
    findings = [f("S3-1", "CRITICAL", "S3"), f("S3-2", "LOW", "S3"), f("IAM-1", "HIGH", "IAM")]
    rows = get_service_breakdown(findings)
    assert [r["service"] for r in rows] == ["S3", "IAM"]  # worst first
    assert rows[0]["score"] == 84 and rows[0]["findings"] == 2
    assert rows[1]["grade"] == "A"
    assert rows[0]["severity_counts"]["CRITICAL"] == 1


def test_top_risks():
    findings = [f("LOW-RULE", "LOW")] * 3 + [f("CRIT", "CRITICAL", resource="a"),
                                             f("CRIT", "CRITICAL", resource="b"),
                                             f("MED", "MEDIUM")]
    top = get_top_risks(findings, 2)
    assert [t["id"] for t in top] == ["CRIT", "MED"]
    assert top[0]["count"] == 2 and top[0]["resources"] == ["a", "b"]
    assert top[0]["penalty"] == 22.5
    assert get_top_risks(findings, 0) == []


def test_severity_counts():
    assert get_severity_counts([f("A", "high"), f("B", "bogus")]) == \
        {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 1}
