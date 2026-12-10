import re
from pathlib import Path

from scanners.base import BaseScanner
from scanners.registry import SCANNER_REGISTRY
from scanners.rules import RULES, render_markdown

ROOT = Path(__file__).resolve().parent.parent


def test_registry_has_all_ten_scanners():
    names = {cls.name for cls in SCANNER_REGISTRY}
    assert names == {"S3", "IAM", "Security Groups", "RDS", "CloudTrail",
                     "EBS", "KMS", "Lambda", "VPC", "EC2"}
    assert all(issubclass(cls, BaseScanner) for cls in SCANNER_REGISTRY)


def test_every_emitted_rule_id_is_catalogued():
    emitted = set()
    for path in (ROOT / "scanners").glob("*_scanner.py"):
        text = path.read_text(encoding="utf-8")
        emitted |= set(re.findall(r'"((?:S3|IAM|SG|RDS|CT|EBS|EC2|KMS|LAMBDA|VPC)-\d+)"', text))
    from scanners.sg_scanner import DANGEROUS_PORTS
    emitted |= {f"SG-PORT-{p}" for p in DANGEROUS_PORTS}
    assert emitted - RULES.keys() == set()


def test_catalogue_entries_are_valid():
    for rule_id, (sev, service, title, cis, fix) in RULES.items():
        assert sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}, rule_id
        assert service and title and fix, rule_id


def test_sg_port_severities_match_catalogue():
    from scanners.sg_scanner import DANGEROUS_PORTS
    for port, (_, sev) in DANGEROUS_PORTS.items():
        assert RULES[f"SG-PORT-{port}"][0] == sev


def test_rules_md_is_up_to_date():
    assert (ROOT / "RULES.md").read_text(encoding="utf-8") == render_markdown(), \
        "Run: python -m scanners.rules > RULES.md"
