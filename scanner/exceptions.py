"""Approved exceptions: known vulnerabilities that should not fail a build.

Each exception needs a reason, who approved it and an expiry date. After the
expiry date it stops applying, so accepted risks are reviewed again.
"""
import datetime as dt
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Rule:
    vuln_id: str
    image: str = "*"
    package: str = ""
    reason: str = ""
    approved_by: str = ""
    expires: dt.date = None

    def matches(self, finding, image):
        return (
            finding.vuln_id == self.vuln_id
            and fnmatch(image, self.image)
            and (not self.package or finding.package == self.package)
        )

    def expired(self, today):
        return self.expires is not None and self.expires < today


def load(path):
    p = Path(path)
    if not p.exists():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    rules = []
    for i, item in enumerate(data.get("exceptions") or [], start=1):
        if not item.get("id"):
            raise ValueError(f"exception #{i} in {path} has no id")
        if not item.get("reason") or not item.get("approved_by"):
            raise ValueError(f"exception {item['id']} needs a reason and approved_by")
        expires = item.get("expires")
        if isinstance(expires, str):
            expires = dt.date.fromisoformat(expires)
        rules.append(Rule(
            vuln_id=item["id"],
            image=item.get("image", "*"),
            package=item.get("package", ""),
            reason=item["reason"],
            approved_by=item["approved_by"],
            expires=expires,
        ))
    return rules


def apply(findings, image, rules, today=None):
    """Split findings into (active, excepted). Also return expired rules that matched."""
    today = today or dt.date.today()
    active, excepted, expired = [], [], set()
    for f in findings:
        rule = next((r for r in rules if r.matches(f, image)), None)
        if rule is None:
            active.append(f)
        elif rule.expired(today):
            active.append(f)
            expired.add(rule)
        else:
            excepted.append((f, rule))
    return active, excepted, sorted(expired, key=lambda r: r.vuln_id)


def expiring_soon(rules, days=14, today=None):
    today = today or dt.date.today()
    limit = today + dt.timedelta(days=days)
    return [r for r in rules if r.expires and today <= r.expires <= limit]
