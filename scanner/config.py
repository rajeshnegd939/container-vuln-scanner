"""Loads config/scanner.yaml and lets environment variables override it."""
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from scanner import SEVERITIES


@dataclass
class Config:
    fail_on: list = field(default_factory=lambda: ["CRITICAL", "HIGH"])
    ignore_unfixed: bool = False
    exceptions_file: str = "config/exceptions.yaml"
    report_dir: str = "reports"
    history_db: str = "data/history.db"
    trivy_retries: int = 3
    trivy_timeout: int = 900
    slack_webhook_url: str = ""
    slack_notify_on_pass: bool = False
    slack_mention_on: list = field(default_factory=lambda: ["CRITICAL"])
    slack_max_items: int = 10
    pushgateway_url: str = ""


def _csv(value):
    return [v.strip().upper() for v in value.split(",") if v.strip()]


def load(path="config/scanner.yaml"):
    cfg = Config()
    p = Path(path)
    if p.exists():
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        cfg.fail_on = [s.upper() for s in data.get("fail_on", cfg.fail_on)]
        cfg.ignore_unfixed = bool(data.get("ignore_unfixed", cfg.ignore_unfixed))
        cfg.exceptions_file = data.get("exceptions_file", cfg.exceptions_file)
        cfg.report_dir = data.get("report_dir", cfg.report_dir)
        cfg.history_db = data.get("history_db", cfg.history_db)
        trivy = data.get("trivy", {}) or {}
        cfg.trivy_retries = int(trivy.get("retries", cfg.trivy_retries))
        cfg.trivy_timeout = int(trivy.get("timeout_seconds", cfg.trivy_timeout))
        slack = data.get("slack", {}) or {}
        cfg.slack_notify_on_pass = bool(slack.get("notify_on_pass", cfg.slack_notify_on_pass))
        cfg.slack_mention_on = [s.upper() for s in slack.get("mention_channel_on", cfg.slack_mention_on)]
        cfg.slack_max_items = int(slack.get("max_items", cfg.slack_max_items))

    # environment variables win (CI pipelines set these)
    if os.getenv("FAIL_ON"):
        cfg.fail_on = _csv(os.environ["FAIL_ON"])
    if os.getenv("IGNORE_UNFIXED"):
        cfg.ignore_unfixed = os.environ["IGNORE_UNFIXED"].lower() in ("1", "true", "yes")
    if os.getenv("EXCEPTIONS_FILE"):
        cfg.exceptions_file = os.environ["EXCEPTIONS_FILE"]
    if os.getenv("HISTORY_DB"):
        cfg.history_db = os.environ["HISTORY_DB"]
    if os.getenv("REPORT_DIR"):
        cfg.report_dir = os.environ["REPORT_DIR"]
    if os.getenv("PUSHGATEWAY_URL"):
        cfg.pushgateway_url = os.environ["PUSHGATEWAY_URL"]

    # the Slack webhook is a secret: from an env var or a mounted file, never from the yaml
    cfg.slack_webhook_url = os.getenv("SLACK_WEBHOOK_URL", "").strip()
    if not cfg.slack_webhook_url and os.getenv("SLACK_WEBHOOK_FILE"):
        f = Path(os.environ["SLACK_WEBHOOK_FILE"])
        if f.exists():
            cfg.slack_webhook_url = f.read_text(encoding="utf-8").strip()

    unknown = [s for s in cfg.fail_on if s not in SEVERITIES]
    if unknown:
        raise ValueError(f"fail_on has unknown severities: {unknown}. Use {SEVERITIES}")
    return cfg
